"""Check one authorized local HTTP route without following redirects."""

import http.client
import ipaddress
import re
import sys
from urllib.parse import urlsplit

from http_final_response import FinalHTTPResponse


REDIRECT_CODES = {301, 302, 303, 307, 308}


def host_parts(name):
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", name):
        return name, name.lower()
    literal = name[1:-1] if name.startswith("[") and name.endswith("]") else name
    if not re.fullmatch(r"[A-Fa-f0-9:.]+", literal):
        raise ValueError("invalid virtual-host name")
    return f"[{literal}]", str(ipaddress.IPv6Address(literal))


def redirect_result(host, port, path, expected_host, expected_port, loopback):
    request_host, _ = host_parts(host)
    _, approved_host = host_parts(expected_host)
    port, expected_port = int(port), int(expected_port)
    if not 1 <= port <= 65535 or not 1 <= expected_port <= 65535:
        raise ValueError("invalid port")
    if not ipaddress.ip_address(loopback).is_loopback:
        raise ValueError("listener address must be loopback")
    if not path.startswith("/") or path.startswith("//") or not re.fullmatch(r"[!-~]+", path):
        raise ValueError("invalid request path")
    if "#" in path or "\\" in path:
        raise ValueError("invalid request path")

    authority = request_host if port == 80 else f"{request_host}:{port}"
    connection = http.client.HTTPConnection(loopback, port, timeout=5)
    connection.response_class = FinalHTTPResponse
    try:
        connection.request("GET", path, headers={"Host": authority, "Connection": "close"})
        reply = connection.getresponse()
        status = reply.status
        locations = [value for key, value in reply.getheaders() if key.lower() == "location"]
    finally:
        connection.close()

    if status in REDIRECT_CODES and len(locations) == 1:
        location = locations[0]
        if not re.fullmatch(r"[!-~]+", location) or "\\" in location:
            return "MANUAL", status
        try:
            target = urlsplit(location)
            redirect_port = 443 if target.port is None else target.port
            target_host = target.hostname
            target_authority = target.netloc.rsplit("@", 1)[-1]
            if "[" in target_authority or "]" in target_authority:
                if not re.fullmatch(r"\[[A-Fa-f0-9:.]+\](?::[0-9]+)?", target_authority):
                    return "MANUAL", status
                target_host = str(ipaddress.IPv6Address(target_host))
        except ValueError:
            return "MANUAL", status
        if (target.scheme == "https" and target_host == approved_host
                and redirect_port == expected_port
                and target.username is None and target.password is None):
            return "GOOD", status
        return "VULNERABLE", status
    if 200 <= status < 300 or (status in REDIRECT_CODES and not locations):
        return "VULNERABLE", status
    return "MANUAL", status


def main(args):
    try:
        verdict, status = redirect_result(*args)
    except (OSError, ValueError, http.client.HTTPException):
        verdict, status = "MANUAL", 0
    print(verdict, status)


if __name__ == "__main__":
    main(sys.argv[1:])
