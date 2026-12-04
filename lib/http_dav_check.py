"""Check WebDAV capability on an explicitly selected local HTTP path."""

import http.client
import ipaddress
import re
import sys

from http_final_response import FinalHTTPResponse
from http_redirect_check import host_parts


def advertises_dav(host, port, path, loopback):
    authority_host, _ = host_parts(host)
    port = int(port)
    if not 1 <= port <= 65535 or not ipaddress.ip_address(loopback).is_loopback:
        raise ValueError("invalid loopback endpoint")
    if not re.fullmatch(r"/(?!/)[!-~]*", path) or "#" in path or "\\" in path:
        raise ValueError("invalid request path")
    connection = http.client.HTTPConnection(loopback, port, timeout=5)
    connection.response_class = FinalHTTPResponse
    try:
        connection.request("OPTIONS", path, headers={"Host": f"{authority_host}:{port}", "Connection": "close"})
        with connection.getresponse() as response:
            return 200 <= response.status < 300 and any(
                value.strip() for name, value in response.getheaders() if name.lower() == "dav"
            )
    finally:
        connection.close()


if __name__ == "__main__":
    try:
        if advertises_dav(*sys.argv[1:]):
            print("DAV")
    except (OSError, ValueError, http.client.HTTPException):
        pass
