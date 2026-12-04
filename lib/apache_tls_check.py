"""Check TLS activation on one explicitly selected loopback listener."""

import http.client
import ipaddress
import socket
import ssl
import sys

from http_final_response import FinalHTTPResponse
from http_redirect_check import host_parts


def inspect(host, port, loopback):
    authority_host, server_hostname = host_parts(host)
    port = int(port)
    if not 1 <= port <= 65535 or not ipaddress.ip_address(loopback).is_loopback:
        raise ValueError("invalid loopback endpoint")

    # This handshake measures protocol activation. It sends no application
    # data and makes no assertion about certificate trust or identity.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((loopback, port), timeout=5) as connection:
            with context.wrap_socket(connection, server_hostname=server_hostname) as session:
                return "GOOD", session.version()
    except ssl.SSLError as error:
        if error.reason != "WRONG_VERSION_NUMBER":
            raise

    connection = http.client.HTTPConnection(loopback, port, timeout=5)
    connection.response_class = FinalHTTPResponse
    try:
        connection.request("HEAD", "/", headers={"Host": f"{authority_host}:{port}", "Connection": "close"})
        with connection.getresponse() as response:
            return "VULNERABLE", f"HTTP {response.status}"
    finally:
        connection.close()


if __name__ == "__main__":
    try:
        print(*inspect(*sys.argv[1:]))
    except (OSError, ValueError, http.client.HTTPException):
        print("MANUAL")
