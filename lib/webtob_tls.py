"""Check WebtoB TLS bindings and operator-selected loopback handshakes."""

import argparse
import ipaddress
import re
import socket
import ssl
from collections import Counter

from http_redirect_check import host_parts
from webtob_directory_indexing import (
    http_server_scopes, is_structured_config, load_structured_config, node_properties, read_config,
    validated_vhosts,
)


def configured_ports(value):
    ports = value if isinstance(value, list) else str(value).split(",")
    if not ports or any(not re.fullmatch(r"[0-9]{1,5}", str(port).strip()) for port in ports):
        raise ValueError("invalid TLS listener ports")
    numbers = tuple(int(port) for port in ports)
    if any(not 1 <= port <= 65535 for port in numbers) or len(set(numbers)) != len(numbers):
        raise ValueError("invalid TLS listener ports")
    return numbers


def canonical_hostname(host):
    host = host.strip()
    if ":" not in host:
        host = host.rstrip(".")
    _, normalized = host_parts(host)
    return normalized


def loopback_listener_ports(addresses, loopback):
    if not isinstance(addresses, list) or not addresses:
        raise ValueError("missing TLS listen addresses")
    bindings = set()
    for value in addresses:
        match = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+|\[[0-9a-fA-F:.]+\]):([0-9]{1,5})", value.strip())
        if not match:
            raise ValueError("invalid TLS listen address")
        address = ipaddress.ip_address(match[1].strip("[]"))
        port = int(match[2])
        if not 1 <= port <= 65535 or (address, port) in bindings:
            raise ValueError("invalid or duplicate TLS listen address")
        bindings.add((address, port))
    if any(address != loopback for address, _ in bindings):
        return ()
    return tuple(port for _, port in bindings)


def structured_binding(server, names, loopback):
    flag = server.get("enable_ssl", False)
    if type(flag) is not bool:
        raise ValueError("invalid TLS flag")
    if "listen_address" in server:
        ports = loopback_listener_ports(server["listen_address"], loopback)
    else:
        port_values = server.get("port", [443 if flag else 80])
        if not isinstance(port_values, list) or any(type(port) is not int for port in port_values):
            raise ValueError("HTTP server port must be an array of integers")
        ports = configured_ports(port_values)
    if not flag:
        return False, (), ()
    refs = server.get("ssl_name")
    if not isinstance(refs, list) or not refs or not all(ref in names for ref in refs):
        raise ValueError("incomplete TLS reference")
    hosts = tuple(dict.fromkeys(
        canonical_hostname(host) for vhost in validated_vhosts(server) for host in vhost["host_name"]
    ))
    return True, ports, hosts


def bindings(path, text, loopback):
    if is_structured_config(path, text):
        root = load_structured_config(path, text)
        certificates = root.get("ssl", {}).get("ssl_configs", [])
        if not isinstance(certificates, list):
            raise ValueError("invalid TLS certificate list")
        certificate_names = [row["name"] for row in certificates]
        if len(set(certificate_names)) != len(certificate_names):
            raise ValueError("duplicate TLS certificate name")
        names = {
            row["name"] for row in certificates
            if ((row.get("webtob_certificate_file") and row.get("webtob_certificate_key_file")) or
                (row.get("certificate_file") and row.get("certificate_key_file")))
        }
        for server in http_server_scopes(root["server"]["http"]):
            if server is None:
                yield None
                continue
            try:
                binding = structured_binding(server, names, loopback)
            except (AttributeError, KeyError, TypeError, ValueError):
                binding = None
            yield binding
        return

    flags = {"SSLFLAG", "SSLNAME", "PORT", "LISTEN", "HOSTNAME", "HOSTALIAS"}
    entries = node_properties(text, flags) + node_properties(text, flags, "*VHOST", False)
    certs = node_properties(text, {"CERTIFICATEFILE", "CERTIFICATEKEYFILE"}, "*SSL", False, True)
    if len({entry["_name"] for entry in certs}) != len(certs):
        raise ValueError("duplicate TLS certificate name")
    names = {entry["_name"] for entry in certs if entry.get("CERTIFICATEFILE") and entry.get("CERTIFICATEKEYFILE")}
    for entry in entries:
        flag = entry.get("SSLFLAG", "N").upper()
        ports = (loopback_listener_ports(entry["LISTEN"].split(","), loopback) if "LISTEN" in entry
                 else configured_ports(entry.get("PORT", "443" if flag == "Y" else "80")))
        if flag == "Y":
            if entry.get("SSLNAME") not in names:
                raise ValueError("invalid TLS certificate reference")
            hosts = tuple(dict.fromkeys(
                canonical_hostname(host)
                for host in re.split(r"[,\s]+", f'{entry.get("HOSTNAME", "")} {entry.get("HOSTALIAS", "")}')
                if host
            ))
            yield True, ports, hosts
        elif flag == "N":
            yield False, (), ()
        else:
            raise ValueError("unknown SSLFlag value")


def handshake(context, host, port, address):
    host = canonical_hostname(host)
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError("invalid TLS port")
    with socket.create_connection((address, port), timeout=4) as connection:
        with context.wrap_socket(connection, server_hostname=host):
            pass


def inspect(paths, endpoints, ca_file, loopback):
    enabled = disabled = unknown = verified = 0
    expected_ports = Counter()
    expected_hosts = Counter()
    unresolved_ports = False
    for path in paths:
        try:
            states = list(bindings(path, read_config(path), ipaddress.ip_address(loopback)))
            for state in states:
                if state is None:
                    unknown += 1
                    continue
                tls_enabled, ports, hosts = state
                if tls_enabled:
                    enabled += (len(ports) or 1) * (len(hosts) or 1)
                    unresolved_ports |= not ports
                    if hosts:
                        expected_hosts.update((host, port) for host in hosts for port in ports)
                    else:
                        expected_ports.update(ports)
                else:
                    disabled += 1
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
            unknown += 1

    if endpoints:
        try:
            endpoint_keys = {(canonical_hostname(host), int(port)) for host, port in endpoints}
            remaining = Counter(endpoint_keys)
            remaining.subtract(expected_hosts)
            if (not ipaddress.ip_address(loopback).is_loopback or len(endpoints) != len(endpoint_keys)
                    or unresolved_ports or any(count < 0 for count in remaining.values())
                    or Counter(port for _, port in remaining.elements()) != expected_ports):
                raise ValueError("loopback proof requires unique endpoints matching configured TLS hosts and ports")
            context = ssl.create_default_context(cafile=ca_file)
            for host, port in endpoints:
                handshake(context, host, port, loopback)
                verified += 1
        except (OSError, ValueError):
            unknown += 1

    if disabled and not enabled and not unknown and not verified:
        verdict = "VULNERABLE"
    elif enabled and enabled == verified and not unknown:
        verdict = "GOOD"
    else:
        verdict = "MANUAL"
    print(verdict, enabled, disabled, verified, unknown)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--endpoint", nargs=2, metavar=("HOST", "PORT"), action="append", default=[])
    parser.add_argument("--ca-file")
    parser.add_argument("--loopback", default="127.0.0.1")
    parser.add_argument("configs", nargs="*")
    args = parser.parse_intermixed_args()
    inspect(args.configs, args.endpoint, args.ca_file, args.loopback)
