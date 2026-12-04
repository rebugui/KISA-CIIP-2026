"""Compare effective document roots with an explicit production path policy."""

import argparse
import os
from pathlib import Path

from webtob_directory_indexing import (
    http_server_scopes,
    is_structured_config,
    load_structured_config,
    node_properties,
    read_config,
    validated_vhosts,
)


def configured_roots(path, product):
    text = read_config(path)
    if not is_structured_config(path, text):
        keys = {"DOCROOT"}
        nodes = node_properties(text, keys)
        hosts = node_properties(text, keys, "*VHOST", required=False)
        default = "docs" if product == "WebtoB" else None
        return [entry.get("DOCROOT", default) for entry in nodes] + [
            entry["DOCROOT"] for entry in hosts if "DOCROOT" in entry
        ]

    http = load_structured_config(path, text)["server"]["http"]
    # WebtoB 6 and 6.1 resolve the default document root under the installation.
    default = http.get("common_config", {}).get("doc_root", "docs")
    roots = []
    for server in http_server_scopes(http):
        if server is None:
            roots.append(None)
            continue
        try:
            server_root = server.get("common_config", {}).get("doc_root", default)
            host_roots = [
                vhost.get("common_config", {}).get("doc_root", server_root)
                for vhost in validated_vhosts(server)
            ]
        except (AttributeError, KeyError, TypeError, ValueError):
            roots.append(None)
            continue
        roots.append(server_root)
        roots.extend(host_roots)
    return roots


def effective_path(value, install):
    if not isinstance(value, str) or not value or any(char in value for char in "$%\x00"):
        raise ValueError("unresolved path")
    path = Path(value)
    if not path.is_absolute():
        if install is None:
            raise ValueError("missing installation root")
        path = install / path
    path = path.resolve(strict=True)
    if not path.is_dir():
        raise ValueError("not a directory")
    return path


def inspect(configurations, install_root, approved_roots, product):
    checked = violations = incomplete = 0
    try:
        install = effective_path(install_root, None) if install_root else None
        approved = {effective_path(path, None) for path in approved_roots}
        blocked = (install / "docs").resolve() if install else None
    except (OSError, RuntimeError, ValueError):
        print("MANUAL 0 0 1")
        return

    for path in configurations:
        try:
            roots = configured_roots(path, product)
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
            incomplete += 1
            continue
        for root in roots:
            try:
                effective = effective_path(root, install)
                checked += 1
                if effective == Path("/") or (blocked and effective.is_relative_to(blocked)):
                    violations += 1
                elif approved and install:
                    violations += effective not in approved
                else:
                    incomplete += 1
            except (OSError, RuntimeError, ValueError):
                incomplete += 1
    verdict = "VULNERABLE" if violations else "MANUAL" if incomplete or not checked else "GOOD"
    print(verdict, checked, violations, incomplete)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--product", choices=("JEUS", "WebtoB"), default="WebtoB")
    parser.add_argument("--install-root")
    parser.add_argument("--approved-root", action="append", default=[])
    parser.add_argument("configs", nargs="*")
    args = parser.parse_intermixed_args()
    install_root = args.install_root
    if install_root is None and args.product == "JEUS":
        install_root = os.environ.get("JEUS_WSDIR")
        if not install_root and os.environ.get("JEUS_HOME"):
            install_root = str(Path(os.environ["JEUS_HOME"]) / "webserver")
    elif install_root is None:
        candidates = {
            os.environ[name] for name in ("WEBTOB_HOME", "WEBTOB6_HOME_PATH", "WEBTOBDIR")
            if os.environ.get(name)
        }
        if len(candidates) > 1:
            print("MANUAL 0 0 1")
            raise SystemExit(0)
        install_root = next(iter(candidates), None)
    inspect(args.configs, install_root, args.approved_root, args.product)
