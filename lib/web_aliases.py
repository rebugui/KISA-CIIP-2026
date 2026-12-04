"""Inspect the alias directives used by KISA WEB-12."""

import argparse
import os
import stat
import xml.etree.ElementTree as ET

from jeus_directory_indexing import NAMESPACE
from web_xml import read_descriptor
from webtob_directory_indexing import (
    LEGACY_TOKENS,
    is_structured_config,
    load_structured_config,
    read_config,
    validated_http_servers,
    validated_vhosts,
)


def jeus_aliases(path):
    root = read_descriptor(path)
    if root.tag not in ("jeus-web-dd", NAMESPACE + "jeus-web-dd"):
        raise ValueError("invalid JEUS descriptor")
    prefix = root.tag[:-len("jeus-web-dd")]
    aliases = root.findall(f"{prefix}aliasing/{prefix}alias")
    for alias in aliases:
        if not alias.findtext(prefix + "alias-name", "").strip().startswith("/") or not (
            alias.findtext(prefix + "real-path", "").strip()
        ):
            raise ValueError("incomplete JEUS alias")
    return bool(aliases)


def legacy_aliases(text):
    tokens = [token for token in LEGACY_TOKENS.findall(text) if not token.startswith("#")]
    sections = [i for i, token in enumerate(tokens) if token.startswith("*")]
    names = {tokens[i].upper() for i in sections}
    if "*NODE" not in names or "*INCLUDE" in names or any(token in {"'", '"'} for token in tokens):
        raise ValueError("incomplete WebtoB configuration")
    active = False
    for start, end in zip(sections, sections[1:] + [len(tokens)]):
        if tokens[start].upper() != "*ALIAS":
            continue
        alias_tokens = tokens[start + 1:end]
        if not alias_tokens:
            continue
        fields = [
            value.upper() for i, value in enumerate(alias_tokens[:-2])
            if alias_tokens[i + 1] == "=" and alias_tokens[i + 2].startswith(('"', "'"))
        ]
        if not fields.count("URI") or fields.count("URI") != fields.count("REALPATH"):
            raise ValueError("incomplete WebtoB alias")
        active = True
    return active


def structured_alias_records(root, include_unreferenced=False):
    http = root["server"]["http"]
    servers = validated_http_servers(http)
    aliases = root.get("alias", {}).get("alias_list", [])
    if not isinstance(aliases, list):
        raise ValueError("invalid alias list")
    definitions = {}
    for entry in aliases:
        name, url, path = (entry[key] for key in ("name", "url", "real_path"))
        if not all(isinstance(value, str) and value for value in (name, url, path)):
            raise ValueError("invalid alias definition")
        if name in definitions or not url.startswith("/") or not path.endswith("/"):
            raise ValueError("invalid alias definition")
        definitions[name] = (name, url, path)

    scopes = [http, *servers]
    for server in servers:
        scopes.extend(validated_vhosts(server))
    active = set()
    for scope in scopes:
        references = scope.get("common_config", {}).get("alias", [])
        if not isinstance(references, list) or any(
            not isinstance(name, str) or name not in definitions for name in references
        ):
            raise ValueError("invalid alias reference")
        active.update(references)
    return set(definitions.values()) if include_unreferenced else {definitions[name] for name in active}


def inspect_document_roots(paths):
    checked = links = incomplete = examined = 0

    def on_error(error):
        raise error

    for path in paths:
        try:
            mode = os.lstat(path).st_mode
            if stat.S_ISLNK(mode):
                links += 1
                incomplete += 1
                continue
            if not stat.S_ISDIR(mode):
                raise ValueError("not a document root")
            walked = False
            for _, directories, files, descriptor in os.fwalk(path, onerror=on_error, follow_symlinks=False):
                walked = True
                examined += len(directories) + len(files)
                if examined > 100_000:
                    raise ValueError("document root scan limit")
                for name in directories + files:
                    mode = os.stat(name, dir_fd=descriptor, follow_symlinks=False).st_mode
                    if stat.S_ISLNK(mode):
                        links += 1
            if not walked:
                raise ValueError("document root changed before inspection")
            checked += 1
        except (OSError, RecursionError, ValueError):
            incomplete += 1
    return checked, links, incomplete


def inspect(product, paths, document_roots):
    checked = enabled = incomplete = 0
    for path in paths:
        try:
            if product == "JEUS":
                active = jeus_aliases(path)
            else:
                text = read_config(path)
                if is_structured_config(path, text):
                    active = bool(structured_alias_records(load_structured_config(path, text)))
                else:
                    active = legacy_aliases(text)
            enabled += active
            checked += 1
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError, ET.ParseError):
            incomplete += 1
    roots_checked, links, roots_incomplete = inspect_document_roots(document_roots)
    if enabled:
        verdict = "VULNERABLE"
    elif incomplete or not checked or not roots_checked or links or roots_incomplete:
        verdict = "MANUAL"
    else:
        verdict = "GOOD"
    print(verdict, checked, enabled, incomplete, roots_checked, links, roots_incomplete)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("product", choices=("JEUS", "WebtoB"))
    parser.add_argument("configs", nargs="+")
    parser.add_argument("--document-root", action="append", default=[])
    args = parser.parse_intermixed_args()
    inspect(args.product, args.configs, args.document_root)
