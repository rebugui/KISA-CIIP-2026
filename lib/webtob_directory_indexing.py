"""Inspect WebtoB 5 text and WebtoB 6 JSON and YAML configuration copies."""

import json
import math
import os
import re
import stat
import sys
from collections import Counter


MAX_BYTES = 8 * 1024 * 1024
LEGACY_TOKENS = re.compile(
    r'''#[^\r\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\*[a-zA-Z_]+|[a-zA-Z_]\w*|[^\s]'''
)
LEGACY_SECTIONS = {"*NODE", "*VHOST", "*URL", "*URI", "*DIRECTORY"}
LEGACY_SECTION_TOKEN = re.compile(r"\*[A-Za-z_]+")


NODE_TOKENS = re.compile(
    r'''#[^\r\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\*[a-zA-Z_]+|[a-zA-Z0-9_.$/\-]+|[^\s]'''
)


def node_properties(text, keys, section="*NODE", required=True, include_name=False):
    tokens = [token for token in NODE_TOKENS.findall(text) if not token.startswith("#")]
    if not tokens or not LEGACY_SECTION_TOKEN.fullmatch(tokens[0]):
        raise ValueError("expected a WebtoB text configuration section")
    nodes = []
    node_names = set()
    in_node = False
    current = None
    i = 0
    while i < len(tokens):
        token = tokens[i]
        i += 1
        upper = token.upper()
        if upper == "*INCLUDE" or token in {'"', "'"}:
            raise ValueError("incomplete configuration")
        if upper.startswith("*"):
            if in_node and current is None:
                raise ValueError(f"empty configuration section {section}")
            in_node = upper == section
            current = None
        elif in_node and token != ",":
            if not re.fullmatch(r"[a-zA-Z0-9_.-]+", token):
                raise ValueError("unknown NODE syntax")
            if i < len(tokens) and tokens[i] == "=":
                if current is None or i + 1 == len(tokens):
                    raise ValueError("unexpected NODE assignment")
                value = tokens[i + 1]
                i += 2
                if value in {",", "=", '"', "'"} or value.startswith("*"):
                    raise ValueError("missing value")
                if upper in keys:
                    if upper in current:
                        raise ValueError("duplicate NODE property")
                    current[upper] = value.strip('"\'')
            else:
                if section == "*NODE":
                    if token in node_names:
                        raise ValueError("duplicate WebtoB NODE name")
                    node_names.add(token)
                current = {}
                if include_name:
                    current["_name"] = token
                nodes.append(current)
    if (in_node and current is None) or (required and not nodes):
        raise ValueError("required configuration section missing")
    return nodes


def legacy_options(text):
    node_properties(text, {"OPTIONS"})
    tokens = [token for token in LEGACY_TOKENS.findall(text) if not token.startswith("#")]
    if not tokens or not LEGACY_SECTION_TOKEN.fullmatch(tokens[0]):
        raise ValueError("expected a WebtoB text configuration section")
    section = None
    enabled = False
    for i, token in enumerate(tokens):
        if token in {'"', "'"}:
            raise ValueError("unterminated quoted configuration value")
        upper = token.upper()
        if upper.startswith("*"):
            if upper == "*INCLUDE":
                raise ValueError("external legacy sections require review")
            section = upper
            if section == "*VHOST":
                name = tokens[i + 1 : i + 3]
                if not name or not re.fullmatch(r"[A-Za-z0-9_]+", name[0]) or name[1:] == ["="]:
                    raise ValueError(f"missing WebtoB {section} name")
        if upper != "OPTIONS" or section not in LEGACY_SECTIONS:
            continue
        assignment = tokens[i + 1 : i + 3]
        if len(assignment) != 2 or assignment[0] != "=":
            raise ValueError("invalid Options assignment")
        value = assignment[1]
        if not re.fullmatch(r"""["'][a-zA-Z0-9_,+\- \t]*["']""", value) or value[0] != value[-1]:
            raise ValueError("unsupported Options syntax")
        index_options = {"INDEX", "INDEXES"}
        if section in {"*NODE", "*VHOST"}:
            index_options.add("ALL")
        enabled |= legacy_option_state(value[1:-1], index_options) is True
    return enabled


def legacy_option_state(value, names):
    entries = re.split(r"[,\s]+", value.upper())
    positive = any(entry.lstrip("+") in names for entry in entries)
    negative = any(entry.startswith("-") and entry[1:] in names for entry in entries)
    if positive and negative:
        raise ValueError("contradictory Options values")
    return False if negative else True if positive else None


def unique_object(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("duplicate configuration key")
        output[key] = value
    return output


def reject_json_constant(value):
    raise ValueError(f"non-standard JSON constant: {value}")


def index_setting(section, default):
    common = section.get("common_config", {})
    value = common.get("enable_directory_index", default)
    if not isinstance(value, bool):
        raise ValueError("unexpected directory indexing setting")
    return value


def finite_number(value):
    if not math.isfinite(value):
        raise ValueError("non-finite configuration number")
    return value


def yaml_config(text):
    try:
        import yaml
    except ImportError as error:
        raise ValueError("YAML inspection requires PyYAML") from error

    class ConfigLoader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            event = self.peek_event()
            if getattr(event, "anchor", None) or getattr(event, "tag", None):
                raise ValueError("YAML anchors, aliases and explicit tags require review")
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            pairs = self.construct_pairs(node, deep=deep)
            if any(not isinstance(key, str) for key, _ in pairs):
                raise ValueError("expected string configuration keys")
            return unique_object(pairs)

    def json_boolean(loader, node):
        value = loader.construct_scalar(node)
        if value in {"true", "false"}:
            return value == "true"
        return value

    def yaml_float(loader, node):
        return finite_number(loader.construct_yaml_float(node))

    ConfigLoader.add_constructor("tag:yaml.org,2002:bool", json_boolean)
    ConfigLoader.add_constructor("tag:yaml.org,2002:float", yaml_float)
    try:
        return yaml.load(text, Loader=ConfigLoader)
    except yaml.YAMLError as error:
        raise ValueError("unsupported YAML configuration") from error


def validated_vhosts(server):
    vhosts = server.get("vhosts", [])
    if not isinstance(vhosts, list):
        raise ValueError("invalid vhosts")
    vhost_names = set()
    host_names = set()
    for vhost in vhosts:
        name = vhost["name"]
        if not isinstance(name, str) or not name.strip() or name in vhost_names:
            raise ValueError("missing or duplicate virtual host name")
        vhost_names.add(name)
        addresses = vhost["host_name"]
        if not isinstance(addresses, list) or not addresses:
            raise ValueError("missing virtual host addresses")
        for address in addresses:
            if not isinstance(address, str) or not address.strip():
                raise ValueError("invalid virtual host address")
            canonical = address.strip().casefold()
            if canonical in host_names:
                raise ValueError("duplicate virtual host address")
            host_names.add(canonical)
    return vhosts


def http_server_scopes(http):
    """Yield each unambiguous listener, with None for unresolved entries."""
    servers = http["http_servers"]
    if not isinstance(servers, list) or not servers:
        raise ValueError("no HTTP servers")
    names = [server.get("name") if isinstance(server, dict) else None for server in servers]
    counts = Counter(name for name in names if isinstance(name, str) and name.strip())
    for server, name in zip(servers, names):
        yield server if isinstance(name, str) and counts[name] == 1 else None


def validated_http_servers(http):
    servers = list(http_server_scopes(http))
    if any(server is None for server in servers):
        raise ValueError("missing or duplicate HTTP server name")
    return servers


def structured_options(root):
    http = root["server"]["http"]
    default = index_setting(http, False)
    enabled = incomplete = False
    for server in http_server_scopes(http):
        if server is None:
            incomplete = True
            continue
        try:
            server_value = index_setting(server, default)
            enabled |= server_value
            vhosts = validated_vhosts(server)
        except (AttributeError, KeyError, TypeError, ValueError):
            incomplete = True
            continue
        for vhost in vhosts:
            try:
                enabled |= index_setting(vhost, server_value)
            except (AttributeError, TypeError, ValueError):
                incomplete = True
    return enabled, incomplete


def read_config_bytes(path):
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow and os.path.islink(path):
        raise ValueError("symbolic links are not supported")
    flags = os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("not a regular configuration")
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("configuration exceeds supported size")
    return data


def read_config(path):
    return read_config_bytes(path).decode("utf-8-sig")


def is_structured_config(path, text):
    return os.path.splitext(path)[1].lower() in {".json", ".yaml", ".yml"} or text.lstrip().startswith("{")


def is_yaml_path(path):
    return os.path.splitext(path)[1].lower() in {".yaml", ".yml"}


def load_structured_config(path, text):
    if is_yaml_path(path):
        return yaml_config(text)
    return json.loads(
        text, object_pairs_hook=unique_object, parse_constant=reject_json_constant,
        parse_float=lambda number: finite_number(float(number)),
    )


def inspect_config(path):
    text = read_config(path)
    if is_structured_config(path, text):
        return structured_options(load_structured_config(path, text))
    return legacy_options(text), False


def main(paths):
    checked = enabled = incomplete = 0
    for path in paths:
        try:
            has_listing, needs_review = inspect_config(path)
            enabled += has_listing
            incomplete += needs_review
            checked += not needs_review
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
            incomplete += 1
    verdict = "VULNERABLE" if enabled else "MANUAL" if incomplete or not checked else "GOOD"
    print(verdict, checked, enabled, incomplete)


if __name__ == "__main__":
    main(sys.argv[1:])
