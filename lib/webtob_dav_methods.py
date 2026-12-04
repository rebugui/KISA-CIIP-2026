"""Inspect WebtoB 5 method settings and WebtoB 6 HTTP ACCESS policies."""

import sys

from webtob_directory_indexing import (
    http_server_scopes, is_structured_config, load_structured_config, node_properties, read_config,
    validated_vhosts,
)


DAV_METHODS = {"PROPFIND", "PROPPATCH", "COPY", "MOVE", "MKCOL", "LOCK", "UNLOCK"}
WRITE_METHODS = {"PUT", "DELETE"}
DEFAULT_METHODS = "GET,POST,HEAD,OPTIONS"
HTTP_METHODS = DAV_METHODS | WRITE_METHODS | set(DEFAULT_METHODS.split(",")) | {"CONNECT", "TRACE", "PATCH"}
DEFAULT_ACCESS = "#default_server_access"
LEGACY_HTTP_ACCESS_SECTIONS = ("*URI", "*EXT", "*DIRECTORY", "*REVERSE_PROXY_GROUP", "*REVERSE_PROXY")


def classify(method):
    tokens = [token.strip().upper() for token in method.split(",")]
    if not all(token.removeprefix("-") in HTTP_METHODS for token in tokens):
        raise ValueError("unsupported method list")
    allowed = {token for token in tokens if not token.startswith("-")}
    denied = {token[1:] for token in tokens if token.startswith("-")}
    if allowed & denied:
        raise ValueError("conflicting method settings")
    if allowed & DAV_METHODS:
        return "ENABLED"
    if allowed & WRITE_METHODS:
        return "UNKNOWN"
    if not allowed:
        return "UNKNOWN"
    return "DISABLED"


def legacy_methods(text):
    nodes = node_properties(text, {"METHOD"})
    hosts = node_properties(text, {"METHOD"}, "*VHOST", required=False)
    methods = [classify(node.get("METHOD", DEFAULT_METHODS)) for node in nodes]
    methods.extend(classify(host["METHOD"]) for host in hosts if "METHOD" in host)
    references = {
        row["ACCESSNAME"]
        for section in LEGACY_HTTP_ACCESS_SECTIONS
        for row in node_properties(text, {"ACCESSNAME"}, section, required=False)
        if "ACCESSNAME" in row
    }
    if not references:
        return methods

    policies = {}
    for row in node_properties(text, {"METHOD", "METHODEXCEPT"}, "*ACCESS",
                               required=False, include_name=True):
        name = row["_name"]
        if name in policies:
            raise ValueError("duplicate access policy")
        policies[name] = row
    for reference in references:
        policy = policies.get(reference)
        if policy is None or legacy_access_policy(policy) != "DISABLED":
            return ["UNKNOWN"]
    if any(method != "DISABLED" for method in methods):
        return ["UNKNOWN"]
    return methods


def legacy_access_policy(policy):
    if "METHODEXCEPT" in policy:
        if "METHOD" in policy:
            return "UNKNOWN"
        excluded = {token.strip().upper() for token in policy["METHODEXCEPT"].split(",")}
        if not excluded <= HTTP_METHODS:
            return "UNKNOWN"
        allowed = HTTP_METHODS - excluded
        return classify(",".join(sorted(allowed))) if allowed else "DISABLED"
    return classify(policy["METHOD"]) if "METHOD" in policy else "ENABLED"


def access_overrides(section):
    if isinstance(section, dict):
        for key, value in section.items():
            if key == "access":
                yield value
            else:
                yield from access_overrides(value)
    elif isinstance(section, list):
        for item in section:
            yield from access_overrides(item)


def access_policy(entry):
    if entry.get("policy") != "method_only":
        return "UNKNOWN"
    whitelist = "method_whitelist" in entry
    if whitelist == ("method_blacklist" in entry):
        return "UNKNOWN"
    methods = entry["method_whitelist" if whitelist else "method_blacklist"]
    if not isinstance(methods, list) or not methods or not all(
        isinstance(method, str) and method in HTTP_METHODS for method in methods
    ):
        return "UNKNOWN"
    allowed = set(methods) if whitelist else HTTP_METHODS - set(methods)
    if allowed & DAV_METHODS:
        return "ENABLED"
    if allowed & WRITE_METHODS:
        return "UNKNOWN"
    return "DISABLED"


def access_reference(scope, inherited):
    common = scope.get("common_config", {})
    return common.get("access", inherited) if isinstance(common, dict) else None


def structured_methods(config):
    name = config["node"]["name"]
    if not isinstance(name, str) or not name.strip():
        raise ValueError("missing WebtoB node name")
    destination, service, directory = config["destination"], config["service"], config.get("directory", {})
    if not all(isinstance(section, dict) for section in (destination, service, directory)):
        return ["UNKNOWN"]
    if list(access_overrides(destination)):
        return ["UNKNOWN"]
    overrides = list(access_overrides(service)) + list(access_overrides(directory))

    entries = config.get("access", {}).get("access_list", [])
    if not isinstance(entries, list):
        raise ValueError("invalid WebtoB ACCESS list")
    policies = {}
    for entry in entries:
        name = entry["name"]
        if not isinstance(name, str) or not name.strip() or name in policies:
            raise ValueError("missing or duplicate WebtoB ACCESS policy name")
        policies[name] = access_policy(entry)
    policies.setdefault(DEFAULT_ACCESS, "DISABLED")

    http = config["server"]["http"]
    default = access_reference(http, DEFAULT_ACCESS)
    references = []
    for server in http_server_scopes(http):
        if server is None:
            references.append(None)
            continue
        try:
            vhosts = validated_vhosts(server)
        except (AttributeError, KeyError, TypeError, ValueError):
            references.append(None)
            continue
        reference = access_reference(server, default)
        references.append(reference)
        references.extend(access_reference(vhost, reference) for vhost in vhosts)
    methods = [
        policies.get(reference, "UNKNOWN") if isinstance(reference, str) else "UNKNOWN"
        for reference in references + overrides
    ]
    if overrides and any(method != "DISABLED" for method in methods):
        # A permissive rule in either layer requires verification of effective request routing.
        return ["UNKNOWN"]
    return methods


def inspect(paths):
    counts = dict.fromkeys(("DISABLED", "ENABLED", "UNKNOWN"), 0)
    for path in paths:
        try:
            text = read_config(path)
            if is_structured_config(path, text):
                methods = structured_methods(load_structured_config(path, text))
            else:
                methods = list(legacy_methods(text))
            for method in methods:
                counts[method] += 1
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
            counts["UNKNOWN"] += 1
    if counts["ENABLED"]:
        verdict = "VULNERABLE"
    elif counts["DISABLED"] and not counts["UNKNOWN"]:
        verdict = "GOOD"
    else:
        verdict = "MANUAL"
    print(verdict, *counts.values())


if __name__ == "__main__":
    inspect(sys.argv[1:])
