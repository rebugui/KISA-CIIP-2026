"""Review WebtoB SSI, CGI and FastCGI service bindings."""

import sys

from webtob_directory_indexing import (
    is_structured_config, legacy_option_state, load_structured_config, node_properties, read_config, validated_vhosts,
)


def legacy_handler(text, handler):
    options = [
        legacy_option_state(scope.get("OPTIONS", ""), {handler, "ALL"})
        for section in ("*NODE", "*VHOST")
        for scope in node_properties(text, {"OPTIONS"}, section, required=section == "*NODE")
    ]
    groups = node_properties(text, {"SVRTYPE"}, "*SVRGROUP", False, True)
    group_types = {group["_name"]: group.get("SVRTYPE", "").upper() for group in groups}
    if len(group_types) != len(groups):
        raise ValueError("duplicate service group")
    names = {name for name, group_type in group_types.items() if group_type == handler}
    servers = node_properties(text, {"SVGNAME", "MAXPROC"}, "*SERVER", False)
    active = False
    for record in servers:
        if record.get("SVGNAME") in names:
            maximum = record.get("MAXPROC")
            if maximum is not None and (
                not maximum.isascii() or not maximum.isdecimal() or len(maximum) > 10
            ):
                raise ValueError("invalid MaxProc")
            active |= maximum is None or int(maximum) > 0

    routes = [
        row for section in ("*URI", "*EXT")
        for row in node_properties(text, {"SVRTYPE"}, section, False)
        if row.get("SVRTYPE", "").upper() == handler
    ]
    if handler == "CGI":
        routes.extend(
            row for row in node_properties(text, {"FORCEMIMETYPE"}, "*DIRECTORY", required=False)
            if row.get("FORCEMIMETYPE", "").upper() == handler
        )
    if handler == "SSI" and False in options:
        if all(state is False for state in options):
            return False, False
        active = False
    return active, bool(names or routes or any(options))


def structured_fastcgi(config):
    node = config["node"]["name"]
    listeners = config["server"]["http"]["http_servers"]
    if not isinstance(node, str) or not node.strip() or not isinstance(listeners, list) or not listeners:
        raise ValueError("missing WebtoB node or HTTP listeners")
    listener_names = [listener["name"] for listener in listeners]
    if (any(not isinstance(name, str) or not name.strip() for name in listener_names)
            or len(set(listener_names)) != len(listener_names)):
        raise ValueError("invalid or duplicate WebtoB listener names")
    known_targets = {"*", *listener_names}
    known_targets.update(
        f'{listener["name"]}.{host["name"]}'
        for listener in listeners for host in validated_vhosts(listener)
    )

    destination, service = config["destination"], config["service"]
    if not isinstance(destination, dict) or not isinstance(service, dict):
        raise ValueError("invalid WebtoB destination or service section")
    groups = set()
    if "fcgi" in destination:
        entries = destination["fcgi"]["fcgi_group"]
        if not isinstance(entries, list) or not entries:
            raise ValueError("invalid FastCGI group list")
        for group in entries:
            name, servers = group["name"], group["fcgi_server"]
            if not isinstance(name, str) or not name.strip() or name in groups:
                raise ValueError("invalid or duplicate FastCGI group name")
            if not isinstance(servers, list) or not servers:
                raise ValueError("missing FastCGI servers")
            if not all(isinstance(row[key], str) and row[key].strip()
                       for row in servers for key in ("name", "address")):
                raise ValueError("incomplete FastCGI server")
            groups.add(name)

    active = False
    for scope in ("uri", "ext"):
        routes = service.get(scope, [])
        if not isinstance(routes, list):
            raise ValueError("invalid WebtoB service route list")
        for route in routes:
            target = route["destination"]
            kind, name = target["type"], target["target"]
            if (kind not in {"HTMLS", "JEUS", "REVERSE_PROXY", "FCGI"}
                    or not isinstance(name, str) or not name.strip()):
                raise ValueError("invalid WebtoB service destination")
            if kind == "FCGI":
                if name not in groups:
                    raise ValueError("unresolved FastCGI group")
                match = route["match"]
                pattern = match["target"]
                default_type = "prefix" if scope == "uri" else "exact"
                if (not isinstance(pattern, str) or not pattern.strip()
                        or match.get("type", default_type) not in ("prefix", "exact", "regex")):
                    raise ValueError("invalid FastCGI request match")
                targets = route.get("target_http_servers", ["*"])
                if not isinstance(targets, list) or not targets or not all(
                    isinstance(target, str) and target in known_targets for target in targets
                ):
                    raise ValueError("unresolved FastCGI listener scope")
                active = True
    return active, bool(groups)


def inspect(handler, review, paths):
    checked = active = candidates = incomplete = 0
    for path in paths:
        try:
            text = read_config(path)
            if is_structured_config(path, text):
                if handler != "CGI":
                    incomplete += 1
                    continue
                enabled, declared = structured_fastcgi(load_structured_config(path, text))
            else:
                enabled, declared = legacy_handler(text, handler)
            checked += 1
            active += enabled
            candidates += declared
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
            incomplete += 1
    if (handler == "SSI" and active) or (handler == "CGI" and candidates and review == "UNRESTRICTED"):
        verdict = "VULNERABLE"
    elif not checked or incomplete:
        verdict = "MANUAL"
    elif not candidates or (handler == "CGI" and review == "RESTRICTED"):
        verdict = "GOOD"
    else:
        verdict = "MANUAL"
    print(verdict, checked, active, candidates, incomplete)


if __name__ == "__main__":
    handler, review, *paths = sys.argv[1:]
    inspect(handler, review, paths)
