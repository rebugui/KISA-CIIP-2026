"""Evaluate access-policy copies without opening connections or following config paths."""

import ipaddress
import os
import re
import stat
import sys


MAX_SIZE = 8 * 1024 * 1024


def read_lines(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("not a configuration file")
        data = handle.read(MAX_SIZE + 1)
    if len(data) > MAX_SIZE:
        raise ValueError("configuration exceeds supported size")
    return [
        line.split("#", 1)[0].strip()
        for line in data.decode("utf-8-sig").splitlines()
    ]


def properties(path):
    parsed = {}
    for line in read_lines(path):
        if not line:
            continue
        key, separator, value = line.partition("=")
        key = key.strip().upper()
        if not separator or not re.fullmatch(r"[A-Z0-9_]+", key) or key.startswith("INCLUDE"):
            raise ValueError("unsupported configuration line")
        value = value.strip()
        if value.startswith(('"', "'")):
            if len(value) < 2 or value[0] != value[-1]:
                raise ValueError("unterminated quoted value")
            value = value[1:-1]
        if key == "NET_CONN_IP_STACK" or key.startswith(("ACCESS_LIST", "LSNR_INVITED_IP", "LSNR_DENIED_IP")):
            parsed.setdefault(key, []).append(value)
    return parsed


def evaluate_altibase(settings, external, families):
    if set(settings) - {"ACCESS_LIST", "ACCESS_LIST_FILE"}:
        raise ValueError("unexpected Altibase access property")
    references = settings.get("ACCESS_LIST_FILE", [])
    if len(references) > 1 or bool(references and references[0]) != bool(external):
        raise ValueError("external ACL evidence is missing or ambiguous")
    if external and not references[0].startswith("/"):
        raise ValueError("Altibase ACL path must be absolute")
    entries = read_lines(external) if external else settings.get("ACCESS_LIST", [])
    entries = [entry for entry in entries if entry]
    if len(entries) > 1024:
        raise ValueError("too many ACL entries")

    rules = []
    for entry in entries:
        fields = [field.strip() for field in entry.split(",")]
        if len(fields) not in (3, 4) or fields[0].lower() not in {"permit", "deny"}:
            raise ValueError("unsupported ACL rule")
        if len(fields) == 4 and not re.fullmatch(r"[0-9]+", fields[3]):
            raise ValueError("unsupported ACL connection limit")
        operation, address, mask = fields[:3]
        network = ipaddress.ip_network(f"{address}/{mask}", strict=False)
        # Altibase applies dotted masks as written. ipaddress also accepts inverse masks.
        if network.version == 4 and str(network.netmask) != mask:
            raise ValueError("Altibase IPv4 requires a dotted subnet mask")
        rules.append((operation.lower() == "permit", network))

    rule_order = os.environ.get("CIIP_ALTIBASE_ACCESS_RULE_ORDER", "")
    if rule_order not in {"", "first-match", "permit-priority"}:
        raise ValueError("unknown Altibase access rule order")
    ordered = evaluate_altibase_rules(rules, families)
    if rule_order == "first-match":
        return ordered, len(rules)
    prioritized = evaluate_altibase_rules(sorted(rules, key=lambda rule: not rule[0]), families)
    if rule_order == "permit-priority":
        return prioritized, len(rules)
    return (ordered if ordered == prioritized else "MANUAL"), len(rules)


def evaluate_altibase_rules(rules, families):
    # Addresses not matched by any rule are allowed.
    for version, bits in families:
        pending = [(0, (1 << bits) - 1)]
        denied = False
        effective_permits = []
        for permit, network in rules:
            if network.version != version:
                continue
            start, end = int(network.network_address), int(network.broadcast_address)
            remainder = []
            matched = False
            for low, high in pending:
                if high < start or low > end:
                    remainder.append((low, high))
                    continue
                matched = True
                denied |= not permit
                if low < start:
                    remainder.append((low, start - 1))
                if end < high:
                    remainder.append((end + 1, high))
            if permit and matched:
                effective_permits.append(network)
            pending = remainder
        # Collect the original ranges of reachable permit rules to identify
        # default-allow policies written as several ranges with deny exceptions.
        if not denied or pending or any(
            network.prefixlen == 0 for network in ipaddress.collapse_addresses(effective_permits)
        ):
            return "VULNERABLE"
    return "GOOD"


def evaluate_tibero(settings, external, families):
    if set(settings) - {"LSNR_INVITED_IP", "LSNR_INVITED_IP_FILE",
                        "LSNR_DENIED_IP", "LSNR_DENIED_IP_FILE"}:
        raise ValueError("unexpected Tibero access property")
    if any(len(values) != 1 for values in settings.values()):
        raise ValueError("duplicate parameters")
    invited = settings.get("LSNR_INVITED_IP", [""])[0]
    file_reference = settings.get("LSNR_INVITED_IP_FILE", [""])[0]
    if (invited and file_reference) or bool(file_reference) != bool(external):
        raise ValueError("invited IP evidence is missing or ambiguous")
    if len(invited) > 255:
        raise ValueError("inline Tibero invited IP list exceeds 255 characters")
    if external:
        if not file_reference.startswith("/"):
            raise ValueError("Tibero invited IP file path must be absolute")
        entries = [entry for line in read_lines(external) for entry in line.split(";")]
    elif invited:
        entries = invited.split(";")
    else:
        return ("MANUAL" if any(values[0] for values in settings.values()) else "VULNERABLE"), 0
    networks = []
    for entry in entries:
        entry = entry.strip()
        if not entry:
            continue
        _, separator, prefix = entry.partition("/")
        if separator and not re.fullmatch(r"[0-9]+", prefix):
            raise ValueError("Tibero ACL requires a numeric prefix")
        networks.append(ipaddress.ip_network(entry, strict=False))
    if not networks:
        raise ValueError("empty invited list")
    for version, _ in families:
        candidates = [net for net in networks if net.version == version]
        if any(network.prefixlen == 0 for network in ipaddress.collapse_addresses(candidates)):
            return "VULNERABLE", len(networks)
    return "GOOD", len(networks)


def main(product, scope, config, external=None):
    families = {"ipv4": [(4, 32)], "ipv6": [(6, 128)], "both": [(4, 32), (6, 128)]}
    evaluator = {"Altibase": evaluate_altibase, "Tibero": evaluate_tibero}
    try:
        settings = properties(config)
        stack = settings.pop("NET_CONN_IP_STACK", [])
        if product == "Altibase" and stack:
            stack_scopes = {"0": "ipv4", "1": "both", "2": "ipv6"}
            if len(stack) != 1 or stack_scopes[stack[0]] != scope:
                raise ValueError("scope does not match Altibase NET_CONN_IP_STACK")
        verdict, count = evaluator[product](settings, external, families[scope])
    except (KeyError, OSError, ValueError):
        verdict, count = "MANUAL", 0
    print(verdict, count)


if __name__ == "__main__":
    main(*sys.argv[1:])
