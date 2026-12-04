"""Inspect reverse proxy routing evidence without contacting any upstream."""

import os
import sys
import xml.etree.ElementTree as ET

from web_xml import read_descriptor
from webtob_directory_indexing import is_structured_config, load_structured_config, node_properties, read_config


def route_record(*fields):
    if any(not isinstance(value, str) or not value or
           any(char in value for char in "|\r\n\t") for value in fields):
        raise ValueError("invalid route record")
    return "|".join(fields)


def webtob_routes(path):
    text = read_config(path)
    if not is_structured_config(path, text):
        node_properties(text, set())
        rules = node_properties(text, {"PATHPREFIX", "SERVERADDRESS"},
                                "*REVERSE_PROXY", required=False, include_name=True)
        return {route_record(rule["_name"], rule["PATHPREFIX"], rule["SERVERADDRESS"])
                for rule in rules}
    config = load_structured_config(path, text)
    http = config["server"]["http"]
    if not isinstance(http["http_servers"], list) or not http["http_servers"]:
        raise ValueError("missing HTTP listeners")
    groups = {}
    reverse = config.get("destination", {}).get("reverse_proxy", {})
    for group in reverse.get("reverse_proxy_group", []):
        if group["name"] in groups:
            raise ValueError("duplicate backend group")
        groups[group["name"]] = [entry["address"] for entry in group["reverse_proxy_server"]]

    records = set()
    service = config.get("service", {})
    for kind in ("uri", "ext"):
        rules = service.get(kind, config.get(kind, []))
        if not isinstance(rules, list):
            raise ValueError("invalid service route")
        for rule in rules:
            destination = rule["destination"]
            if destination["type"] != "REVERSE_PROXY":
                continue
            match = rule["match"]
            backend = groups[destination["target"]]
            if not backend:
                raise ValueError("missing backend addresses")
            for address in backend:
                records.add(route_record(rule["name"], match["target"], address))
    return records


def jeus_candidates(path):
    root = read_descriptor(path)
    name = root.tag.rsplit("}", 1)[-1]
    if name != "web-app":
        raise ValueError("invalid web descriptor")
    prefix = root.tag[:-len(name)]
    return sum("proxy" in (entry.text or "").lower()
               for entry in root.findall(f"{prefix}servlet/{prefix}servlet-class"))


def tomcat_candidates(path):
    root = read_descriptor(path)
    if root.tag != "Server":
        raise ValueError("invalid Tomcat server descriptor")
    connectors = root.findall("./Service/Connector")
    if not connectors:
        raise ValueError("missing Tomcat connectors")
    return sum(any(connector.get(key) for key in ("proxyName", "proxyPort"))
               for connector in connectors)


def inspect(product, policy_path, paths):
    approved = set()
    checked = observed = excess = incomplete = 0
    if product == "WebtoB" and policy_path:
        try:
            for line in read_config(policy_path).splitlines():
                if line.count("|") != 2:
                    raise ValueError("invalid approval record")
                approved.add(route_record(*line.split("|")))
        except (OSError, ValueError):
            print("MANUAL 0 0 0 1")
            return
    for path in paths:
        try:
            if product == "JEUS":
                observed += jeus_candidates(path)
            elif product == "Tomcat":
                observed += tomcat_candidates(path)
            else:
                routes = webtob_routes(path)
                observed += len(routes)
                if policy_path:
                    excess += len(routes - approved)
            checked += 1
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError, ET.ParseError):
            incomplete += 1

    reviewed_product = product in {"JEUS", "Tomcat"}
    review = os.environ.get(f"CIIP_{product.upper()}_PROXY_REVIEW", "")
    if excess or (reviewed_product and checked and review == "UNAPPROVED"):
        verdict = "VULNERABLE"
    elif not checked or incomplete:
        verdict = "MANUAL"
    elif ((reviewed_product and review == "APPROVED") or
          (product == "WebtoB" and (policy_path or not observed))):
        verdict = "GOOD"
    else:
        verdict = "MANUAL"
    print(verdict, checked, observed, excess, incomplete)


if __name__ == "__main__":
    product, policy, *paths = sys.argv[1:]
    inspect(product, policy, paths)
