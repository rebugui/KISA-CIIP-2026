"""Inspect upload limits and combine them with reviewed download evidence."""

import re
import sys
import xml.etree.ElementTree as ET

from web_xml import read_descriptor
from webtob_directory_indexing import is_structured_config, load_structured_config, node_properties, read_config


def servlet_limits(path):
    root = read_descriptor(path)
    name = root.tag.rsplit("}", 1)[-1]
    if name != "web-app":
        raise ValueError("invalid Java web descriptor")
    prefix = root.tag[:-len(name)]
    for multipart in root.findall(f"{prefix}servlet/{prefix}multipart-config"):
        fields = {}
        for key in ("max-file-size", "max-request-size"):
            values = multipart.findall(prefix + key)
            if len(values) > 1:
                raise ValueError("duplicate multipart limit")
            value = (values[0].text or "").strip() if values else "-1"
            if not re.fullmatch(r"-?\d{1,19}", value):
                raise ValueError("invalid multipart limit")
            fields[key] = int(value)
        yield (
            "LIMITED" if fields["max-file-size"] > 0 else
            "UNKNOWN" if fields["max-request-size"] > 0 or 0 in fields.values() else
            "UNLIMITED"
        )


def webtob_limits(path):
    text = read_config(path)
    if is_structured_config(path, text):
        node = load_structured_config(path, text)["node"]
        name = node.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 127:
            raise ValueError("missing or invalid WebtoB node name")
        limit = node.get("limit_request_body_size", 0)
        if type(limit) is not int or not 0 <= limit <= 2_147_483_647:
            raise ValueError("invalid request body limit")
        yield "LIMITED" if limit else "UNLIMITED"
        return

    keys = {"LIMITREQUESTBODY", "MAXDECHUNKSIZE"}
    for node in node_properties(text, keys):
        body = node.get("LIMITREQUESTBODY", "0")
        chunked = node.get("MAXDECHUNKSIZE", "0")
        if not all(re.fullmatch(r"[0-9]{1,19}", value) for value in (body, chunked)):
            raise ValueError("invalid request body or chunk limit")
        yield "UNLIMITED" if int(body) == 0 else "LIMITED" if int(chunked) > 0 else "UNKNOWN"


def inspect(product, download, paths):
    counts = dict.fromkeys(("LIMITED", "UNLIMITED", "UNKNOWN"), 0)
    for path in paths:
        if product == "Apache":
            if re.fullmatch(r"[0-9]{1,19}", path):
                counts["LIMITED" if int(path) else "UNLIMITED"] += 1
            else:
                counts["UNKNOWN"] += 1
            continue
        try:
            limits = list(servlet_limits(path) if product in {"JEUS", "Tomcat"} else webtob_limits(path))
            for limit in limits or ["UNKNOWN"]:
                counts[limit] += 1
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError, ET.ParseError):
            counts["UNKNOWN"] += 1
    if counts["UNLIMITED"] or download == "UNLIMITED":
        verdict = "VULNERABLE"
    elif counts["LIMITED"] and not counts["UNKNOWN"] and download in {"LIMITED", "DISABLED"}:
        verdict = "GOOD"
    else:
        verdict = "MANUAL"
    print(verdict, *counts.values())


if __name__ == "__main__":
    product, download, *paths = sys.argv[1:]
    inspect(product, download, paths)
