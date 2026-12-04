"""Compare supplied JEUS servlet descriptors with application-specific approvals."""

import sys
import xml.etree.ElementTree as ET

from web_xml import read_descriptor
from webtob_directory_indexing import read_config


SERVLET_NAMESPACES = {
    "",
    "{http://java.sun.com/xml/ns/j2ee}",
    "{http://java.sun.com/xml/ns/javaee}",
    "{http://xmlns.jcp.org/xml/ns/javaee}",
    "{https://jakarta.ee/xml/ns/jakartaee}",
}


def approved_mappings(path):
    records = set()
    for line in read_config(path).splitlines():
        fields = tuple(line.split("\t"))
        if len(fields) != 2 or not fields[0] or fields in records:
            raise ValueError("invalid approval record")
        records.add(fields)
    return records


def descriptor_mappings(path):
    root = read_descriptor(path)
    name = root.tag.rsplit("}", 1)[-1]
    prefix = root.tag[:-len(name)]
    if name not in {"web-app", "web-fragment"} or prefix not in SERVLET_NAMESPACES:
        raise ValueError("unsupported servlet descriptor")
    records = set()
    for mapping in root:
        if mapping.tag.rsplit("}", 1)[-1] != "servlet-mapping":
            continue
        if mapping.tag != prefix + "servlet-mapping":
            raise ValueError("unexpected servlet mapping namespace")
        if any(child.tag.rsplit("}", 1)[-1] in {"servlet-name", "url-pattern"}
               and child.tag not in {prefix + "servlet-name", prefix + "url-pattern"}
               for child in mapping):
            raise ValueError("unexpected mapping field namespace")
        names = mapping.findall(prefix + "servlet-name")
        patterns = mapping.findall(prefix + "url-pattern")
        if len(names) != 1 or len(names[0]) or not patterns or not (names[0].text or "").strip():
            raise ValueError("incomplete servlet mapping")
        for pattern in patterns:
            value = (pattern.text or "").strip()
            if len(pattern) or (value and not value.startswith(("/", "*."))):
                raise ValueError("invalid servlet mapping")
            records.add((names[0].text.strip(), value))
    return records


def inspect(policy, descriptors):
    checked = total = excess = incomplete = 0
    try:
        allowed = approved_mappings(policy)
    except (OSError, ValueError):
        print("MANUAL 0 0 0 1")
        return

    for path in descriptors:
        try:
            records = descriptor_mappings(path)
            checked += 1
            total += len(records)
            excess += len(records - allowed)
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1
    verdict = "VULNERABLE" if excess else "MANUAL" if incomplete or not checked else "GOOD"
    print(verdict, checked, total, excess, incomplete)


if __name__ == "__main__":
    policy, *descriptors = sys.argv[1:]
    inspect(policy, descriptors)
