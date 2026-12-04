"""Inspect effective JEUS web descriptor copies supplied by the operator."""

import sys
import xml.etree.ElementTree as ET

from web_xml import read_descriptor


NAMESPACE = "{http://www.tmaxsoft.com/xml/ns/jeus}"


def inspect_descriptor(path):
    root = read_descriptor(path)
    if root.tag not in ("jeus-web-dd", NAMESPACE + "jeus-web-dd"):
        raise ValueError("unexpected descriptor root")

    prefix = root.tag[:-len("jeus-web-dd")]
    settings = [child for child in root if child.tag.rsplit("}", 1)[-1] == "allow-indexing"]
    if not settings:
        return False
    if len(settings) != 1:
        raise ValueError("ambiguous indexing configuration")

    setting = settings[0]
    if setting.tag != prefix + "allow-indexing" or setting.attrib:
        raise ValueError("unexpected indexing namespace or attribute")
    value = (setting.text or "").strip()
    if not len(setting) and value in ("", "true", "false"):
        return value == "true"
    if not value and len(setting) and all(
        entry.tag == prefix + "directory"
        and not len(entry)
        and not entry.attrib
        and not (entry.tail or "").strip()
        and (entry.text or "").strip().startswith("/")
        and (entry.text or "").strip().endswith("/")
        for entry in setting
    ):
        return True
    raise ValueError("unsupported indexing configuration")


def main(paths):
    checked = enabled = incomplete = 0
    for path in paths:
        try:
            enabled += inspect_descriptor(path)
            checked += 1
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1
    verdict = "VULNERABLE" if enabled else "MANUAL" if incomplete or not checked else "GOOD"
    print(verdict, checked, enabled, incomplete)


if __name__ == "__main__":
    main(sys.argv[1:])
