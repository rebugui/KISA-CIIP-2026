"""Classify storage algorithms without exposing credential data."""

import base64
import binascii
import re
import sys
import xml.etree.ElementTree as ET

from jeus_admin_accounts import effective_admins
from web_xml import matching_children


def classify(value):
    if not value:
        return "WEAK"
    if not value.startswith("{"):
        return "UNKNOWN" if value.startswith("$") else "WEAK"
    match = re.fullmatch(r"\{([A-Za-z0-9-]+)\}(.+)", value)
    if not match:
        return "UNKNOWN"
    algorithm = re.sub(r"^(S?SHA)-(?=[0-9])", r"\1", match[1].upper())
    payload = match[2]
    if algorithm in {"BASE64", "MD5", "SMD5", "SHA1", "SSHA1", "DES", "DESEDE"}:
        return "WEAK"
    if algorithm not in {"SHA", "SHA256", "SHA384", "SHA512", "SSHA256", "SSHA384", "SSHA512"}:
        return "UNKNOWN"
    try:
        decoded = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return "UNKNOWN"
    if base64.b64encode(decoded).decode("ascii") != payload:
        return "UNKNOWN"
    size = len(decoded)
    if algorithm == "SHA":
        return "WEAK" if size == 20 else "UNKNOWN"
    digest_bytes = int(algorithm[-3:]) // 8
    valid_size = size > digest_bytes if algorithm.startswith("SSHA") else size == digest_bytes
    return "STRONG" if valid_size else "UNKNOWN"


def inspect(descriptor, administrators):
    counts = dict.fromkeys(("STRONG", "WEAK", "UNKNOWN"), 0)
    try:
        prefix, admins = effective_admins(descriptor, administrators)
        for user in admins.values():
            try:
                values = list(matching_children(user, prefix, "password"))
            except ValueError:
                counts["UNKNOWN"] += 1
                continue
            setting = "UNKNOWN"
            if len(values) == 1 and not len(values[0]):
                setting = classify((values[0].text or "").strip())
            counts[setting] += 1
    except (OSError, ValueError, ET.ParseError):
        counts["UNKNOWN"] += 1

    verdict = "VULNERABLE" if counts["WEAK"] else "MANUAL" if counts["UNKNOWN"] else "GOOD"
    print(verdict, *counts.values())


if __name__ == "__main__":
    inspect(*sys.argv[1:])
