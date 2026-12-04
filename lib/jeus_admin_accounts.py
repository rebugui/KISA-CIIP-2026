"""Compare effective JEUS console memberships with the account descriptor."""

import re
import sys
import xml.etree.ElementTree as ET

from jeus_directory_indexing import NAMESPACE
from web_xml import matching_children, read_descriptor
from webtob_directory_indexing import read_config


COMMON_NAMES = re.compile(r"(?:administrator|admin|root|jeus|manager|superuser)(?:[_.-]?\d+)?",
                          re.IGNORECASE)


def account_entries(path):
    root = read_descriptor(path)
    if root.tag not in ("accounts", NAMESPACE + "accounts"):
        raise ValueError("unsupported descriptor")
    prefix = root.tag[:-len("accounts")]
    users_sections = list(matching_children(root, prefix, "users"))
    if len(users_sections) != 1:
        raise ValueError("expected one users section for administrator evidence")
    accounts = {}
    for user in matching_children(users_sections[0], prefix, "user"):
        elements = list(matching_children(user, prefix, "name"))
        if len(elements) != 1 or len(elements[0]):
            raise ValueError("invalid user name")
        name = (elements[0].text or "").strip()
        if not name or name in accounts:
            raise ValueError("empty or duplicate user name")
        accounts[name] = user
    return prefix, accounts


def effective_admins(descriptor, administrators):
    prefix, accounts = account_entries(descriptor)
    admins = read_config(administrators).splitlines()
    if not admins or len(admins) != len(set(admins)) or not set(admins) <= accounts.keys():
        raise ValueError("incomplete effective membership evidence")
    return prefix, {name: accounts[name] for name in admins}


def inspect(descriptor, administrators):
    try:
        _, admins = effective_admins(descriptor, administrators)
        weak = sum(bool(COMMON_NAMES.fullmatch(name)) for name in admins)
        print("VULNERABLE" if weak else "GOOD", len(admins), weak)
    except (OSError, ValueError, ET.ParseError):
        print("MANUAL 0 0")


if __name__ == "__main__":
    inspect(*sys.argv[1:])
