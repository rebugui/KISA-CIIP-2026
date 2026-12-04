"""Count known Tomcat management account names without exporting credentials."""

import sys
import xml.etree.ElementTree as ET

from web_xml import read_descriptor


DEFAULT_NAMES = {"admin", "tomcat", "root"}
MANAGEMENT_ROLES = {
    "manager", "manager-gui", "manager-script", "manager-jmx", "manager-status",
    "admin", "admin-gui", "admin-script",
}


def values(entry, attribute):
    return {name.strip() for name in entry.get(attribute, "").split(",") if name.strip()}


def management_users(path):
    root = read_descriptor(path)
    if root.tag.rsplit("}", 1)[-1] != "tomcat-users":
        raise ValueError("unexpected user database root")
    namespace = root.tag[:-len("tomcat-users")]
    groups = {group.get("groupname") or group.get("name"): values(group, "roles")
              for group in root.findall(namespace + "group")}
    for user in root.findall(namespace + "user"):
        username = user.get("username") or user.get("name", "")
        roles = values(user, "roles")
        for name in values(user, "groups"):
            roles.update(groups.get(name, ()))
        if roles & MANAGEMENT_ROLES:
            yield username, user.get("password")


def inspect(path):
    return sum(username.lower() in DEFAULT_NAMES for username, _ in management_users(path))


def password_inventory(path):
    total = missing = 0
    for _, password in management_users(path):
        total += 1
        missing += not password
    return total, missing


def handler_inventory(paths):
    modern = legacy = unknown = 0
    for path in paths:
        root = read_descriptor(path)
        if root.tag not in {"Server", "Context"}:
            raise ValueError("unexpected Realm descriptor")
        for realm in root.iter("Realm"):
            for handler in realm.findall("CredentialHandler"):
                algorithm = handler.get("algorithm", "").upper()
                if handler.get("className") != "org.apache.catalina.realm.MessageDigestCredentialHandler":
                    unknown += 1
                elif algorithm in {"SHA-256", "SHA-384", "SHA-512"}:
                    modern += 1
                elif algorithm in {"MD5", "SHA", "SHA-1"}:
                    legacy += 1
                else:
                    unknown += 1
    return modern, legacy, unknown


if __name__ == "__main__":
    try:
        if sys.argv[1] == "--handler-inventory":
            print(*handler_inventory(sys.argv[2:]))
        elif sys.argv[1] == "--password-inventory":
            print(*password_inventory(sys.argv[2]))
        else:
            print(inspect(sys.argv[1]))
    except (OSError, ValueError, ET.ParseError):
        sys.exit(1)
