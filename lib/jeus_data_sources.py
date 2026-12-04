"""Review permissions and JNDI references without emitting connection data."""

import sys
import xml.etree.ElementTree as ET

from web_xml import matching_children, read_descriptor_with_mode
from webtob_directory_indexing import read_config


def identifier(element, prefix, key):
    fields = list(matching_children(element, prefix, key))
    if len(fields) > 1 or (fields and len(fields[0])):
        raise ValueError("invalid data source identifier field")
    return (fields[0].text or "").strip() if fields else ""


def jndi_name(element, prefix, keys):
    names = [identifier(element, prefix, key) for key in keys]
    for name in names:
        if name:
            return name
    raise ValueError("data source identifier missing")


def application_bindings(root, prefix, domain_names):
    jdbc_prefixes = ("jdbc/", "/jdbc/", "java:comp/env/jdbc/")
    records = set()
    incomplete = False
    for reference in root:
        name = reference.tag.rsplit("}", 1)[-1]
        if name not in ("res-ref", "res-env-ref"):
            continue
        try:
            if reference.tag != prefix + name:
                raise ValueError("unexpected resource reference namespace")
            bindings = list(matching_children(reference, prefix, "jndi-info"))
            if not bindings:
                raise ValueError("resource binding missing")
        except ValueError:
            incomplete = True
            continue
        for binding in bindings:
            try:
                logical = identifier(binding, prefix, "ref-name")
                export = identifier(binding, prefix, "export-name")
                if not (logical or export):
                    raise ValueError("resource binding has no identifier")
                if logical.startswith(jdbc_prefixes) or export.startswith(jdbc_prefixes) or export in domain_names:
                    if not export:
                        raise ValueError("data source export name missing")
                    records.add(export)
            except ValueError:
                incomplete = True
    return records, incomplete


def inspect_descriptor(root, root_name, domain_names):
    prefix = root.tag[:-len(root_name)]
    records = []
    identifiers = ("export-name", "jndi-name", "data-source-id")
    scope = matching_children(root, prefix, "resources") if root_name == "domain" else [root]
    for parent in scope:
        for source in matching_children(parent, prefix, "data-source", "datasource", "cluster-data-source"):
            definitions = list(matching_children(source, prefix, "database", "cluster-ds"))
            if definitions:
                if len(definitions) != len(source):
                    raise ValueError("mixed data source layouts")
                records.extend(jndi_name(entry, prefix, identifiers) for entry in definitions)
            elif len(source) or (source.text or "").strip() or source.tag != prefix + "data-source":
                records.append(jndi_name(source, prefix, identifiers))
    distinct = set(records)
    if root_name == "domain" and len(distinct) != len(records):
        raise ValueError("duplicate data source definitions")
    if root_name == "jeus-web-dd":
        bindings, incomplete = application_bindings(root, prefix, domain_names)
        return distinct | bindings, incomplete
    return distinct, False


def inspect(policy, domain, applications):
    checked = exposed = excess = incomplete = 0
    domain_names = set()
    try:
        approved = set(read_config(policy).splitlines())
        if any(not value or value != value.strip() for value in approved):
            raise ValueError("invalid approved resource name")
    except (OSError, ValueError):
        approved = None
        incomplete += 1

    for path, root_name in [(domain, "domain"), *((app, "jeus-web-dd") for app in applications)]:
        try:
            root, mode = read_descriptor_with_mode(path)
            if root.tag not in {root_name, "{http://www.tmaxsoft.com/xml/ns/jeus}" + root_name}:
                raise ValueError("unexpected JEUS descriptor")
            unsafe = bool(mode & 0o7177)
            exposed += unsafe and root_name == "domain"
            records, partial = inspect_descriptor(root, root_name, domain_names)
            if root_name == "domain":
                domain_names = records
            checked += not partial
            incomplete += partial
            exposed += unsafe and root_name != "domain" and bool(records)
            if approved is not None:
                excess += len(records - approved)
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1

    verdict = "VULNERABLE" if exposed or excess else "MANUAL" if incomplete or not checked else "GOOD"
    print(verdict, checked, exposed, excess, incomplete)


if __name__ == "__main__":
    policy, domain, *applications = sys.argv[1:]
    inspect(policy, domain, applications)
