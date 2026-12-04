"""Inspect Tomcat servlet configuration in operator-supplied descriptors."""

import sys
import xml.etree.ElementTree as ET

from web_xml import read_descriptor, read_descriptor_with_mode


DEFAULT_SERVLET = "org.apache.catalina.servlets.DefaultServlet"
CGI_SERVLET = "org.apache.catalina.servlets.CGIServlet"


def context_links(root):
    if root.tag not in {"Server", "Context"}:
        raise ValueError("unexpected context descriptor")
    enabled = uncertain = 0
    for context in root.iter("Context"):
        uncertain += bool({"allowLinking", "aliases"}.intersection(context.attrib))
        for resources in context.findall("Resources"):
            setting = resources.get("allowLinking", "false").lower()
            enabled += setting == "true"
            uncertain += setting not in {"true", "false"} or bool(list(resources))
    return enabled, uncertain


def inspect_configuration(paths, mode, complete):
    checked = findings = incomplete = 0
    for path in paths:
        try:
            root, permissions = read_descriptor_with_mode(path)
            if mode == "links":
                enabled, uncertain = context_links(root)
                findings += enabled
                incomplete += uncertain
            else:
                name = root.tag.rsplit("}", 1)[-1]
                if name not in {"Server", "Context", "web-app", "web-fragment"}:
                    raise ValueError("unexpected descriptor root")
                contains_jdbc = any(
                    resource.tag.rsplit("}", 1)[-1] in {"Resource", "ResourceLink", "resource-ref"}
                    and (resource.get("type") == "javax.sql.DataSource"
                         or (resource.get("name") or "").startswith("jdbc/")
                         or any(child.tag.rsplit("}", 1)[-1] == "res-type"
                                and (child.text or "").strip() == "javax.sql.DataSource" for child in resource))
                    for resource in root.iter()
                )
                findings += bool(contains_jdbc and permissions & 0o077)
            checked += 1
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1
    verdict = "VULNERABLE" if findings else "GOOD" if complete and checked and not incomplete else "MANUAL"
    return verdict, checked, findings, incomplete


def inspect_ldap(paths, complete):
    checked = realms = incomplete = 0
    for path in paths:
        try:
            root = read_descriptor(path)
            if root.tag not in {"Server", "Context"}:
                raise ValueError("unexpected realm descriptor")
            realms += sum(
                realm.get("className", "").rsplit(".", 1)[-1] == "JNDIRealm"
                for realm in root.iter("Realm")
            )
            checked += 1
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1
    verdict = "GOOD" if complete and checked and not (realms or incomplete) else "MANUAL"
    return verdict, checked, realms, incomplete


def inspect_contexts(paths, complete):
    checked = contexts = incomplete = 0
    for path in paths:
        try:
            root = read_descriptor(path)
            if root.tag not in {"Server", "Context"}:
                raise ValueError("unexpected Context descriptor")
            contexts += sum(bool(context.get("docBase") or context.get("path"))
                            for context in root.iter("Context"))
            checked += 1
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1
    verdict = "GOOD" if complete and checked and not (contexts or incomplete) else "MANUAL"
    return verdict, checked, contexts, incomplete


def inspect_ssi(paths, complete):
    checked = enabled = incomplete = 0
    for path in paths:
        try:
            root = read_descriptor(path)
            tag = root.tag.rsplit("}", 1)[-1]
            if tag not in {"web-app", "web-fragment"}:
                raise ValueError("unexpected servlet descriptor")
            namespace = root.tag[:-len(tag)]
            for kind, implementation in (("servlet", "SSIServlet"), ("filter", "SSIFilter")):
                name_tag = namespace + kind + "-name"
                class_tag = namespace + kind + "-class"
                names = {
                    item.findtext(name_tag, "").strip()
                    for item in root.findall(namespace + kind)
                    if item.findtext(class_tag, "").strip() == "org.apache.catalina.ssi." + implementation
                }
                mapped = {
                    item.findtext(name_tag, "").strip()
                    for item in root.findall(namespace + kind + "-mapping")
                    if any((child.text or "").strip() for child in item
                           if child.tag in {namespace + "url-pattern", namespace + "servlet-name"})
                }
                enabled += len((names & mapped) - {""})
                incomplete += len(names - mapped)
            checked += 1
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1
    verdict = "VULNERABLE" if enabled else "GOOD" if complete and checked and not incomplete else "MANUAL"
    return verdict, checked, enabled, incomplete


def inspect(paths, mode, complete):
    checked = incomplete = enabled = 0
    default_names = {"default"}
    custom_default = False
    cgi_names = {"cgi"}
    mappings = set()
    listing_settings = []

    for path in paths:
        try:
            root = read_descriptor(path)
            if root.tag.rsplit("}", 1)[-1] not in {"web-app", "web-fragment"}:
                raise ValueError("unexpected descriptor root")
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1
            continue

        checked += 1
        namespace = root.tag[:-len(root.tag.rsplit("}", 1)[-1])]

        def field(element, name):
            return element.findtext(namespace + name, default="").strip()

        for servlet in root.findall(namespace + "servlet"):
            name = field(servlet, "servlet-name")
            servlet_class = field(servlet, "servlet-class")
            if name and servlet_class == DEFAULT_SERVLET:
                default_names.add(name)
            elif name == "default" and servlet_class:
                custom_default = True
            if name and servlet_class == CGI_SERVLET:
                cgi_names.add(name)
            for parameter in servlet.findall(namespace + "init-param"):
                if field(parameter, "param-name") == "listings":
                    listing_settings.append((name, field(parameter, "param-value").lower()))

        for mapping in root.findall(namespace + "servlet-mapping"):
            if field(mapping, "url-pattern"):
                mappings.add(field(mapping, "servlet-name"))

    if mode == "listings":
        disabled = 0
        for name, value in listing_settings:
            if name in default_names:
                enabled += value == "true"
                disabled += value == "false"
                incomplete += value not in {"true", "false"}
        if custom_default and any(name == "default" for name, _ in listing_settings):
            incomplete += 1
        if complete and enabled and not (disabled or incomplete):
            return "VULNERABLE", checked, enabled, incomplete
    elif mode == "mappings":
        return ("GOOD" if complete and checked and not incomplete and not mappings else "MANUAL",
                checked, len(mappings), incomplete)
    else:
        enabled = len(cgi_names & mappings)

    verdict = "GOOD" if complete and checked and not (enabled or incomplete) else "MANUAL"
    return verdict, checked, enabled, incomplete


if __name__ == "__main__":
    mode, scope, *paths = sys.argv[1:]
    if mode == "ldap":
        print(*inspect_ldap(paths, scope == "complete"))
    elif mode == "contexts":
        print(*inspect_contexts(paths, scope == "complete"))
    elif mode == "ssi":
        print(*inspect_ssi(paths, scope == "complete"))
    else:
        analyse = inspect_configuration if mode in {"links", "datasources"} else inspect
        print(*analyse(paths, mode, scope == "complete"))
