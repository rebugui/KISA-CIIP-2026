"""List deployment directories from a Tomcat server descriptor."""

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from web_xml import read_descriptor


def usable_path(value):
    return bool(value and "${" not in value and value.isprintable())


def context_evidence(context, deployment, reference):
    if context.tag != "Context":
        return "UNRESOLVED"
    value = context.get("docBase")
    if value is None:
        return None
    if not usable_path(value):
        return "UNRESOLVED"
    deployed = deployment / value
    try:
        location = deployed.resolve(strict=True)
        for name in ("docs", "examples", "ROOT"):
            original = reference / name
            if original.exists() and location.samefile(original):
                return "DEFAULT_CONTEXT"
    except (OSError, RuntimeError):
        return "UNRESOLVED"
    app_base = deployment.resolve()
    if location != app_base and app_base not in location.parents:
        return "UNRESOLVED"
    return None


def app_bases(base, reference):
    root = read_descriptor(base / "conf/server.xml")
    engines = root.findall("./Service/Engine")
    if root.tag != "Server" or not any(engine.findall("Host") for engine in engines):
        raise ValueError("Tomcat host inventory unavailable")
    for engine in engines:
        for host in engine.findall("Host"):
            value = host.get("appBase", "webapps")
            if not usable_path(value):
                yield "UNRESOLVED"
                continue
            deployment = base / value
            yield str(deployment)
            contexts = host.findall("Context")
            names = (engine.get("name"), host.get("name"))
            xml_base = host.get("xmlBase")
            if xml_base is not None and not usable_path(xml_base):
                yield "UNRESOLVED"
            elif xml_base is not None or all(usable_path(name) for name in names):
                directory = base / xml_base if xml_base is not None else base / "conf" / names[0] / names[1]
                try:
                    for descriptor in directory.iterdir():
                        if descriptor.suffix == ".xml":
                            try:
                                contexts.append(read_descriptor(descriptor))
                            except (OSError, ValueError, ET.ParseError):
                                yield "UNRESOLVED"
                except FileNotFoundError:
                    if xml_base is not None:
                        yield "UNRESOLVED"
                except OSError:
                    yield "UNRESOLVED"
            for context in contexts:
                evidence = context_evidence(context, deployment, reference)
                if evidence is not None:
                    yield evidence


if __name__ == "__main__":
    try:
        base = Path(sys.argv[1])
        if not base.is_absolute() or base == Path("/"):
            raise ValueError("invalid CATALINA_BASE")
        for directory in dict.fromkeys(app_bases(base, Path(sys.argv[2]) / "webapps.dist")):
            print(directory)
    except (OSError, ValueError, ET.ParseError):
        sys.exit(1)
