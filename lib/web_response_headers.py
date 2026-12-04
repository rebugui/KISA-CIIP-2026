"""Classify server metadata in saved HTTP response header blocks."""

import re
import sys

from webtob_directory_indexing import read_config


STATUS = re.compile(r"HTTP/(?:1\.[01]|[23](?:\.0)?) ([1-5][0-9]{2})(?: [^\n]*)?")
CONNECT_RESPONSE = re.compile(r"HTTP/1\.[01] 200 Connection established[ \t]*", re.IGNORECASE)
HEADER = re.compile(r"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([^\n]*)")
DISCLOSURE = re.compile(
    r"/[vV]?\d|\b\d+(?:\.\d+)+\b|"
    r"\b(?:linux|windows|ubuntu|debian|centos|rhel|sunos|solaris|freebsd|aix|libc|x86_64|aarch64)\b",
    re.IGNORECASE,
)
RUNTIME = re.compile(r"\b(?:jeus|webtob|servlet|jsp|java|php|asp\.net)\b", re.IGNORECASE)
VERSION_HEADERS = {"x-aspnet-version", "x-aspnetmvc-version", "x-runtime-version"}
SERVER_HEADERS = VERSION_HEADERS | {"server", "x-powered-by"}


def inspect_header_block(block):
    status, *lines = block.split("\n")
    match = STATUS.fullmatch(status)
    if not match:
        raise ValueError("invalid status line")
    exposed = unknown = 0
    for line in lines:
        field = HEADER.fullmatch(line)
        if not field:
            raise ValueError("invalid header field")
        name, value = field[1].lower(), field[2].strip()
        if name not in SERVER_HEADERS or not value:
            continue
        if DISCLOSURE.search(value) or name in VERSION_HEADERS:
            exposed += 1
        elif name == "x-powered-by":
            if RUNTIME.search(value):
                exposed += 1
            else:
                unknown += 1
    return match[1], exposed, unknown


def inspect_snapshot(text):
    text = text.replace("\r\n", "\n")
    if text.endswith("\n\n"):
        text = text.rstrip("\n") + "\n\n"
    *blocks, remainder = text.split("\n\n")
    incomplete = bool(remainder)
    classes = set()
    exposed = unknown = 0
    for block in blocks:
        try:
            if "\r" in block:
                raise ValueError("malformed header block")
            status, disclosed, unresolved = inspect_header_block(block)
            if CONNECT_RESPONSE.fullmatch(block.partition("\n")[0]):
                continue
        except ValueError:
            incomplete = True
            continue
        classes.add(status[0])
        exposed += disclosed
        unknown += unresolved
    return exposed, bool(not incomplete and "2" in classes and classes & {"4", "5"} and not unknown)


def inspect(paths):
    checked = exposed = incomplete = 0
    for path in paths:
        try:
            reported, complete = inspect_snapshot(read_config(path))
            checked += 1
            exposed += reported
            incomplete += not complete
        except (OSError, ValueError):
            incomplete += 1
    verdict = "VULNERABLE" if exposed else "MANUAL" if incomplete or not checked else "GOOD"
    print(verdict, checked, exposed, incomplete)


if __name__ == "__main__":
    inspect(sys.argv[1:])
