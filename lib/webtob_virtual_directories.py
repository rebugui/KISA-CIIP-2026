"""Compare defined WebtoB aliases with approved virtual directories."""

import sys

from web_aliases import structured_alias_records
from webtob_directory_indexing import is_structured_config, load_structured_config, node_properties, read_config


def validate_record(record):
    if (len(record) != 3 or not all(record) or not record[1].startswith("/") or
        any(any(ord(char) < 32 or ord(char) == 127 for char in value) for value in record)):
        raise ValueError("invalid virtual directory record")
    return record


def legacy_alias_records(text):
    node_properties(text, set())
    rows = node_properties(text, {"URI", "REALPATH"}, "*ALIAS", required=False, include_name=True)
    records = {validate_record((row["_name"], row["URI"], row["REALPATH"])) for row in rows}
    if len({row[0] for row in records}) != len(rows):
        raise ValueError("duplicate alias definition")
    return records


def inspect(policy, paths):
    checked = declared = excess = incomplete = 0
    approved = None
    if policy:
        try:
            approved = {validate_record(tuple(line.split("\t"))) for line in read_config(policy).splitlines()}
        except (OSError, ValueError):
            print("MANUAL 0 0 0 1")
            return
    for path in paths:
        try:
            text = read_config(path)
            if is_structured_config(path, text):
                records = structured_alias_records(load_structured_config(path, text), include_unreferenced=True)
            else:
                records = legacy_alias_records(text)
            checked += 1
            declared += len(records)
            if approved is not None:
                excess += len(records - approved)
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
            incomplete += 1
    verdict = "VULNERABLE" if excess else (
        "MANUAL" if incomplete or not checked or (declared and approved is None) else "GOOD"
    )
    print(verdict, checked, declared, excess, incomplete)


if __name__ == "__main__":
    policy, *paths = sys.argv[1:]
    inspect(policy, paths)
