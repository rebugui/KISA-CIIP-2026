"""Read the WebtoB 5 NODE.UpperDirRestrict setting."""

import sys

from webtob_directory_indexing import is_structured_config, node_properties, read_config


def node_settings(text):
    values = [node.get("UPPERDIRRESTRICT", "N").upper()
              for node in node_properties(text, {"UPPERDIRRESTRICT"})]
    if any(value not in {"Y", "N"} for value in values):
        raise ValueError("invalid UpperDirRestrict")
    return values


def main(paths):
    nodes = []
    incomplete = 0
    for path in paths:
        try:
            text = read_config(path)
            if is_structured_config(path, text):
                incomplete += 1
                continue
            nodes.extend(node_settings(text))
        except (OSError, ValueError):
            incomplete += 1
    enabled = nodes.count("Y")
    print(len(nodes), enabled, incomplete)


if __name__ == "__main__":
    main(sys.argv[1:])
