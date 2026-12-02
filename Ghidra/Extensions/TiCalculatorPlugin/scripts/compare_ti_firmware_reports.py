#!/usr/bin/env python3
"""Compare two reports produced by ExportTiFirmwareReport."""

import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path


def read_report(path):
    metadata = {}
    observations = defaultdict(set)
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t", quoting=csv.QUOTE_NONE)
        if reader.fieldnames != ["section", "key", "target", "detail"]:
            raise ValueError(f"{path} has an invalid report header")
        for row in reader:
            if any(value is None for value in row.values()) or None in row:
                raise ValueError(f"{path} has a malformed report row")
            section, key, target, detail = (row[column] for column in reader.fieldnames)
            if section == "meta":
                metadata[key] = target
            else:
                observations[section, key].add((target, detail))
    if metadata.get("schema") != "1" or not all(
        field in metadata for field in ("family", "model", "sha256")
    ):
        raise ValueError(f"{path} has missing or unsupported report metadata")
    return metadata, observations


def compare(before, after):
    old_meta, old = read_report(before)
    new_meta, new = read_report(after)
    if old_meta["family"] != new_meta["family"]:
        raise ValueError("Choose reports from the same firmware family")
    changes = []
    for section, key in sorted(old.keys() | new.keys()):
        first = old.get((section, key), set())
        second = new.get((section, key), set())
        if first != second:
            changes.append({
                "section": section,
                "key": key,
                "before": [dict(target=target, detail=detail) for target, detail in sorted(first)],
                "after": [dict(target=target, detail=detail) for target, detail in sorted(second)],
            })
    return {"before": old_meta, "after": new_meta, "changes": changes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(compare(args.before, args.after), indent=2))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
