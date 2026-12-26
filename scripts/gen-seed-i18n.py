#!/usr/bin/env python3
"""Generate db/seed_i18n_zh_en.json for the one-time zh->en seed migration.

Usage: gen-seed-i18n.py OLD_SNAPSHOT.json NEW_SNAPSHOT.json > db/seed_i18n_zh_en.json

Each snapshot is the JSON produced by scripts/seed-snapshot.sql against a database
freshly seeded by, respectively, the old (Chinese) and the new (English) build:
{table: [{"k": natural_key, column: value, ...}, ...]}.

For every (table, natural key, column) whose value differs, one entry is emitted:
the SHA-256 of the old value and the new value. The migration rewrites a value
only while it still hashes to the old default, so user edits survive. Entries are
deduplicated; if the same old value maps to two different new values the script
fails, because a hash-only match could not tell those rows apart.
"""
import hashlib
import json
import sys


def main(old_path: str, new_path: str) -> int:
    old = json.load(open(old_path, encoding="utf-8"))
    new = json.load(open(new_path, encoding="utf-8"))
    entries: dict[tuple[str, str, str], str] = {}
    missing = []
    for table, rows in old.items():
        new_rows = {r["k"]: r for r in (new.get(table) or [])}
        for row in rows or []:
            nrow = new_rows.get(row["k"])
            if nrow is None:
                missing.append(f"{table}[{row['k']}]")
                continue
            for col, val in row.items():
                if col == "k" or val is None or nrow.get(col) == val:
                    continue
                if nrow.get(col) is None:
                    continue
                key = (table, col, hashlib.sha256(val.encode("utf-8")).hexdigest())
                if key in entries and entries[key] != nrow[col]:
                    print(f"conflict: {table}.{col} old value maps to two new values", file=sys.stderr)
                    return 1
                entries[key] = nrow[col]
    for m in missing:
        print(f"note: {m} exists only in the old snapshot (natural key changed?)", file=sys.stderr)
    out = [
        {"table": t, "column": c, "old_sha256": h, "new": v}
        for (t, c, h), v in sorted(entries.items())
    ]
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1)
    sys.stdout.write("\n")
    print(f"{len(out)} entries", file=sys.stderr)
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
