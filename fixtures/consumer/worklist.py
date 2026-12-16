"""Run a pinned generic audit and export a review worklist on stdout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def artifact(directory, kind, hashes):
    name = f"{kind}.v1.json"
    data = (directory / name).read_bytes()
    doc = json.loads(data)
    if doc["format"] != f"boris-content-audit-{kind}" or doc["schema_version"] != 1:
        raise ValueError(f"unsupported {name}")
    hashes[name] = "sha256:" + hashlib.sha256(data).hexdigest()
    return doc


def export(directory, compare):
    hashes = {}
    doc = artifact(directory, "findings", hashes)
    baseline = artifact(directory, "baseline", hashes) if compare else None
    changes = {}
    previous_only = []
    if baseline:
        for row in baseline["findings"]:
            if row["finding_id"] is None:
                previous_only.append(row)
            else:
                changes[row["rule_id"], row["finding_id"]] = row

    overflow = []
    items = doc["findings"]
    for item in items:
        rule, finding = item["rule_id"], item["finding_id"]
        item["delta"] = changes.pop((rule, finding)) if baseline else None
        if item["delta"] and item["delta"]["evidence_digest"] != item["evidence_digest"]:
            raise ValueError("baseline evidence mismatch")
        listed = len(item["occurrences"])
        omitted = item["occurrence_count"] - listed
        if listed != item["occurrences_listed"] or omitted < 0:
            raise ValueError("inconsistent occurrence counts")
        if omitted:
            overflow.append({"rule_id": rule, "finding_id": finding, "omitted": omitted})
    if changes:
        raise ValueError("baseline names unknown current findings")

    return {
        "format": "boris-content-audit-worklist",
        "schema_version": 1,
        "manifest": {
            "artifacts": hashes,
            **{key: doc[key] for key in (
                "tool", "source", "rule_pack", "provenance", "inputs", "rules", "summary"
            )},
        },
        "items": items,
        "occurrence_overflow": overflow,
        "populations": doc["populations"],
        "comparison": None if baseline is None else {
            **{key: value for key, value in baseline.items() if key != "findings"},
            "previous_only": previous_only,
        },
    }


def failure(code, category, message):
    print(json.dumps({"format": "boris-content-audit-error", "schema_version": 1,
                      "exit": code, "class": category, "message": message}), file=sys.stderr)
    return code


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(failure(2, "usage", message))


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--audit", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--content-root", default="content")
    parser.add_argument("--rules")
    parser.add_argument("--out", required=True)
    parser.add_argument("--previous-findings")
    parser.add_argument("--revision")
    args = parser.parse_args()
    if not args.root or not args.out:
        parser.error("--root and --out must not be empty")
    rules = args.rules if args.rules is not None else Path(args.root) / ".boris/audit.rules.json"
    command = [
        args.audit, "--mode=generic", "--quiet", f"--root={args.root}",
        f"--content-root={args.content_root}", f"--rules={rules}", f"--out={args.out}",
    ]
    if args.previous_findings is not None:
        command.append(f"--previous-findings={args.previous_findings}")
    if args.revision is not None:
        command.append(f"--revision={args.revision}")
    try:
        run = subprocess.run(command, capture_output=True)
        if run.returncode:
            category = {2: "usage", 3: "io", 4: "validation"}.get(run.returncode)
            return failure(run.returncode if category else 3, category or "interrupted",
                           run.stderr.decode("utf-8", "replace").strip())
        result = export(Path(os.path.abspath(args.out)), args.previous_findings is not None)
    except OSError as error:
        return failure(3, "io", str(error))
    except (ValueError, KeyError, TypeError) as error:
        return failure(4, "artifact", str(error))
    json.dump(result, sys.stdout, separators=(",", ":"))
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
