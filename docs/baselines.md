# Baselines

`--previous-findings=FILE` compares a generic run with an earlier
`findings.v1.json` and writes `baseline.v1.json` next to the new
`findings.v1.json`. The comparison reports facts about the two documents. It
does not assign review state: open, fixed, snoozed, and wontfix belong to the
consumer that reads it.

```sh
boris-content-audit --mode=generic --root=. --content-root=content \
  --rules=rules.json --out=/private/tmp/audit \
  --previous-findings=/private/tmp/audit/findings.v1.json
```

The previous findings may be the ones that the run replaces: they are read
and checked before the audit runs. `findings.v1.json` does not depend on the
previous input, so it is byte-identical with or without the flag.

## Input contract

The previous document is read like `--previous-report`: a regular file, with
no symlink in any path component, of at most 64 MiB. It must be a findings
document that this run can compare with. Otherwise the run exits 4 with one
diagnostic for the first violation:

```
boris-content-audit: incompatible previous findings 'old.json': $.rule_pack.pack_id: contract_mismatch: previous "a", current "b"
```

| Check | Path | Code |
| --- | --- | --- |
| Valid JSON | `$` | `invalid_json` |
| `format` is `boris-content-audit-findings` | `$.format` | `unsupported_format` |
| `schema_version` is 1 | `$.schema_version` | `unsupported_schema_version` |
| Findings revision 5 or later (it has `provenance` and `evidence_digest`) | `$.provenance`, `$.provenance.engine.findings_revision` | `unsupported_revision` |
| Same `source.content_root` and `page_family` | `$.source.…` | `contract_mismatch` |
| Same `rule_pack.pack_id` | `$.rule_pack.pack_id` | `contract_mismatch` |
| Required keys and types | the key | `missing_key`, `wrong_type` |
| Digests are `sha256:` and 64 lowercase hex digits; every finding names a rule instance in `rules`; every `finding_id` is the digest of its rule instance and subject | the key | `invalid_value` |
| No two rules share an instance digest, no two findings share an id | the key | `duplicate_entry` |

A different tool release, pack version, pack digest, catalog, or content is
allowed: that is what a comparison is for. `baseline.v1.json` records each of
them in `changed`.

## Rule matching

Each current rule is matched with the previous rules in this order:

| Status | Condition | Findings |
| --- | --- | --- |
| `same` | A previous rule has the same instance digest and id. | Compared by subject. |
| `renamed` | A previous rule has the same instance digest and another id. | Compared by subject. |
| `continued` | The pack declares [continuity](rule-pack-v3.md) from a previous instance digest to this rule, and the previous document has that instance. | Compared by subject across the migration. |
| `instance_changed` | No previous rule has the same instance digest or a declared predecessor, and one has the same id. | Not compared. |
| `added` | No previous rule has the same instance digest or id. | Not compared. |
| `removed` | A previous rule that no current rule matched. | Not compared. |

An instance digest covers the module version, the parameters, the effective
scope, and the inspection semantics (see
[rule-pack-v1.md](rule-pack-v1.md#canonical-form-and-digests)). So a changed
threshold, scope, exclusion, normalization switch, or module version is
`instance_changed`, never a set of resolved findings and new findings. When
the change is deliberate, the pack can declare continuity, and the findings
are compared by subject. The engine never infers continuity from ids, names,
or similar subjects.

## Classes

Two findings are the same when their rule instances match and their subjects
are equal, which is when their `finding_id`s are equal. Across a declared
continuity the subjects are compared, and the two finding ids differ because
the instances differ. Source locations are
not compared, so moving a passage keeps it matched.

| Class | Meaning |
| --- | --- |
| `introduced` | The rule instance was measured before, and this subject was not observed. |
| `unchanged` | Same subject, same `evidence_digest`. Only byte, line, and column positions can differ. |
| `evidence_changed` | Same subject; the measurements, records, sections, or memberships differ. |
| `no_longer_observed` | The rule instance is still measured, and this subject is not observed. |
| `excluded_by_rulepack` | The rule that observed it was removed from the pack, or its declared successor no longer measures it: an inventory subject that the successor does not list, or an occurrence in a collection, path, record, or block kind that the successor's scope excludes. |
| `rule_instance_changed` | The rule id is the same, but its instance changed, so the subject is not compared. Current and previous findings of the rule are listed separately. |
| `rule_added` | The rule is new, so there is nothing earlier to compare with. |
| `beyond_finding_cap` | The finding would be `introduced` or `no_longer_observed`, but the side where it is absent hit the 5,000-finding cap for its rule, so the absence is not evidence. |

## `baseline.v1.json`

Keys appear in this order. The document depends only on the two findings
documents and the tool release, so repeat runs are byte-identical.

```json
{
  "format": "boris-content-audit-baseline",
  "schema_version": 1,
  "tool": {"release_id": "boris-content-audit/0.2.0", "version": "0.2.0"},
  "invocation": "boris-content-audit --mode=generic … --previous-findings=<previous-findings>",
  "previous": { "release_id": "…", "revision": null,
                "rule_pack": {"pack_id": "…", "pack_version": "…", "digest": "sha256:…"},
                "catalog_digest": "sha256:…", "content_digest": "sha256:…", "findings": 11 },
  "current": { "…": "the same keys for this run" },
  "changed": {"engine": false, "rule_pack": true, "catalog": true, "content": true},
  "rules": [ {"status": "continued", "continuity": "dash-rule-split", "rule_id": "dashes", "previous_rule_id": "dash-distribution",
              "instance_digest": "sha256:…", "previous_instance_digest": "sha256:…"} ],
  "continuity": [ {"id": "dash-rule-split", "rule_id": "dashes", "from_instance_digest": "sha256:…",
                   "reason": "…", "matched": true} ],
  "summary": {"introduced": 1, "unchanged": 2, "evidence_changed": 1, "no_longer_observed": 1,
              "excluded_by_rulepack": 3, "rule_instance_changed": 9, "rule_added": 1, "beyond_finding_cap": 0},
  "findings": [ {"class": "evidence_changed", "rule_id": "aphorism-endings", "previous_rule_id": "aphorism-generic-endings",
                 "subject": {"kind": "sentence", "text": "…"},
                 "finding_id": "sha256:…", "previous_finding_id": "sha256:…",
                 "evidence_digest": "sha256:…", "previous_evidence_digest": "sha256:…", "continuity": null,
                 "composition": {"measurements": [{"name": "occurrences", "previous": 3, "current": 4, "delta": 1}],
                                 "distribution": []}} ]
}
```

| Field | Meaning |
| --- | --- |
| `rules` | Current rules in pack order, then removed previous rules in their order. A key for a side that has no rule is `null`. |
| `rules[].continuity`, `findings[].continuity` | The id of the declaration the match crossed, or `null`. |
| `continuity` | Every declaration in the pack, sorted by id, with `matched` false when the previous document has no rule with its `from_instance_digest`. An unmatched declaration has no effect. |
| `summary` | The count of each class, in the order above. |
| `findings` | Current findings in `findings.v1.json` order, then previous findings that matched nothing, in their order. A key for a side that has no finding is `null`. |
| `findings[].composition` | `evidence_changed` entries only, otherwise `null`: see [Revision composition](#revision-composition). |

`findings[].composition` was added without a schema change; readers ignore
keys they do not know.

## Revision composition

A revision-composition comparison answers "how did what this rule measures
move between two revisions?" for every finding observed in both. It uses
only the two explicit documents: the previous `findings.v1.json` (from the
earlier revision, given with `--previous-findings`) and the current run.
The engine never reads version-control history, so the comparison stays
read-only and offline, and the caller chooses the revisions.

For each `evidence_changed` entry, `composition` lists:

| Key | Content |
| --- | --- |
| `measurements` | Every measurement whose value differs, in the current finding's order, then measurements that only the previous finding has. Each row has `name`, `previous`, `current`, and `delta` (`current − previous`, with a missing side counted as 0 and written `null`). |
| `distribution` | Every collection row of an inventory, phrase, or formatting finding whose `occurrences`, `records`, or `inspected_bytes` differ, in the current row order, then rows that only the previous finding has. Each of the three values is a `{previous, current, delta}` object. |

So a formatting-composition or punctuation finding shows which collection
gained or lost occurrences and how much prose it measured, and a repetition
finding shows how many occurrences and records it gained or lost. Rows that
did not move are left out; a rule that observed exactly the same thing is
`unchanged` and has no composition.

The pinned example is
[`fixtures/compat/golden/baseline/baseline.v1.json`](../fixtures/compat/golden/baseline/baseline.v1.json):
the sample pack over [`fixtures/generic/`](../fixtures/generic/) compared with
[`fixtures/baseline/`](../fixtures/baseline/), where one record was added, a
passage moved, a verse was removed, and the pack renamed, re-parameterized,
removed, and added one rule each.
[`fixtures/compat/golden/baseline-continued/baseline.v1.json`](../fixtures/compat/golden/baseline-continued/baseline.v1.json)
pins a schema 3 pack ([`fixtures/baseline/continued.rules.json`](../fixtures/baseline/continued.rules.json))
that migrates the dash rule and declares one continuity that matches nothing.
