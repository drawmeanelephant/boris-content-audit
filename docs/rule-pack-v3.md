# Rule pack schema v3

Schema version 3 is [schema version 2](rule-pack-v2.md) plus continuity
declarations. Everything that the earlier pages specify still applies. This
page lists only the differences. The engine reads versions 1, 2, and 3.

Set `"schema_version": 3` to use `continuity`. A schema 1 or 2 pack that uses
it is rejected with `unknown_key`.

## Continuity declarations

A rule's [instance digest](rule-pack-v1.md#canonical-form-and-digests)
changes when its module version, parameters, scope, or the inspection
semantics change. A [baseline comparison](baselines.md) then reports the
rule as `instance_changed` and does not compare its findings. When the change
is a deliberate migration, the pack declares it:

```json
"continuity": [
  {
    "id": "dash-rule-split",
    "rule": "dashes",
    "from_instance_digest": "sha256:bd5fb8ff7932d32bd3eee30b9570edf8911ca1b531bb79fb627c602908976b28",
    "reason": "Semicolons moved to a separate review."
  }
]
```

The comparison then matches the findings of the previous instance with the
findings of `rule` by subject. The engine never infers continuity: not from a
shared rule id, a similar name, or similar subjects.

| Key | Required | Value |
| --- | --- | --- |
| `id` | yes | Same grammar as a rule `id`. Unique within the list. |
| `rule` | yes | The `id` of the successor rule in this pack. |
| `from_instance_digest` | yes | `sha256:` followed by 64 lowercase hex digits: the `instance_digest` of the predecessor, as `findings.v1.json` reports it in `rules[]`. |
| `reason` | yes | 1–1,024 bytes, no control characters. |

The list has 0–128 declarations. A rule has at most one predecessor, and an
instance has at most one successor. A `from_instance_digest` that is the
instance of a rule in this pack is rejected, because that rule still measures
it. Continuity is not part of any instance digest or finding id. It is part
of the pack digest.

A declaration whose predecessor is not in the previous findings has no
effect; the baseline lists it with `matched: false` so that a reviewer can
retire it.

## Canonical form

A schema 3 canonical pack always has a `continuity` key, sorted by
declaration `id`. Each declaration is
`{"from_instance_digest":…,"id":…,"reason":…,"rule":…}`.

## Errors

| Path | Code | Cause |
| --- | --- | --- |
| `$.continuity[i].rule` | `unknown_rule` | No rule has that id. |
| `$.continuity[i].from_instance_digest` | `invalid_value` | Not a digest, or the instance of a rule in this pack. |
| `$.continuity[i].reason` | `invalid_value` | Empty, too long, or has a control character. |
| `$.continuity[i].id`, `.rule`, `.from_instance_digest` | `duplicate_entry` | A repeated id, a second predecessor for one rule, or a second successor for one instance. |
