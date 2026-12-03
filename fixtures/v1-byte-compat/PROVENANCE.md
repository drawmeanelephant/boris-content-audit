# Schema-v1 byte fixture provenance

Base revision: `54bf7671e64261b8354e1020e3e138fcb446247f`

The captures are schema-v1 `report.json` bytes produced by the base-revision
binary, built with:

```sh
zig-0.16 build --summary all
```

Each case used a temporary case root `$case_root` containing the fixture
policy, one haiku record, and one lorelog record in the starting status. The
CLI invocations were exactly:

```sh
base/zig-out/bin/boris-content-audit --mode=poetry --root="$case_root" --content-root=content --policy="$case_root/policy.json" --out="$case_root/base-before" --format=json --fail-on=none --quiet
base/zig-out/bin/boris-content-audit --mode=poetry --root="$case_root" --content-root=content --policy="$case_root/policy.json" --out="$case_root/base-delta" --format=json --fail-on=none --quiet --previous-report="$case_root/base-before/report.json"
```

Fixture mapping:

- `draft-report.json`: `base-before/report.json` for the draft-start case.
- `publish-delta-report.json`: `base-delta/report.json` after changing the
  lorelog record from draft to published and delta-comparing against the draft
  baseline.
- `published-report.json`: `base-before/report.json` for the published-start
  case.
- `unpublish-delta-report.json`: `base-delta/report.json` after changing the
  lorelog record from published to draft and delta-comparing against the
  published baseline.

The checked-in regression test recreates the same records and policy and
compares these files byte for byte. Paths do not affect report bytes: the
tool emits no host paths in `report.json`.

## Deliberate version-identity amendment

The original captures are unchanged except for the legacy `tool_version`
scalar. As part of decoupling audit implementation versioning from the Boris
grammar pin, that scalar advanced from `0.1.0` to `0.2.0`. No schema-v1
field was added, removed, reordered, or otherwise re-encoded. The byte-fixture
test proves that the current Zig 0.17.1 implementation reproduces the amended
files exactly for the same inputs.
