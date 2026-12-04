# Optional `boris scan` conformance

Boris's `boris scan` command emits the canonical source model of a content
tree (`boris-source-model`, schema `1.0.0`): every page's identity,
frontmatter evidence, and the compiler's diagnostics. It does not emit body
bytes, so it cannot replace the auditor's own catalog. It is useful as an
**oracle**: the auditor can check that its catalog agrees with Boris on what
each source is.

The check is optional. The auditor never runs Boris and never requires it,
Capture Vector, or a network: run `boris scan` yourself, then pass its output.

```sh
cd /path/to/project
boris scan --input content > /private/tmp/scan.json   # exits 1 when graph validation fails; the JSON is still complete
boris-content-audit --mode=generic --root=. --content-root=content \
  --rules=rules.json --out=/private/tmp/audit --scan-model=/private/tmp/scan.json
```

`--scan-model=FILE` writes `scan-conformance.v1.json`. Nothing else in the
run depends on it: `findings.v1.json` is byte-identical with or without it,
and the exit status does not change when the two disagree.

## Input contract

The scan is read like `--previous-findings`: a regular file, with no symlink
in any path component, of at most 64 MiB. A scan that does not describe the
same tree is refused with exit 4 and one diagnostic:

| Check | Path | Code |
| --- | --- | --- |
| Valid JSON | `$` | `invalid_json` |
| `format` is `boris-source-model` | `$.format` | `unsupported_format` |
| `schemaVersion` is `"1.0.0"` | `$.schemaVersion` | `unsupported_schema_version` |
| `contentRoot` equals `--content-root` (run `boris scan --input` with the same label) | `$.contentRoot` | `contract_mismatch` |
| `inputFormat` is `markdown` | `$.inputFormat` | `contract_mismatch` |
| Required keys and types; no `sourcePath` twice | the key | `missing_key`, `wrong_type`, `duplicate_entry` |

## Checks

Catalog entries and scan pages are joined by content-root-relative path.

| Check | Compared when | Auditor value | Scan value |
| --- | --- | --- | --- |
| `presence` | always | the catalog status | `page` |
| `identity` | the catalog has a record id | the explicit `id`, else the path-derived id | `id` |
| `frontmatter_acceptance` | the source was read | `accepted` when the catalog status is `inspectable` | `accepted` when `frontmatter.complete` |
| `parent` | both accepted the frontmatter | the declared `parent` | `parent` |
| `relations` | both accepted the frontmatter | the declared relations, one `kind target` line each, sorted | the same for `relations` |

A check that cannot be made (for example identity of a source whose
frontmatter the auditor rejected) is counted as `not_compared`.

Boris diagnostics are evidence, not checks. Each difference lists the scan
diagnostics for its source. Graph diagnostics such as `EPARENTMISSING` or
`EDUPLICATEID` are outside the auditor's scope, so they appear only in the
`diagnostics.codes` totals and next to differences.

## Known differences

| Difference | Cause |
| --- | --- |
| `frontmatter_acceptance`: auditor `accepted`, scan `rejected`, `EFRONTMATTER` "unsupported frontmatter key" | The auditor reports unknown and legacy frontmatter keys as telemetry instead of rejecting the source (see [poetry-shapes.md](poetry-shapes.md) and `src/frontmatter.zig`). Boris's closed key set rejects them. |
| Every catalog entry is a `presence` difference and the scan has zero pages | Boris refuses the whole tree when any page path is invalid (`EINVALIDPATH` without per-page output). The auditor catalogs the other sources and marks the invalid path. |

## `scan-conformance.v1.json`

```json
{
  "format": "boris-content-audit-scan-conformance",
  "schema_version": 1,
  "tool": {"release_id": "boris-content-audit/0.2.0", "version": "0.2.0"},
  "scan": {"format": "boris-source-model", "schema_version": "1.0.0", "boris_version": "2026.11.0",
           "compiler": "boris/2026.11.0", "vcs_revision": "c3176f31", "ok": false, "graph_frozen": false,
           "page_count": 13, "error_count": 12},
  "summary": {"catalog_entries": 13, "scan_pages": 13, "differences": 1, "conforms": false,
              "checks": {"identity": {"agree": 7, "differ": 0, "not_compared": 6}, "…": "…"}},
  "differences_listed": 1,
  "differences": [
    {"check": "frontmatter_acceptance", "path": "lorelog/legacy.md", "auditor": "accepted", "scan": "rejected",
     "scan_diagnostics": [{"code": "EFRONTMATTER", "severity": "error", "line": 5}]}
  ],
  "diagnostics": {"codes": [{"code": "EFRONTMATTER", "count": 4}], "without_source": []}
}
```

| Field | Meaning |
| --- | --- |
| `scan` | The scan's own provenance. |
| `summary.conforms` | True when there is no difference. |
| `summary.checks` | Per check: `agree`, `differ`, and `not_compared` counts. |
| `differences` | Sorted by path, then check order. At most 10,000 are listed; `summary.differences` stays exact. |
| `diagnostics.codes` | Every scan diagnostic code with its count, sorted by code. |
| `diagnostics.without_source` | Scan diagnostics that name no source path. |

The document depends only on the scan bytes, the catalog, and the tool
release, so repeat runs are byte-identical. The pinned fixtures are in
[`fixtures/scan/`](../fixtures/scan/) (see its `PROVENANCE.md`):
[`fixtures/compat/golden/scan/scan-conformance.v1.json`](../fixtures/compat/golden/scan/scan-conformance.v1.json)
has the one known difference above, and the generic sample conforms.
