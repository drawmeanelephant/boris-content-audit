# Poetry content audit

- Tool: `boris-content-audit` audit version `0.2.0` (release `boris-content-audit/0.2.0`; Boris grammar pin `v2026.11.0`; JSON schemas v1 `report.json` and v2 `report.v2.json`)
- Mode: `poetry`; page family: `markdown`
- Source root label: `content` (content-root relative; absolute host paths never emitted)
- Policy digest: `752e4f5de8b317f3fc4653307aee6629b312c537d4ed5fffc9046abaf6f35aad`
- Scope: `all` (whole tree; no collection filter).
- Display encoding: machine identity values use reversible ASCII escape text. Printable ASCII except backslash remains readable; non-ASCII Unicode scalar values appear as `\uXXXX` escapes (surrogate pairs outside the BMP), ASCII control/whitespace bytes and DEL as `\u0000`-style escapes, invalid bytes as `\udc80`–`\udcff`, and literal backslashes as `\u005c`, so rendering or copying cannot collapse distinct identities.
- This is **operational telemetry**. It is not publication output, does not
  alter Boris graph semantics, never writes to the source content tree, and a
  missing poem is not a compiler error.

## 1. Executive summary

| Metric | Value |
|---|---:|
| Records discovered | 14 |
| Source records | 5 |
| Poetry records | 2 |
| Verse units (complete) | 1 |
| Malformed records | 7 |
| Exceptions | 9 |

## 2. Coverage matrix

Classes: `missing`, `present_empty`, `present_placeholder`, `present_substantive`, `ambiguous_mapping`, `malformed`. Structural coverage counts records with any present class; substantive coverage counts only substantive verse; placeholder-only coverage counts only placeholder-shaped poems.

| Collection | Type | Expected | Missing | Empty | Placeholder | Substantive | Ambiguous | Malformed | Structural | Substantive % |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `lorelog` | `aphorism` | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0.0% |
| `lorelog` | `haiku` | 5 | 4 | 0 | 0 | 0 | 0 | 1 | 0 | 0.0% |
| `lorelog` | `limerick` | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0.0% |

## 3. Structural versus substantive coverage

| Coverage | Count | % of expected |
|---|---:|---:|
| Expected pairs | 15 | 100.0% |
| Structural (any present) | 0 | 0.0% |
| Substantive | 0 | 0.0% |
| Placeholder-only | 0 | 0.0% |
| Missing | 14 | 93.3% |

A placeholder-shaped poem is never reported as substantive verse.

## 4. Totals by poetry type

| Type | Records | Verse units | Placeholder units | Substantive units | Malformed units |
|---|---:|---:|---:|---:|---:|
| `aphorism` | 0 | 0 | 0 | 0 | 0 |
| `haiku` | 2 | 1 | 0 | 1 | 1 |
| `limerick` | 0 | 0 | 0 | 0 | 0 |

## 5. Density distribution

### `aphorism`

Policy exact-count bands: `1`

| Verse units | Records |
|---:|---:|

### `haiku`

Policy exact-count bands: `1`

| Verse units | Records |
|---:|---:|
| 0 | 1 |
| 1 | 1 |

### `limerick`

Policy exact-count bands: `1`

| Verse units | Records |
|---:|---:|

## 6. Lowest-density and highest-density records

### `haiku`

Lowest (0 units): `haikus/FOUR`

Highest (1 units): `haikus/no-frontmatter`

## 7. Placeholder-only records

None.

## 8. Orphaned poetry

- `haikus/no-frontmatter` (`haiku`)

## 9. Ambiguous and conflicting mappings

None.

## 10. Missing expected poetry

- `lorelog/CRLF` is missing a `haiku`
- `lorelog/CRLF` is missing a `limerick`
- `lorelog/CRLF` is missing a `aphorism`
- `lorelog/LEGACY` is missing a `haiku`
- `lorelog/LEGACY` is missing a `limerick`
- `lorelog/LEGACY` is missing a `aphorism`
- `lorelog/OK` is missing a `limerick`
- `lorelog/OK` is missing a `aphorism`
- `lorelog/SAME` is missing a `haiku`
- `lorelog/SAME` is missing a `limerick`
- `lorelog/SAME` is missing a `aphorism`
- `lorelog/SAME` is missing a `haiku`
- `lorelog/SAME` is missing a `limerick`
- `lorelog/SAME` is missing a `aphorism`

## 11. Exceptions

Record IDs and details are ASCII-only JSON string literals so whitespace, Unicode, and control characters remain reversible. Invalid UTF-8 bytes use surrogateescape code points `\udc80` through `\udcff`. Participant identities use the reversible machine-identity display.

### `duplicate_id` (structural)

Record ID (JSON string):

```
"lorelog/SAME"
```

Participants:

- `path` = `lorelog/dup-a.md`
- `path` = `lorelog/dup-b.md`

Detail (JSON string):

```
"canonical id 'lorelog/SAME' appears more than once (paths: 'lorelog/dup-a.md', 'lorelog/dup-b.md')"
```

### `legacy_field` (info)

Record ID (JSON string):

```
"lorelog/legacy.md"
```

Detail (JSON string):

```
"unknown/legacy frontmatter key 'updatedAt' reported, not used as truth"
```

### `malformed_record` (structural)

Record ID (JSON string):

```
"Bad Dir/page.md"
```

Participants:

- `record` = `Bad\u0020Dir/page.md` (source `Bad\u0020Dir/page.md`)

Detail (JSON string):

```
"malformed record: invalid_path"
```

### `malformed_record` (structural)

Record ID (JSON string):

```
"lorelog/bad-id.md"
```

Participants:

- `record` = `lorelog/bad-id.md` (source `lorelog/bad-id.md`)

Detail (JSON string):

```
"malformed record: malformed_field"
```

### `malformed_record` (structural)

Record ID (JSON string):

```
"lorelog/bad-status.md"
```

Participants:

- `record` = `lorelog/bad-status.md` (source `lorelog/bad-status.md`)

Detail (JSON string):

```
"malformed record: invalid_status"
```

### `malformed_record` (structural)

Record ID (JSON string):

```
"lorelog/bad-utf8.md"
```

Participants:

- `record` = `lorelog/bad-utf8.md` (source `lorelog/bad-utf8.md`)

Detail (JSON string):

```
"malformed record: invalid_utf8"
```

### `malformed_record` (structural)

Record ID (JSON string):

```
"lorelog/bom.md"
```

Participants:

- `record` = `lorelog/bom.md` (source `lorelog/bom.md`)

Detail (JSON string):

```
"malformed record: bom_rejected"
```

### `malformed_record` (structural)

Record ID (JSON string):

```
"lorelog/dup-key.md"
```

Participants:

- `record` = `lorelog/dup-key.md` (source `lorelog/dup-key.md`)

Detail (JSON string):

```
"malformed record: duplicate_key"
```

### `malformed_record` (structural)

Record ID (JSON string):

```
"lorelog/unclosed.md"
```

Participants:

- `record` = `lorelog/unclosed.md` (source `lorelog/unclosed.md`)

Detail (JSON string):

```
"malformed record: unclosed_frontmatter"
```


## 12. Change summary

No previous report supplied; delta mode not run. Rerun with `--previous-report=<report.json>` to compare.

## 13. Reproduction command

```
boris-content-audit --mode=poetry --root=<project-root> --content-root=content --policy=<policy-file> --out=<output-dir>
```

---
*Generated by `boris-content-audit` — read-only telemetry. Source content was not modified.*
