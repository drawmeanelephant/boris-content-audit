# Poetry content audit

- Tool: `boris-content-audit` audit version `0.2.0` (release `boris-content-audit/0.2.0`; Boris grammar pin `v2026.11.0`; JSON schemas v1 `report.json` and v2 `report.v2.json`)
- Mode: `poetry`; page family: `markdown`
- Source root label: `content` (content-root relative; absolute host paths never emitted)
- Policy digest: `1acd44254a59126f50650068eed0d4ea4f25cf7e65d2239aa3540a19b5eb13da`
- Collection filter (scoped): `lorelog`
- **Scope:** every total, verse total, coverage row, density figure, alignment count, exception, delta change, and per-record row in this report is restricted to records physically located in the selected collections and to poetry records mapped to source records in those collections. Policy exact-mapping findings are included when their mapping key or resolved source target belongs to the selected scope. No global figure appears beside filtered rows.
- Display encoding: machine identity values use reversible ASCII escape text. Printable ASCII except backslash remains readable; non-ASCII Unicode scalar values appear as `\uXXXX` escapes (surrogate pairs outside the BMP), ASCII control/whitespace bytes and DEL as `\u0000`-style escapes, invalid bytes as `\udc80`–`\udcff`, and literal backslashes as `\u005c`, so rendering or copying cannot collapse distinct identities.
- This is **operational telemetry**. It is not publication output, does not
  alter Boris graph semantics, never writes to the source content tree, and a
  missing poem is not a compiler error.

## 1. Executive summary

| Metric | Value |
|---|---:|
| Records discovered | 14 |
| Source records | 7 |
| Poetry records | 6 |
| Verse units (complete) | 7 |
| Malformed records | 1 |
| Exceptions | 1 |

## 2. Coverage matrix

Classes: `missing`, `present_empty`, `present_placeholder`, `present_substantive`, `ambiguous_mapping`, `malformed`. Structural coverage counts records with any present class; substantive coverage counts only substantive verse; placeholder-only coverage counts only placeholder-shaped poems.

| Collection | Type | Expected | Missing | Empty | Placeholder | Substantive | Ambiguous | Malformed | Structural | Substantive % |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `lorelog` | `aphorism` | 5 | 4 | 0 | 0 | 1 | 0 | 0 | 1 | 20.0% |
| `lorelog` | `haiku` | 5 | 1 | 1 | 1 | 1 | 0 | 1 | 3 | 20.0% |
| `lorelog` | `limerick` | 5 | 4 | 0 | 0 | 1 | 0 | 0 | 1 | 20.0% |

## 3. Structural versus substantive coverage

| Coverage | Count | % of expected |
|---|---:|---:|
| Expected pairs | 15 | 100.0% |
| Structural (any present) | 5 | 33.3% |
| Substantive | 3 | 20.0% |
| Placeholder-only | 1 | 6.7% |
| Missing | 9 | 60.0% |

A placeholder-shaped poem is never reported as substantive verse.

## 4. Totals by poetry type

| Type | Records | Verse units | Placeholder units | Substantive units | Malformed units |
|---|---:|---:|---:|---:|---:|
| `aphorism` | 1 | 2 | 0 | 2 | 0 |
| `haiku` | 4 | 4 | 1 | 3 | 1 |
| `limerick` | 1 | 1 | 0 | 1 | 0 |

## 5. Density distribution

### `aphorism`

Policy exact-count bands: `1`

| Verse units | Records |
|---:|---:|
| 2 | 1 |

### `haiku`

Policy exact-count bands: `1`

| Verse units | Records |
|---:|---:|
| 0 | 2 |
| 1 | 1 |
| 3 | 1 |

### `limerick`

Policy exact-count bands: `1`

| Verse units | Records |
|---:|---:|
| 1 | 1 |

## 6. Lowest-density and highest-density records

### `aphorism`

Lowest (2 units): `aphorisms/APH-100`

Highest (2 units): `aphorisms/APH-100`

### `haiku`

Lowest (0 units): `haikus/HAI-102`, `haikus/HAI-MAL`

Highest (3 units): `haikus/HAI-100`

### `limerick`

Lowest (1 units): `limericks/LIM-100`

Highest (1 units): `limericks/LIM-100`

## 7. Placeholder-only records

- `haikus/HAI-101` (`haiku`): 1 placeholder unit(s)

## 8. Orphaned poetry

None.

## 9. Ambiguous and conflicting mappings

None.

## 10. Missing expected poetry

- `lorelog/LLG-101` is missing a `limerick`
- `lorelog/LLG-101` is missing a `aphorism`
- `lorelog/LLG-102` is missing a `limerick`
- `lorelog/LLG-102` is missing a `aphorism`
- `lorelog/LLG-103` is missing a `limerick`
- `lorelog/LLG-103` is missing a `aphorism`
- `lorelog/noid` is missing a `haiku`
- `lorelog/noid` is missing a `limerick`
- `lorelog/noid` is missing a `aphorism`

## 11. Exceptions

Record IDs and details are ASCII-only JSON string literals so whitespace, Unicode, and control characters remain reversible. Invalid UTF-8 bytes use surrogateescape code points `\udc80` through `\udcff`. Participant identities use the reversible machine-identity display.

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
boris-content-audit --mode=poetry --root=<project-root> --content-root=content --policy=<policy-file> --out=<output-dir> --collection=lorelog
```

---
*Generated by `boris-content-audit` — read-only telemetry. Source content was not modified.*
