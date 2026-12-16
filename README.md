# boris-content-audit

A standalone, deterministic, read-only source-content audit tool for Boris
content trees. The initial mode audits **poetry coverage** — verse presence,
canonical parent alignment, verse density, placeholders, and mapping exceptions.

The tool **observes and reports**. It never generates poetry, never modifies
source content, never creates agent assignments, never scaffolds placeholder
records, and never injects instructions into archive pages.

## Status and scope

- **Not part of publication.** Findings never alter Boris graph semantics.
  Reports are generated projections of the source tree at audit time.
- **Its own home.** This repository is the tool's home. It builds and tests
  under its own `build.zig`, has no Boris build dependency, and never imports
  product modules. The Boris grammar it validates is pinned by release tag —
  see [Boris pins](#boris-pins).
- **No dependency** on JavaScript, Node, Astro, Starlight, MDX, or any
  network. It parses a small bounded frontmatter grammar of its own.
- **Mode registry.** `--mode=poetry` (the default) is the poetry coverage
  audit. `--mode=generic` runs native text modules that a closed JSON rule
  pack selects and writes `findings.v1.json`. See [Generic audit](#generic-audit).

## Boris pins

The audit validates source content against Boris's **closed** content grammar.
Those contracts are owned by Boris and are **referenced by release tag, never
copied** — a copy would drift, and the closed grammar has exactly one owner:

| Reference | Pinned at |
|---|---|
| [Frontmatter grammar](https://github.com/drawmeanelephant/boris/blob/v2026.11.0/docs/contracts/frontmatter.md) | Boris `v2026.11.0` |
| [Identity and paths](https://github.com/drawmeanelephant/boris/blob/v2026.11.0/docs/contracts/identity-and-paths.md) | Boris `v2026.11.0` |

The tool has **no Boris build dependency**: it parses a bounded frontmatter
grammar of its own that mirrors those rules (see
[`src/frontmatter.zig`](src/frontmatter.zig)), and it never imports or spawns
Boris. The pins name the Boris release whose grammar those rules were last
reconciled with; bump them in the same change that adopts a newer grammar.
`--version` prints the audit implementation release id
`boris-content-audit/0.2.0`. That semver belongs to this repository and does
not advance in lockstep with Boris's calendar-versioned product releases. The
Boris grammar pin remains provenance rather than a compatibility semver.
Report schema v2 keeps the facts explicit as `tool.version`,
`tool.release_id`, and `tool.boris_grammar_pin`; schema v1's legacy
`tool_version` string is retained only for consumers that already tolerate its
historically ambiguous meaning.

`--build-info` prints exactly one line of build-provenance JSON and exits 0:

```json
{"format": "boris-content-audit-build-info", "schemaVersion": "1", "version": "boris-content-audit/0.2.0", "vcsRevision": "5e56a06.dirty"}
```

Field order and the single trailing newline are part of the document shape.
`version` is the audit release id, while `vcsRevision` is selected at compile
time from `-Dvcs-revision` when packaging; otherwise it is the short Git
revision, with `.dirty` appended when the worktree is dirty. It is not read
from the audit target, the environment, or the host at run time.

## Build and test

Requires Zig **0.17** and nothing else — no Node, no package manager, no
network at build or run time.

```sh
zig build            # builds zig-out/bin/boris-content-audit
zig build test       # unit + fixture tests

# Packagers can pin provenance explicitly; otherwise a Git checkout supplies
# the short revision and `.dirty` is appended for a dirty worktree.
zig build -Dvcs-revision=PACKAGED_REVISION
```

Run against a project:

```sh
zig build run -- \
  --mode=poetry \
  --root=/path/to/project \
  --content-root=content \
  --policy=/path/to/policy.json \
  --out=./audit-output
```

`--out` is **required**. The tool never writes into the source tree.

## CLI

```
boris-content-audit --mode=poetry --root=DIR --content-root=content --out=DIR [options]
boris-content-audit --mode=generic --rules=FILE --root=DIR --content-root=content --out=DIR
```

| Flag | Meaning |
| --- | --- |
| `--mode=poetry\|generic` | Audit mode (default `poetry`). See [Generic audit](#generic-audit) for `generic`. |
| `--rules=FILE` | Rule pack for `--mode=generic` (required there, a usage error in poetry mode). A regular file of at most 1 MiB, reached without a symlink in any path component. |
| `--root=DIR` | Project root (default `.`). Never mutated. |
| `--content-root=RELATIVE_DIR` | Content root relative to `--root` (default `content`). |
| `--out=DIR` | Output directory (required). Tool-owned, atomic, never inside the content root. A symlink in any existing `--root` or `--out` path component is refused with exit 3; on macOS `/tmp` and `/var` are symlinks, so use a relative path or `/private/tmp/...`. |
| `--policy=FILE` | Optional versioned JSON policy defining editorial expectations. |
| `--previous-report=FILE` | Optional earlier schema-v1 `report.json` for delta comparison. |
| `--previous-findings=FILE` | Generic mode: an earlier `findings.v1.json` (revision 5 or later, same content root and pack id) to compare with; also writes `baseline.v1.json`. Same read bounds as `--previous-report` (regular file, no symlink component, at most 64 MiB). |
| `--scan-model=FILE` | Generic mode: optional `boris scan` output (`boris-source-model/1.0.0`) for the same content root; also writes `scan-conformance.v1.json`. Boris is never run or required. |
| `--run-cost` | Generic mode: also write `run-cost.v1.json`, the noncanonical per-phase timings of the run. Never byte-stable; no other document depends on it. |
| `--collection=NAME` | Repeatable scope: records physically in the named collection, plus poetry mapped to selected source collections (see “Collection scoping” below). |
| `--format=json\|markdown\|md\|html\|all` | Report formats to emit (default `all`). Every `--flag=value` option also accepts `--flag value`. |
| `-q`, `--quiet` | Suppress the summary line. |
| `--fail-on=none\|structural\|policy` | Failure class that makes exit code 1 (default `structural`). |
| `--revision=STRING` | Optional explicit source revision (never host-derived). |
| `--textile` | Audit lowercase `.textile` pages instead of the default `.md`/`.mdx` family. Mutually exclusive with `--cooklang`. |
| `--cooklang` | Audit lowercase `.cook` pages instead of the default `.md`/`.mdx` family. Mutually exclusive with `--textile`. |
| `-V`, `--version` | Print the audit implementation release id and exit 0. |
| `--build-info` | Print one-line build-provenance JSON and exit 0. |
| `-h`, `--help` | Print help to stdout and exit 0. |

Arguments are parsed left to right. The first usage error exits 2, so
`--bogus --help` exits 2. `-h`/`--help`, `-V`/`--version`, and `--build-info`
stop parsing, so `--help --bogus` prints help and exits 0.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Audit completed and no selected failure class was triggered. |
| `1` | Findings selected by `--fail-on` were present. |
| `2` | Usage error. |
| `3` | I/O or output-ownership error. |
| `4` | Missing/unreadable or malformed policy, previous-report, or rule-pack contract input. Malformed source files are reported as findings and can trigger exit 1. |

By default: missing poetry is a report finding, not a failure; placeholder
poetry is a finding, not a failure; density extremes are informational.
Duplicate IDs, impossible mappings, malformed frontmatter, and deterministic
output failures are **structural** failures.

### Page source families and identity

Extension matching is lowercase and case-sensitive. The default family is
`.md` and `.mdx`. Boris does not mix page families in one compile, so
`--textile` selects only `.textile` files and `--cooklang` selects only
`.cook` files; the flags are mutually exclusive. Files in non-selected page
families are outside the audit input rather than partially audited or
surfaced as false unmapped poetry. Schema v2 records the selected family in
top-level `page_family`; schema v1 remains byte-compatible and does not gain
the field.

Canonicalization strips exactly one selected source extension. A Boris entity
id itself must never end in `.md`, `.mdx`, `.textile`, or `.cook`, regardless
of which family is selected. Consequently both `id: posts/hello.md` in
frontmatter and the canonical stem `posts/hello.md` produced by a file named
`posts/hello.md.md` are malformed. Uppercase suffixes are not recognized page
extensions. The closed Cooklang grammar accepts the `servings`, `serves`, and
`yield` aliases as one duplicate-sensitive field; this audit validates that
shape but does not use serving counts in poetry metrics.

## Policy file

A policy defines editorial expectations. The schema is versioned:

```json
{
  "schema_version": 1,
  "eligible_collections": {
    "lorelog": ["aphorism", "haiku", "limerick"],
    "mascots": ["aphorism", "haiku", "limerick"],
    "reference": ["aphorism", "haiku", "limerick"],
    "posts": ["aphorism", "haiku", "limerick"]
  },
  "poetry_collections": {
    "aphorisms": "aphorism",
    "haikus": "haiku",
    "limericks": "limerick"
  },
  "excluded_statuses": ["draft"],
  "excluded_ids": [],
  "placeholder": {
    "exact_lines": ["Awaiting context"],
    "title_prefixes": ["Stub:"],
    "case_sensitive": false
  },
  "density_bands": {
    "aphorism": [1, 5, 8],
    "haiku": [1, 3, 5],
    "limerick": [1, 5, 10]
  },
  "exact_mappings": {}
}
```

**`eligible_collections` and `poetry_collections` are required.** They define
the audit population. A policy missing either field, or carrying either as
null or a non-object, is rejected (exit 4); an explicitly empty object is
valid, so an intentional zero-population audit is distinguishable from a
truncated policy.

Field semantics:

- `eligible_collections` — source collections that must have poetry, and the
  poetry types each must carry.
- `poetry_collections` — directories whose records are poetry of the given type.
- `excluded_statuses` / `excluded_ids` — records excluded from coverage.
- `placeholder` — placeholder signatures: exact body lines and title prefixes.
  **Filed-specific placeholder language is not a universal Boris default**;
  this schema is a documented example. The policy is the only place such
  signatures live.
- `density_bands` — optional exact-count bands per type (replacing the old
  hardcoded "Cromulent Seven" presentation). Values must be positive integers
  that fit `u32` (`1` through `4294967295`) and strictly ascending; anything
  outside that range is a malformed policy (exit 4). The band list may have
  any length (one, two, or more entries are all valid). The policy may label
  a band, but the engine stays generic.
- `exact_mappings` — policy-supplied exact mapping table keyed by canonical
  IDs (poetry id → source id).
- `mapping_relation_kinds` — optional array of non-empty relation kind
  strings (for example `["relates_to", "embeds"]`). Only `relations` entries
  whose kind is listed count as poetry-ownership evidence; entries of other
  kinds are ignored for mapping. An omitted or empty array means
  `["relates_to"]`.

`fixtures/policy.example.json` ships the example shape. Unknown top-level keys, unknown `placeholder` keys, and a non-boolean `case_sensitive` value are malformed (exit 4); misspelled policy keys are never silently ignored.

## Discovery

The audit walks the content root in sorted byte order and admits only regular
files whose names end in a selected page extension.

Symbolic links (to files or directories) and non-regular files such as FIFOs,
sockets, and devices are skipped at any depth; discovery never follows them.
Each one produces an info-severity `skipped_entry` exception naming its path,
so a page replaced by a symlink is visible in the report. Info exceptions do
not affect the exit code.

The following reserved trees are skipped silently: they produce no record,
no exception, and no diagnostic, and nothing inside them is examined.

- Directories at any depth named exactly `.git`, `.DS_Store`,
  `node_modules`, `dist`, `.cache`, `.zig-cache`, `zig-cache`, or
  `__pycache__`.
- The `includes/` directory directly under the content root. Boris reserves
  it for include expansion. An `includes/` directory deeper in the tree is
  walked normally.
- Every directory whose name ends in `.assets`, at any depth. These trees
  belong to asset publishing.

Directory names match byte-for-byte and case-sensitively. A collection
directory that uses one of these names, such as `content/dist/`, is outside
the audit: its pages are not counted, and `--collection=dist` selects an
empty population without a warning. Rename such a collection to audit it.

## Identity and mapping

One canonical index is built keyed by canonical entity id. An explicit
frontmatter `id` is an override; when it is absent, the id is derived from the
content-root-relative source path using the pinned Boris rule (exactly one
selected page extension removed, case preserved). Invalid explicit ids,
invalid source paths, and duplicate canonical ids produce structural identity
diagnostics. Never used: substring filename matching, punctuation-stripped fuzzy
matching, case-insensitive path aliasing, title similarity, numeric-prefix
guessing, or reverse relationships invented by the audit.

Poetry ownership is resolved only from explicit current-Boris graph evidence.
There are three evidence kinds. The audit collects all of them independently
for every poetry record. No kind has priority, and none overrides another:

1. `parent` — the poetry record's canonical `parent` names a non-poetry
   source record. (A `parent` naming the record's own poetry collection, e.g.
   `parent: haikus`, is a collection grouping, not a graph edge.)
2. `relation` — a `relations` entry on the poetry record that targets a
   source record, or a `relations` entry on a source record that targets the
   poetry record. Only kinds listed in the policy's `mapping_relation_kinds`
   count (default `relates_to`).
3. `policy` — the policy's `exact_mappings` table names a source record for
   the poetry record's canonical ID.

Each claim that names exactly one source record is valid evidence. The audit
then classifies the record:

- `mapped` — all valid evidence names the same source record. Every evidence
  kind that named it is recorded with the mapping.
- `duplicate_mapping` — valid evidence names two or more distinct source
  records, and all of that evidence is of one kind (for example, two
  `relation` claims to different sources).
- `mapping_disagreement` — valid evidence names two or more distinct source
  records, and the claims use two or more evidence kinds (for example, a
  `parent` claim to one source and a `relation` claim to another).

The audit never picks a winner. Both contested classes are structural and emit
an exception of the same name whose participants are the poetry record and
every claimed owner. One poetry record never silently maps to multiple source
records.

A claim whose target canonical id belongs to several physical records is
ambiguous: the audit reports `ambiguous_mapping` and the claim cannot produce
`mapped` by itself. When only ambiguous claims exist, evidence kinds disagree
only when their owner candidate sets differ; two references to the same
ambiguous owner population are the same unresolved answer (`ambiguous`), not
a conflict. Reverse source relations are ownership evidence only when their
target population contains poetry; duplicating an arbitrary non-poetry
relation target does not create a poetry-mapping ambiguity.

### Alignment statuses

`mapped`, `orphan`, `ambiguous`, `dead_reference`, `mapping_disagreement`,
`duplicate_mapping`, `missing_target`, `malformed_record`.

The old Astro-era `isMascotMatch()` filename/token matcher is deliberately not
reproduced.

## Coverage model

For each eligible source record and each expected poetry type, the audit
classifies coverage as one of:

`missing`, `present_empty`, `present_placeholder`, `present_substantive`,
`ambiguous_mapping`, `malformed`.

Structural, substantive, and placeholder-only coverage are kept distinct — a
placeholder-shaped poem never produces the same green result as substantive
verse.

## Verse counting

See [`docs/poetry-shapes.md`](docs/poetry-shapes.md) for the written shape
contract and fixtures. Counting is by semantic verse units, never by raw MDX
component names. The audit ignores frontmatter and fenced code. Headings are
never verse content. A heading that matches the poetry type, such as
`## Haikus`, marks a verse section. In a sectioned record, the audit ignores
archival record furniture outside marked sections instead of counting it as
malformed verse. Records without a matching heading keep the legacy whole-body
scan. The audit counts only complete non-empty units, classifies malformed or
partial units separately, preserves Unicode exactly, and never executes
embedded HTML or directives.

## Reports

An atomically replaced, tool-owned output tree:

```
<out>/
├── .boris-content-audit-output   # ownership marker
├── report.json                   # byte-stable schema-v1 compatibility output
├── report.v2.json                # structured schema-v2 machine-readable output
├── REPORT.md
└── site/
    ├── index.html
    ├── coverage.html
    ├── density.html
    ├── alignment.html
    ├── exceptions.html
    ├── changes.html
    └── audit.css
```

`report.json` is the byte-stable schema-v1 compatibility contract. Existing
consumers can keep reading it unchanged, including its historically ambiguous
`tool_version` value and comma-encoded per-record coverage string. It includes:
schema version, an explicit source root label (never an absolute host path),
policy digest, totals by source collection and poetry type,
structural/substantive/placeholder-only/missing coverage, verse-unit totals,
density statistics, every mapping with its evidence, every exception,
deterministic per-record results, and optional comparison with a previous
report. To preserve that byte compatibility, schema v1 does not acquire new
always-present fields. When canonical duplicates exist, it carries the optional
`identity.duplicate_canonical_ids` list needed by duplicate-aware delta
consumers; the list is global canonical-identity metadata even in a filtered
report, is not an exception, is not counted in scoped totals, and does not
affect the exit-code gate. JSON string fields preserve valid UTF-8
byte-for-byte. On filesystems that permit non-UTF-8 path bytes, each invalid
byte is represented with the surrogateescape escape `\udc80` through
`\udcff` so the original byte string remains recoverable.

`report.v2.json` is the schema-v2 machine-readable contract. It is emitted
side-by-side whenever JSON output is selected and is deterministic in the same
way. Schema v2 always carries global `identity.duplicate_canonical_ids`
metadata and top-level `page_family` (`markdown`, `textile`, or `cooklang`).
Its deliberate breaking changes are:

- top-level `tool` provenance replaces `tool_version` with explicit `id`,
  audit implementation `version`, compatibility `release_id`, and
  `boris_grammar_pin` fields;
- source-record `coverage` is an array of `{ "type", "state" }` objects rather
  than a comma-encoded string;
- exceptions use stable `rule_id` and `subject` fields rather than `kind` and
  `record_id`, and carry structured `participants` (`role` plus `id`, with
  `source_path` added when a duplicated canonical id is ambiguous) when the
  engine knows the implicated records or targets. If a duplicated canonical
  id occupies a participant position, schema v2 emits one participant per
  canonical physical record, repeating the same `role` and `id` with distinct
  `source_path` values. Malformed records are outside the canonical index even
  when their raw frontmatter carries a colliding id, so they never become
  canonical target participants; a target absent from the canonical index
  remains a logical participant with no `source_path`. Two rules use a
  different shape. A `duplicate_id` exception's `subject` is the duplicated
  canonical id, and it lists one `{ "role": "path", "id": <source_path> }`
  participant per physical record in path order, with no separate
  `source_path` field. A `malformed_record` exception's `subject` is the
  source path, and its single `record` participant carries the raw
  frontmatter id (or the source path when no id is present) as `id`, plus
  `source_path`;
- top-level `missing_coverage` is a worklist of `{ "owner", "type", "state",
  "collection", "source_path" }` rows for coverage whose state is `missing`;
- delta rows carry `source_path` so duplicated canonical ids remain
  attributable to the exact record that changed; `coverage_changed` rows
  replace the legacy comma-encoded `from` and `to` strings with structured
  `from_coverage` and `to_coverage` arrays (other delta kinds keep scalar
  `from`/`to` values). Schema v2 matches malformed physical rows only by
  `source_path`, even when a malformed row's raw frontmatter id collides with
  a canonical id. A move or replacement at a different path produces one
  removed row and one added row. It does not rewrite the canonical record's
  row. Rows for malformed records without ids use `record_id: null` plus
  `source_path`. The schema-v1 delta keeps its historical id-only behavior and
  does not emit ID-less rows;
- poetry records carry `malformed_unit_details` entries with `source_path`,
  zero-based `unit_index`, one-based `start_line` and `end_line`, expected and
  observed line-block shapes, and a bounded excerpt from the first line.
  Unregistered poetry shapes are never analyzed as verse, so their synthetic
  unsupported-shape count has no unit-location entry.

Schema v2 otherwise preserves the schema-v1 totals, rollups, scoping labels,
alignment data, record ordering, and deterministic byte stability.

Markdown and HTML use the same reversible byte representation for untrusted
machine values (paths, canonical IDs, collection/type/status/owner-like
fields, and delta values) instead of emitting raw non-UTF-8 bytes. Printable
ASCII remains readable except for the escape introducer. Every ASCII control
byte (including NUL, whitespace controls, and DEL) appears as explicit
`\u0000`-style escape text; in those machine identity fields space is also
explicit (`\u0020`) so whitespace runs cannot collapse. Each valid non-ASCII
Unicode scalar value appears as `\uXXXX` escape text, with a surrogate pair
for scalar values outside the Basic Multilingual Plane, so Unicode
normalization by a renderer cannot collapse byte-distinct identities. Each
invalid byte appears as the literal escape text `\udc80` through `\udcff`;
a literal backslash byte appears as `\u005c` so that escape text cannot be
confused with input text.

Exception record IDs and details use a third form in Markdown and HTML: an
ASCII-only evidence string literal in JSON string syntax. `"` and `\` use
backslash escapes; newline, carriage return, and tab use `\n`, `\r`, and
`\t`; other ASCII control bytes and DEL use `\u0000`-style escapes; each valid
non-ASCII Unicode scalar value uses `\uXXXX`, with a surrogate pair outside
the Basic Multilingual Plane; and each invalid byte uses `\udc80` through
`\udcff`. This differs from the escaping in `report.json` and
`report.v2.json`, which keep valid UTF-8 bytes and DEL unescaped.

The `REPORT.md` reproduction command first applies the reversible byte
display encoding inside caller-controlled argument values and then
shell-quotes those displayed values. POSIX shell has no lossless UTF-8
literal spelling for arbitrary non-UTF-8 argument bytes, so an argument
displayed with any `\uXXXX` escape (including `\udc80` through `\udcff`
or `\u005c`) must be decoded after shell dequoting before those exact bytes
can be passed to another invocation.

Never emitted: absolute filesystem paths (the `REPORT.md` reproduction
command renders `--root=<project-root>`, `--policy=<policy-file>`, and
`--out=<output-dir>` placeholders instead of echoing caller paths; the
explicit `--revision` and semantic options are preserved), host usernames,
current timestamps, nondeterministic map ordering, random IDs. A source
revision string is permitted only when supplied via `--revision`. Every
caller-controlled value that survives into the reproduction command
(`--content-root`, `--revision`, `--collection`, format, fail-on) is emitted
with shell-safe argument boundaries. A displayed value made only of ASCII
letters, digits, `.`, `_`, `-`, and `/` (the set `[A-Za-z0-9._/-]`) is
emitted unquoted and byte-identical. Every other value is wrapped in single
quotes, with each embedded `'` written as `'\''`, so it remains exactly one
argument. This includes the empty string and any value that contains a space,
a quote, `:`, `,`, `=`, `+`, `@`, `%`, a shell metacharacter, or a `\uXXXX`
display escape. For example, `--revision=a:b` is rendered as
`--revision='a:b'`.

The HTML site is static — no JavaScript, no remote assets, no network
requests, accessible tables, links between pages, works from `file://` and
GitHub Pages. The report site is operational telemetry, not Boris content and
not archive canon.

## Collection scoping

`--collection=NAME` selects records whose physical collection is `NAME`, plus
poetry records mapped to source records in selected source collections.
Repeated `--collection` values are canonicalized before analysis: deduplicated
and sorted by unsigned byte order, so reversed argument order (and duplicated
flags) produce byte-identical reports and filter identity is independent of
argument order everywhere the list is compared (delta compatibility) or
rendered (`collection_filter`, `scope.collections`, the reproduction command,
and the terminal summary).

A source record is in scope when its physical collection is selected; a poetry
record is in scope when any of its resolved owner claims point to a source
record in a selected collection (this is what keeps a mapped poem visible in
its source's report). Unmapped poetry falls back to physical-collection
membership. Exceptions keyed by a policy exact mapping are also in scope when
the resolved mapping key or target belongs to the selected scope, so a stale
exact-mapping key stays visible in the filtered report for the collection that
owns the mapping.

Every section of a filtered report uses exactly this rule, so totals, verse
totals, coverage, density, alignment counts and records, exceptions, deltas,
per-record output, and exit-code findings always describe the same population —
including the terminal summary line, which prints the same scoped source/poetry
counts and scoped exception count as `report.json`. The report's `scope` field
labels the selection explicitly (`all`/global or
`source_collection_and_mapped_poetry` + the selected names), and a filtered
report is never presented beside unscoped global totals without that label.
Comparing a filtered report against an unfiltered previous report is rejected
as an incompatible population (see Delta mode). The schema-v1 `scope.type`
string retains its original name for compatibility even though the documented
rule includes physical collection membership.

## Delta mode

With `--previous-report`, the audit verifies schema and policy identity, then
reports: coverage-state changes, added/removed records, newly orphaned or
newly resolved poetry, verse-count changes, and placeholder-to-substantive
transitions. Reordered source files are not treated as changes. Delta input is
the schema-v1 `report.json` compatibility contract; pass that file, not
`report.v2.json`. Schema v1 has no page-family metadata, so the caller must
delta only against a baseline produced with the same `--textile`,
`--cooklang`, or default Markdown/MDX mode; the tool cannot prove that
mismatch from the legacy report.

Delta compatibility is strict and rejects missing fields rather than
defaulting them: the previous report must carry `format_id ==
boris-content-audit`, schema version 1 exactly, `mode == poetry`,
a compatible `source_root_label`, an identical `policy_digest`, and an
identical `collection_filter` (empty ↔ empty). A filtered run can only be
delted against a previous report produced with the same filter, and vice
versa — filtered and unfiltered populations are never compared as though they
were the same data. Every previous-record `source_path` must be unique,
including rows whose `id` is null; duplicates make the previous report
malformed and stop the run with exit 4 before report output is written.

Markdown and HTML change tables consume the schema-v2 delta. They include the
attributing source path and render coverage changes from the structured
`from_coverage`/`to_coverage` arrays as JSON arrays rather than the lossy
legacy comma-encoded strings retained for schema-v1 compatibility.

A canonical id is delta-comparable on the schema-v1 surface only when it is
unique in the current global index and was unique in the previous report.
Current global duplicates suppress legacy add/remove/compare rows even when
every participant is outside the collection filter; reports containing
duplicates supply previous-side knowledge through
`identity.duplicate_canonical_ids`. Schema v2 instead compares physical rows.
It attributes duplicated canonical ids by their distinct `source_path` values.
It matches malformed physical rows only by `source_path`, even when their raw
frontmatter carries an id. ID-less malformed rows use `record_id: null` plus
`source_path`. Unfiltered schema-v1 reports serialize the complete
non-malformed population, so their row counts decide whether a `duplicate_id`
diagnostic described a real duplicated population. This also prevents
Boris-v0.8.2's overloaded
`duplicate_id` ambiguous-parent diagnostic from suppressing a verse change on
a unique poem. Legacy filtered schema-v1 reports cannot represent duplicates
whose participants were all outside the filter; for those reports,
non-overloaded `duplicate_id` diagnostics remain a conservative fallback, the
known v0.8.2 ambiguous-parent diagnostic is not treated as population
duplication, and exact out-of-scope duplicate knowledge requires a baseline
whose report carries `identity` metadata.

## Input and resource bounds

The audit is deliberately bounded. Source pages are capped by the existing
frontmatter/source-size contract. Auxiliary contract inputs are stricter:
`--policy` must be a regular file of at most 1 MiB, and `--previous-report`
a regular file of at most 64 MiB, each reached without a symlink in any path
component (on macOS, `/tmp/...` is reached through a symlink; use a relative
path or `/private/tmp/...`).
Previous-report JSON nesting is limited to 64 containers. Violations are
contract errors (exit 4), never hangs, device reads, or crashes.

Discovery is capped at 50,000 candidate page files and exception accumulation
at 10,000 rows. Crossing either cap emits one structural `limit_exceeded`
finding; exception overflow suppresses later exceptions deterministically
rather than consuming unbounded memory.

A page directly at the content root has no collection prefix; collection-scoped
policy and filters apply to named child directories.

## Generic audit

`--mode=generic` is a standalone generic source audit. It reads every page
through the same discovery, identity, and frontmatter loader as poetry mode,
inspects Markdown bodies shallowly over their original bytes, and runs the
native modules that a repository-owned rule pack selects:

```sh
boris-content-audit --mode=generic \
  --root=/path/to/project --content-root=content \
  --rules=/path/to/rules.json --out=./generic-audit
```

Generic mode accepts only `--rules`, `--root`, `--content-root`, `--out`,
`--revision`, `--previous-findings`, `--run-cost`, `--scan-model`, and
`-q`/`--quiet`. Any poetry-only flag (`--policy`,
`--previous-report`, `--collection`, `--format`, `--fail-on`, `--textile`,
`--cooklang`) is a usage error (exit 2), so a generic run is never a poetry
run with ignored arguments. The output directory holds exactly the ownership
marker and `findings.v1.json` (plus `baseline.v1.json` with
`--previous-findings`, and the noncanonical `run-cost.v1.json` with
`--run-cost`, and `scan-conformance.v1.json` with `--scan-model`), published
through the same owned-stage
machinery. Exit codes: 0 after a successful run, whatever the findings; 2
usage; 3 I/O or ownership; 4 for a missing, unreadable, or rejected rule pack
or a previous findings or scan model document.
A rejected pack prints one exact diagnostic such as
`$.rules[2].params.min_words: out_of_range: expected integer in 1..64, found 65`.
Rules may declare `blocking` intent. The engine records it in every finding
and in the summary and never changes the exit status because of it; a
consumer decides whether to enforce it.

| Document | Contract |
| --- | --- |
| [docs/rule-pack-v1.md](docs/rule-pack-v1.md) | Rule-pack schema, errors, canonical form, digests |
| [docs/rule-pack-v2.md](docs/rule-pack-v2.md) | Rule-pack schema 2: scoped exclusions, reviewed exceptions, population declarations |
| [docs/rule-pack-v3.md](docs/rule-pack-v3.md) | Rule-pack schema 3: continuity declarations for deliberate rule migrations |
| [docs/populations.md](docs/populations.md) | Physical occurrences, logical populations, evidence, and expected-copy comparison |
| [docs/source-inspection.md](docs/source-inspection.md) | Source catalog, Markdown blocks, content mask, malformed input |
| [docs/generic-audit.md](docs/generic-audit.md) | Index planning, module semantics, `findings.v1.json`, bounds |
| [docs/scan-conformance.md](docs/scan-conformance.md) | Optional `--scan-model` conformance with `boris scan`, known differences |
| [docs/baselines.md](docs/baselines.md) | `--previous-findings`, `baseline.v1.json`, factual comparison classes |
| [Standalone review worklists](docs/consumer.md) | Export grouped evidence, open source spans, and hand off review state without Capture Vector |

[`fixtures/generic/filed-sample.rules.json`](fixtures/generic/filed-sample.rules.json)
is a sample pack built from the Filed prototype discoveries. Filed owns its
real rule pack.

## Safety and output ownership

The tool:

- refuses source/output overlap and output paths inside the content root,
  including aliases of the same directory on case-insensitive filesystems or
  bind mounts (the check compares filesystem identity, not only path strings);
- resolves `..` in `--root` and `--out` lexically while still rejecting
  `--content-root` values that escape `--root`;
- never follows symlinks during discovery (they are skipped; see
  [Discovery](#discovery)), and refuses a symlink in any existing component
  of the audited root, content root, and output path; directories are opened
  one component at a time relative to the previous descriptor, and every
  stage, backup, and publish rename is relative to the pinned output parent,
  so a component swapped for a symlink during the run is refused too;
- refuses replacing a non-empty unmarked output directory, and treats the
  public ownership marker as necessary but not sufficient: a non-empty output,
  stage, or backup may contain only the exact report artifacts this tool can
  emit (`report.json`, `report.v2.json`, `REPORT.md`, `findings.v1.json`,
  `baseline.v1.json`, `run-cost.v1.json`, `scan-conformance.v1.json`), all
  as regular files or the expected `site/` directory, so either mode can
  replace the other's output;
- stages output in a sibling temporary directory, publishes atomically, and
  restores a surviving owned backup before reusing an output path whose final
  report is absent;
- cleans temporary stages after failure and leaves the previous valid report
  intact;
- never mutates source files (tests hash source trees before and after).

## Determinism

Sorted path traversal, sorted canonical IDs, fixed JSON field ordering, stable
Markdown/HTML ordering, no host timestamps, no random temporary values in
final reports. A second execution produces byte-identical output — covered by
the `byte-identical second run` test.

## Consumer example

See [`docs/github-actions.md`](docs/github-actions.md) for a consumer-repo
workflow that runs the audit on pull requests, uploads the report artifact,
writes an executive summary to the step summary, publishes `site/` to GitHub
Pages from main, and never commits generated reports back into the content
repository.
