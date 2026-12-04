# Compatibility baselines

The compatibility suite pins the observable contract that later refactors
must not change by accident: report bytes, exit classes, output ownership,
discovery of symlinks and non-regular entries, scoped reports, and repeat
determinism. It runs as part of `zig build test`.

## What is pinned

| Area | Where | How |
|---|---|---|
| `report.json`, `report.v2.json`, `REPORT.md` bytes | `fixtures/compat/golden/<case>/` | byte comparison per case |
| Poetry coverage, mapping, placeholder, empty, orphan, missing target | case `poetry` (`fixtures/compat/cases/poetry/`) | golden bytes, exit 1 |
| Scoped (`--collection`) report | case `poetry-scoped` | golden bytes, exit 1 |
| Malformed input (unclosed, BOM, invalid UTF-8, duplicate key and id, bad status, bad id, CRLF, legacy key, bad verse shape, odd path) | case `malformed` | golden bytes, exit 1 |
| Unicode and path display (NFC and emoji paths, NFD/RTL/zero-width titles, non-policy accented collection, Markdown/HTML metacharacters) | case `unicode` | golden bytes, exit 0 |
| Symlinked pages and directories (inside and escaping the tree) become `skipped_entry` rows and are never read | case `symlinks` (built at test time) | golden bytes, exit 0 |
| Byte-identical repeat runs, including `site/` | every golden case | two runs compared |
| Exit classes 0-4 per input class | `compat: exit classes per input class` | exact exit codes |
| Output ownership: closed artifact set, owned replacement, no stage or backup leftovers, forged marker, foreign backup | `compat: output ownership` | entry lists and survivors |
| Generic `findings.v1.json` bytes for the sample rule pack over `fixtures/generic/` (aphorism endings, cross-record verse, containment vocabulary, dash distribution, malformed and unclosed-fence inputs), repeat runs, read-only source tree, semantic anchors | case `generic` (`compat: generic findings golden, …`) | golden bytes, exit 0 |
| Generic `findings.v1.json` bytes for the slice 4 mechanism pack over `fixtures/mechanisms/` (phrases, placeholders, and the later mechanisms), repeat runs, read-only source tree | case `mechanisms` (`compat: mechanisms golden, …`) | golden bytes, exit 0 |
| Finding identity across line churn, passage moves, and section changes; catalog versus content provenance | `compat: finding identity ignores line churn and moves; …` | equal finding ids, equal or different evidence digests |
| `baseline.v1.json` bytes for `fixtures/baseline/` against the pinned generic findings; findings bytes independent of the previous input | case `baseline` (`compat: baseline golden …`) | golden bytes, exit 0 |
| Declared continuity across a rule migration; an unmatched declaration has no effect | case `baseline-continued` (`compat: declared continuity …`) | golden bytes |
| Optional `boris scan` conformance: one documented difference on `fixtures/scan/`, full conformance on the generic sample, findings independent of the oracle, refusals | case `scan` (`compat: boris scan conformance …`) | golden bytes, exit codes |
| `--run-cost` is opt-in, generic-only, and changes no other artifact byte | `compat: the run-cost manifest is opt-in …` | entry lists, byte equality, phase order |
| `--previous-findings` refusals (absent, symlink, poetry report, pack id, content root, revision) and self-comparison | `compat: previous findings are bounded inputs …` | exact exit codes, all `unchanged` |
| Generic exit classes and flag isolation; mutual output ownership with poetry | `compat: generic mode exit classes and flag isolation` | exact exit codes and entry lists |

The schema-v1 delta bytes stay pinned separately by `fixtures/v1-byte-compat/`
(see its `PROVENANCE.md`).

## Accidental drift and intentional evolution

A drift failure names the case and artifact, prints the golden and actual
SHA-256, prints the first difference, and writes the actual bytes to
`.zig-cache/compat-actual/<case>/`. Compare them with:

    diff -r fixtures/compat/golden/<case> .zig-cache/compat-actual/<case>

Treat any unexplained difference as a regression.

An intentional contract change, such as a new report field or a version
bump, is recorded explicitly:

    zig build test -Dupdate-compat
    git diff fixtures/compat/golden

Commit the regenerated goldens in the same PR as the change. The PR must
explain each golden hunk. A change in an exit class or in ownership
behaviour requires an edit to `src/compat.zig`, which is also reviewed.

## Filed consumer baseline

`fixtures/compat/filed-baseline.txt` is the poetry-report baseline for the
Filed corpus. It is labelled by tool build, Filed commit, and policy digest,
and records the totals and the SHA-256 of every JSON and Markdown artifact
for the full run and the run scoped to the policy's eligible collections. The
suite does not run it because the corpus is external. To recapture or verify
it with a checkout of `drawmeanelephant/filed.fyi`:

    zig build -Doptimize=ReleaseSafe
    scripts/capture-filed-baseline.sh zig-out/bin/boris-content-audit ../filed.fyi /private/tmp/filed-baseline > /private/tmp/filed-baseline.txt
    diff fixtures/compat/filed-baseline.txt /private/tmp/filed-baseline.txt

The script only reads the Filed checkout. A difference is expected only when
the tool build line, Filed commit, or policy digest also differs.
