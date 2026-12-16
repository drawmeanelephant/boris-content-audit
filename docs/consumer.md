# Consume a generic audit without a review service

The Zig CLI owns inspection, grouping, limits, and comparison. The optional
[headless consumer](../fixtures/consumer/worklist.py) runs that CLI and
exports a JSON worklist on stdout. It needs Python 3.9+ and the standard
library, not Capture Vector. The CLI itself needs neither.

## Export a worklist

From the repository root on macOS or Linux:

```sh
zig build
run=$(mktemp -d)
run=$(cd "$run" && pwd -P)
python3 fixtures/consumer/worklist.py --audit=zig-out/bin/boris-content-audit \
  --root=fixtures/generic --rules=fixtures/generic/filed-sample.rules.json \
  --out="$run/first" > "$run/first.json"
python3 fixtures/consumer/worklist.py --audit=zig-out/bin/boris-content-audit \
  --root=fixtures/baseline --rules=fixtures/baseline/current.rules.json \
  --previous-findings="$run/first/findings.v1.json" \
  --out="$run/second" > "$run/second.json"
python3 fixtures/consumer/check.py -v
```

Pin a trusted binary outside the audited repository. Pass `--revision`
when the checkout represents a known revision. `--content-root` defaults
to `content`. An explicit `--rules` path wins (relative to the caller's
working directory). Otherwise the consumer uses exactly
`<root>/.boris/audit.rules.json`. It never walks parents, combines packs,
downloads rules, or falls back after rejection. The CLI still requires
an explicit pack; discovery belongs to the caller.

## Machine boundary

The CLI publishes [findings](generic-audit.md) and, when requested,
a [baseline](baselines.md) in its owned output directory. Supply the
previous **findings**, not a worklist or baseline. Keep the worklist and
review state outside that directory.

The consumer's `boris-content-audit-worklist` schema 1 is one JSON document.
These sections travel together so an interrupted export cannot mix runs:

| Section | Meaning |
| --- | --- |
| `manifest` | Run identity: tool, source, rule pack, provenance, inputs, per-rule limits, summary and `artifacts` mapping filenames to `sha256:` digests of their exact bytes. Check skips and truncation before interpreting absence. |
| `items` | One row per current finding, in engine order, including subject, measurements, exception, severity, blocking intent, grouped physical occurrences and `delta` (the engine's row or `null` without comparison). |
| `occurrence_overflow` | One `{rule_id, finding_id, omitted}` per incomplete group. `omitted` is the exact count minus listed locations. The engine retains at most 500 locations; there is no second page of spans. Never invent missing paths or treat an incomplete list as exhaustive. |
| `populations` | Engine declarations, counts and logical groups. Join each occurrence's `memberships` by `population_id`, preserving roles and unresolved or ambiguous groups. A missing entry in a capped list is not evidence of no membership. |
| `comparison` | `null` without a baseline. Otherwise the baseline metadata, rule transitions, continuity, summary and `previous_only` rows with no current finding. Never discard a removed rule's evidence or infer resolution from absence. |

Require the expected format and schema version, ignore unknown fields,
and pin compatible engine semantics. The example consumes its own fresh,
trusted CLI output in memory, not arbitrary uploaded reports.

### Navigate and hand off review

Resolve each occurrence's `path` beneath the audited content root in
the same source snapshot. Reject escapes and symlinks. Slice the original
bytes at `[byte_start, byte_end)` before decoding. Lines and byte columns
are one-based. In the first example, bytes 333 through 364 of
`aphorisms/aph-001.md` include the Markdown emphasis markers. A single
finding links that span to two others. In the population fixture,
standalone and embedded copies have distinct physical paths but share
one logical population.

Scope external reviews to repository and pack. Match by `finding_id`,
not line or rule name, and compare `evidence_digest` before reusing a
decision. Store assignee, disposition, notes and the reviewed digest in
the consumer. A declared transition may relate *different* IDs: surface
the engine's continuity row for review rather than transferring approval
automatically. `no_longer_observed` is an observation, not a closed task.
`blocking_intent` is repository data. Only an explicit trusted consumer
policy may turn it into a failed check. Neither the CLI nor this export
fails a run for findings.

This is an optional generic adapter, not a change to the
[Capture Vector poetry integration](https://github.com/drawmeanelephant/capture-vector/issues/376).
That integration can keep its pinned binary and poetry reports.

## Failure and cancellation

Only accept a complete document after exit 0. The exporter reports a
handled failure on stderr as `boris-content-audit-error` schema 1 with
`exit`, `class`, and diagnostic `message`. Branch on the code and class,
not diagnostic wording.

| Exit | Class |
| --- | --- |
| 0 | Successful export, including blocking intent |
| 2 | `usage`: invalid arguments |
| 3 | `io`: execution, ownership or file error; `interrupted`: child signal or unexpected exit |
| 4 | `validation`: CLI rejected an input; `artifact`: incompatible or inconsistent output |

Exit 1 is not a generic findings signal. On cancellation stop the process
group, wait for termination and discard partial stdout, even if the child
already published. Use a private output path per concurrent run. Capture
stdout to a new temporary file, validate it, then rename it on the same
filesystem to replace an accepted worklist. Never redirect over the last
accepted copy. An older report can survive a failed run; its presence
does not indicate success. Leave stage and backup recovery to the
[CLI publisher](../README.md#safety-and-output-ownership).
