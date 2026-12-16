# Generic source audit

The generic audit (`--mode=generic --rules=FILE`) runs the native modules
that a [rule pack](rule-pack-v1.md) selects over every inspectable source. Sources
are read through the [source catalog and Markdown inspection](source-inspection.md).
The audit is deterministic, read-only, offline, and bounded.

## Demand-driven indexes

Modules read only shared, corpus-wide indexes. The planner takes the union of
the indexes the selected rules need and adds their dependencies. The builder
then builds each planned index once, and every rule reads the same copy.
Indexes do not depend on scope. Rules filter by collection and block kind
when they read an index.

| Index | Depends on | Content |
| --- | --- | --- |
| `blocks` | none | Inspection blocks and sections per source. |
| `content_mask` | `blocks` | The offset-preserving prose mask per source. |
| `passages` | `blocks` | Every block of two or more lines, with normalized exact text. |
| `sentences` | `content_mask` | Sentences segmented from the mask. |
| `populations` | `blocks` | Declared [populations](populations.md), resolved and aligned. Built when the pack declares populations. |
| `words` | `content_mask` | Word tokens per source, with sentence breaks, and a line-start table. |
| `inlines` | `blocks` | Inline constructs per source (links, images, autolinks, wiki links, reference links and definitions, code spans, inline HTML and comments), with their targets. |

| Module | Reads |
| --- | --- |
| `text.exact-duplicate-passages` | `passages` |
| `text.repeated-sentences` | `sentences` |
| `text.literal-inventory` | `content_mask` |
| `text.punctuation-inventory` | `content_mask` |
| `population.companion-copies` | `populations` |
| `structure.section-fingerprints` | `blocks` |
| `text.phrase-frequency` | `words` |
| `text.near-duplicate-passages` | `words` |
| `text.link-inventory` | `inlines` |
| `structure.formatting-composition` | `content_mask`, `inlines` |
| `text.placeholder-literals` | `content_mask` |

For example, a pack that has only inventory rules never segments sentences.

## Modules

Every module reports occurrences in source-path order, then byte-offset
order. Each occurrence has an exact byte span, a line range, and a byte
column in the original file.

### `text.exact-duplicate-passages` v1

A passage is one in-scope block that has at least `min_lines` lines. Two
passages are equal when their original bytes are equal after two
normalizations: `\r` is removed, and trailing spaces and tabs are removed from
each line (Markdown hard-break spaces). Leading indentation and block markers
such as `>` remain significant. A finding is a group of equal passages with
at least two occurrences in at least `min_records` distinct sources.

Measurements: `occurrences`, `records`, `collections`, `lines`, `bytes`.

### `text.repeated-sentences` v1

Sentences are segmented from the content mask, so code, comments, link
destinations, and markup never join a sentence. A sentence ends at a run of
`.`, `!`, `?`, or `…`, plus any closing `*`, `_`, quotes, `)`, or `]`, when
the next character is whitespace or the block ends. Text at the end of a
block without a terminator is also a sentence. There is no abbreviation list:
segmentation uses punctuation only. A sentence's key is its masked text with
each whitespace run collapsed to one space. Sentences over 1,024 bytes are not
indexed.

Each rule normalizes the key: `ignore_emphasis` removes `*` and `_`, and
`case_sensitive: false` folds ASCII case. A sentence is a candidate when it
has at least `min_words` words (whitespace-separated tokens that contain a
letter or digit) and, with `position: "block_final"`, when it is the last
sentence of its block. A finding is a group of equal keys with at least
`min_occurrences` occurrences in at least `min_records` distinct sources.

Measurements: `occurrences`, `records`, `collections`, `words`, `bytes`.

Repetition findings are ordered by records (descending), then occurrences
(descending), then subject bytes.

### `text.literal-inventory` v1

The module counts each literal in the content mask of in-scope blocks. ASCII
case folding applies unless `case_sensitive` is true. With `whole_word`, the
characters before and after a match must not be word characters. Word
characters are ASCII letters, ASCII digits, `_`, and non-ASCII characters
outside the punctuation and symbol ranges U+0080–U+00BF, U+2000–U+2BFF,
U+3000–U+303F, U+FE30–U+FE4F, and U+FF00–U+FF0F. So `contained—nothing`
matches `contained`. The module emits one finding for each literal that has
at least `min_occurrences` occurrences, in canonical literal order.

### `text.punctuation-inventory` v1

The module counts each configured character in the content mask of in-scope
blocks. It emits one finding for every configured character, including
characters with zero occurrences, in code-point order.

Both inventories report the measurements `occurrences`, `records`,
`inspected_bytes` (the total length of in-scope blocks), and `per_million_bytes`
(`occurrences × 1000000 / inspected_bytes`, floored). They also report a
per-collection distribution with one row for every in-scope collection, even
a collection with no occurrences. Each row has `occurrences`, `records`,
`inspected_bytes`, and `per_million_bytes`.

### `population.companion-copies` v1

The module reports one finding per [population](populations.md) of its
declarations, in population id order. The subject is the population id. The
occurrences are the members: for each member, the span from its first to its
last member block. A finding also has a `population` object (`population_id`,
`status`, `reason`, `copy`) and a `divergences` list. Each divergence has a
`kind` and the exact location of the block on the `standalone` side and on
the `embedded` side (`null` for a side that has no block).

Measurements: `members`, `standalone_blocks`, `exact`, `formatting_differs`,
`text_differs`, `missing_from_embedded`, `extra_in_embedded`.

### `structure.section-fingerprints` v1

| Param | Default | Range |
| --- | --- | --- |
| `min_level` | `2` | 1–6 |
| `max_level` | `2` | `min_level`–6 |
| `min_records` | `2` | 2–100000 |
| `titles` | `true` | boolean |

A record's outline is its headings with a level from `min_level` to
`max_level`, in document order, one line each: the level's `#` markers, then
a space and the title when `titles` is true. A trailing `{#anchor}` is
removed from the title. A finding is a group of in-scope records with equal
outlines, in at least `min_records` records. Each record has one occurrence,
from its first outline heading to its last. Records without outline headings,
or with more than 256, are not fingerprinted. `scope.blocks` is rejected for
this module, because it reads headings only.

The default (level 2, with titles) reports repeated section organization,
for example mascots that share `## Image`, `## Biography`, `## Aphorisms`,
`## Haiku Log`, and `## Limerick Log`. With `titles: false`, the subject is a
structure shape such as `#\n##\n##`.

Measurements: `occurrences`, `records`, `collections`, `headings`, `bytes`.
Findings are ordered like repetition findings.

### Words

The `words` index splits the content mask of every block into words. A word
is a maximal run of word characters (as defined for `text.literal-inventory`
below), and a single `'` or U+2019 between two word characters stays inside
the word, so `don’t` is one word and `well-known` is two. A word has a
sentence break before it when it opens its block or when a `.`, `!`, `?`, or
`…` lies between it and the previous word. The index stores at most 250,000
words per source; a source over the bound is reported by every rule that
reads it (see `limits_reached`).

### `text.phrase-frequency` v1

A phrase is `n` consecutive words of one in-scope block with no sentence
break between them. Line breaks inside a block do not break a phrase. The
key is the words joined by one space, ASCII case-folded unless
`case_sensitive` is true. Phrases over 256 bytes are not counted. A finding
is a key with at least `min_occurrences` occurrences in at least
`min_records` records. Each occurrence spans the original bytes from the
first word's start to the last word's end.

Measurements: `occurrences`, `records`, `collections`, `words` (`n`),
`bytes` (of the key), `inspected_bytes`, and `per_million_bytes`. The
finding has the same per-collection `distribution` as the inventories.
Findings are ordered like repetition findings.

The module counts at most 1,000,000 distinct phrases per rule. After that,
unseen phrases are not counted, and the rule reports the bound
`max_distinct_phrases` with the number of occurrences it could not count.
The occurrence lists come from a second scan for the kept phrases only, so
memory grows with distinct phrases, never with occurrences.

### `text.placeholder-literals` v1

The module finds placeholder text in the content mask of in-scope blocks
and groups the matches by their exact text. The classes are closed shapes,
not patterns a pack can write:

| Class | Matches |
| --- | --- |
| `todo_markers` | The whole words `TODO`, `TBD`, `TBA`, `FIXME`, `XXX`, and `TK`, case-sensitive. `Todo` and `TODOS` do not match. |
| `lorem_ipsum` | `lorem ipsum`, ASCII case-insensitive, at word boundaries. |
| `template_tokens` | `{{ … }}` or `{% … %}` on one line, at most 128 bytes. |
| `bracket_placeholders` | `[ … ]` on one line, at most 128 bytes, with no nested `[`, whose content has at least two ASCII capitals and no ASCII lowercase letter (`[TK]`, `[INSERT NAME]`), or is `citation needed` in any ASCII case. Link text is masked, so links never match. |

Each of `literals` matches exactly, and an edge that is a word character
must not continue a word in the text. A finding is a matched text in at
least `min_records` records. Measurements: `occurrences`, `records`,
`collections`, `bytes`. Findings are ordered like repetition findings.

### `text.near-duplicate-passages` v1

A passage is one in-scope block with at least `min_words` words. Its text
is its words joined by one space, ASCII case-folded unless `case_sensitive`
is true, so blocks that differ only in punctuation, markup, case, or line
breaks have the same text. Blocks with the same text are one text with
several occurrences: exact repetition is what `text.exact-duplicate-passages`
measures, so a text is never paired with itself.

A text's shingles are its runs of `shingle_words` consecutive words, hashed
with 64-bit Wyhash (seed 0). Similarity is the Jaccard index of two texts'
shingle sets: shared shingles × 100 / shingles in either, floored. A finding
is a pair of texts with at least `min_similarity` that occur in at least two
records.

Candidate generation is bounded and never compares all pairs:

1. Each text's sketch is its 32 smallest shingle hashes.
2. Texts that share a sketch hash meet in that hash's bucket. A bucket with
   more than 64 texts is skipped (`max_bucket_texts`): a shingle that common
   is boilerplate.
3. Pairs in the same bucket count their shared sketch hashes. At most
   1,000,000 distinct pairs are tracked (`max_candidate_pairs`).
4. Pairs that share at least two sketch hashes are candidates. At most
   200,000 are measured (`max_compared_pairs`), most shared hashes first,
   then by text id.
5. Every measured pair's similarity is computed exactly over the full
   shingle sets.

Passages with more than 2,000 words are not compared (`max_passage_words`).
Every bound that removes work is reported in `limits_reached`.

The subject kind is `passage_pair`, and its text is the two texts in byte
order, separated by a line that holds only `≈` (U+2248). The occurrences are
every block of both texts, in path order. Measurements: `occurrences`,
`records`, `words_a`, `words_b`, `shingles_a`, `shingles_b`,
`shared_shingles`, `similarity_percent`, and `containment_percent` (shared
shingles × 100 / the smaller set). After `measurements`, the finding lists
its evidence:

```json
"match_count": 4, "matches_listed": 4,
"matches": [
  {"side": "a", "words": 20, "path": "notes/n-002.md", "…": "…", "byte_start": 62, "byte_end": 166, "line_start": 8, "line_end": 9, "column": 1}
]
```

A match is a maximal run of words in the first block of one side (`a` or
`b`, the subject order) that is covered by shingles the other side also has.
So the unmatched bytes between matches are exactly what differs. At most
128 matches are listed; `match_count` is exact.

Findings are ordered by similarity (descending), shared shingles
(descending), then subject bytes.

### Inline constructs

The `inlines` index runs the same inline scan as the content mask, so it
records exactly the constructs that the mask hides or unwraps, in blocks
other than code, comment, and HTML blocks:

| Kind | Form | Target |
| --- | --- | --- |
| `link` | `[text](target)` | `target` |
| `image` | `![alt](target)` | `target` |
| `reference_link` | `[text][label]`, `[text][]` | `label`, or `text` for `[text][]` |
| `reference_definition` | A paragraph line `[label]: target` with up to three leading spaces | `target` |
| `wiki_link` | `[[target]]`, `[[target\|label]]` | `target` |
| `autolink` | `<scheme:…>` (a 2–32 byte scheme) or `<local@host>`, without spaces | the text between `<` and `>` |
| `code_span`, `html`, `comment` | Inline code, inline tags, inline `<!-- -->` | none |

Link targets contain no whitespace, so `[text](target "title")` is not a
link: the mask leaves it as prose too.

### `text.link-inventory` v1

The module groups the in-scope links of the selected `kinds` by their
target exactly as written. It never resolves, normalizes, or fetches a
target: `../r.md` and `r.md` are different targets, and no network is used.
A finding is a target with at least `min_occurrences` occurrences. Each
occurrence spans the whole construct. Measurements: `occurrences`,
`records`, `collections`, `bytes`, then one count per selected kind, in the
kind order above. Findings are ordered like repetition findings. The
subject kind is `link_target`.

Resolving relative targets against the catalog (broken internal links) is
deferred: it needs a site's URL and permalink rules, which belong in a rule
pack schema that does not exist yet.

### `structure.formatting-composition` v1

The module counts formatting in in-scope blocks: one `block.*` feature per
block kind (each in-scope block counts once), and these inline features:

| Feature | Counted from |
| --- | --- |
| `inline.code_span`, `inline.link`, `inline.image`, `inline.autolink`, `inline.wiki_link`, `inline.reference_link`, `inline.html` | the `inlines` index |
| `inline.emphasis`, `inline.strong`, `inline.strikethrough` | delimiter runs of `*`, `_`, and `~~` in the content mask |
| `inline.hard_break` | a line that is not its block's last and ends with two or more spaces or a backslash, in paragraphs, block quotes, and list items |

Emphasis uses a bounded delimiter stack (64 open runs per block), not
CommonMark's full algorithm: a run that can open is pushed, and a run that
can close pairs with the nearest open run of the same character. A run can
open when the next character is not whitespace and close when the previous
one is not; `_` also needs a non-alphanumeric character on the outer side,
so `snake_case_word` is not emphasis. One delimiter is emphasis, two strong,
three both. Inline features are not counted in code, comment, or HTML
blocks.

The module emits one finding per selected feature, including features with
zero occurrences, in the order of the `features` vocabulary. The subject
kind is `feature`. Findings have the inventory measurements and
per-collection `distribution`, so composition compares across collections.
Emphasis occurrences are listed in offset order.

## `findings.v1.json`

The output directory holds exactly the ownership marker and
`findings.v1.json`, plus `baseline.v1.json` when `--previous-findings` is
given (see [baselines.md](baselines.md)) and `run-cost.v1.json` when
`--run-cost` is given (see [Run cost](#run-cost)), and
`scan-conformance.v1.json` when `--scan-model` is given (see
[scan-conformance.md](scan-conformance.md)). The document depends only on the rule pack, the audited
paths and bytes, the explicit `--content-root` and `--revision` values, and
the tool release. It contains no timestamps, host paths, or environment
values, so repeat runs over unchanged input are byte-identical. Keys appear in
the order shown below. Every number is an integer.

```json
{
  "format": "boris-content-audit-findings",
  "schema_version": 1,
  "tool": {"release_id": "boris-content-audit/0.2.0", "version": "0.2.0"},
  "invocation": "boris-content-audit --mode=generic --root=<project-root> --content-root=content --rules=<rule-pack> --out=<output-dir>",
  "source": { "content_root": "content", "page_family": "markdown", "revision": null },
  "rule_pack": { "pack_id": "…", "pack_version": "…", "schema_version": 1, "digest": "sha256:…" },
  "inputs": {
    "discovered": 11, "audited": 11, "inspected": 10,
    "discovery_truncated": false, "corpus_truncated": false,
    "corpus_digest": "sha256:…",
    "not_inspected_count": 1,
    "not_inspected": [{"path": "lorelog/bad-utf8.md", "status": "malformed", "reason": "invalid_utf8"}],
    "skipped_entry_count": 0, "skipped_entries": [],
    "inspection_issue_count": 1,
    "inspection_issues": [{"path": "lorelog/llg-0002.md", "issues": ["unclosed_fence"]}]
  },
  "indexes": ["blocks", "content_mask", "passages", "sentences"],
  "bounds": { "max_occurrences_per_finding": 500, "…": "…" },
  "rules": [ { "id": "…", "module": "…", "module_version": 1, "instance_digest": "sha256:…",
               "severity": "warning", "blocking_intent": true,
               "finding_count": 2, "candidate_count": 2, "findings_truncated": false,
               "excluded_sources": 0, "stale_exclusions": [],
               "limits_reached": [{"bound": "max_occurrences_per_finding", "count": 1}] } ],
  "summary": { "findings": 11, "blocking_intent_findings": 2, "truncated_rules": 0,
               "excepted_findings": 1, "unmatched_exceptions": 0 },
  "findings": [ {
    "finding_id": "sha256:…",
    "rule_id": "aphorism-generic-endings",
    "module": "text.repeated-sentences", "module_version": 1,
    "rule_instance_digest": "sha256:…",
    "severity": "warning", "blocking_intent": true,
    "subject": {"kind": "sentence", "text": "The system kept the ritual and misplaced the function."},
    "measurements": {"occurrences": 3, "records": 3, "collections": 1, "words": 9, "bytes": 54},
    "occurrence_count": 3, "occurrences_listed": 3,
    "occurrences": [
      {"path": "aphorisms/aph-001.md", "record_id": "aphorisms/APH-0001", "collection": "aphorisms",
       "block": "paragraph", "section": ["Blamey McTypoface Aphorisms"],
       "byte_start": 212, "byte_end": 270, "line_start": 10, "line_end": 10, "column": 87}
    ],
    "exception": {"id": "ritual-ending-reviewed", "reason": "Deliberate house refrain."},
    "evidence_digest": "sha256:…"
  } ],
  "exceptions": [
    {"id": "ritual-ending-reviewed", "rule_id": "aphorism-generic-endings", "finding_id": "sha256:…", "matched": true}
  ],
  "populations": {
    "declarations": [ { "id": "mascot-aphorisms", "standalone_records": 2, "populations": 2,
                        "resolved": 2, "ambiguous": 0, "unresolved": 0,
                        "copies": {"exact": 0, "formatting_differs": 2, "diverged": 0, "not_located": 0, "comparison_limit": 0},
                        "stale_mapping_count": 0, "stale_mappings": [] } ],
    "population_count": 2, "populations_listed": 2,
    "list": [ {
      "population_id": "mascot-aphorisms:aphorisms/APH-0004", "status": "resolved", "reason": null,
      "copy": "formatting_differs", "declaration": "mascot-aphorisms", "standalone_id": "aphorisms/APH-0004",
      "measurements": {"standalone_blocks": 11, "exact": 6, "formatting_differs": 5, "text_differs": 0,
                       "missing_from_embedded": 0, "extra_in_embedded": 0},
      "evidence": [ {"kind": "mapping", "host_id": "mascots/M-0004", "declared_by": null, "relation": null} ],
      "members": [
        {"role": "standalone", "path": "aphorisms/APH-004.boily-mcplaterton.md", "record_id": "aphorisms/APH-0004",
         "collection": "aphorisms", "blocks": 11, "section": ["Boily McPlaterton Aphorisms"],
         "byte_start": 216, "byte_end": 1523, "line_start": 12, "line_end": 52},
        {"role": "embedded", "path": "mascots/004.boily-mcplaterton.md", "…": "…"}
      ]
    } ]
  },
  "provenance": {
    "catalog_digest": "sha256:…", "content_digest": "sha256:…", "rule_pack_digest": "sha256:…",
    "engine": { "release_id": "boris-content-audit/0.2.0", "findings_revision": 5, "inspection_semantics": 1,
                "modules": [ {"module": "text.exact-duplicate-passages", "version": 1}, "…" ] }
  }
}
```

Every occurrence ends with its memberships:

```json
{"path": "mascots/004.boily-mcplaterton.md", "…": "…", "column": 1,
 "memberships": [{"population_id": "haiku-companions:haikus/HAI-0004", "role": "embedded"}]}
```

| Field | Meaning |
| --- | --- |
| `invocation` | A reproduction command with placeholders for host paths, quoted the same way as the poetry `REPORT.md` command. |
| `inputs.audited` | Catalog entries: the discovered pages up to the 50,000-file prefix. |
| `inputs.corpus_digest` | SHA-256 over each audited entry's path, status, and content SHA-256, in path order. It identifies the inputs that produced the findings. |
| `inputs.not_inspected` | Entries that are not `inspectable`, with their status and poetry malformed reason. At most 1,000 are listed; the count is exact. |
| `inputs.skipped_entries` | Symlinks and non-regular files that discovery refused. |
| `inputs.inspection_issues` | Inspected sources with an inspection issue (`unclosed_fence`, `unclosed_comment`, `block_limit`, `section_limit`). |
| `indexes` | The indexes the planner built, in build order. |
| `rules[].candidate_count` | Findings that met the rule's thresholds before the per-rule cap. `findings_truncated` is true when the cap removed some. |
| `finding_id` | SHA-256 over `rule_instance_digest`, the subject kind, and the subject text. It is stable when the rule is renamed or its severity or blocking intent changes, and when unrelated sources change. Source locations are evidence, not identity: moving a passage, or adding lines above it, keeps its finding id. |
| `evidence_digest` | SHA-256 over the finding's evidence without byte, line, and column positions: the measurements, the distribution, the population status and listed divergences, `occurrence_count`, and each listed occurrence's path, record id, collection, block kind, section path, and memberships. Two runs with equal finding ids and equal evidence digests observed the same thing in the same records and sections. Line churn does not change it. Moving an occurrence to another section or record does. The serialization is internal; compare digests for equality only. |
| `blocking_intent` | The rule's `blocking` flag. It is data for consumers. The engine exit status ignores it. |
| `subject` | `passage`, `sentence`, `literal`, `character`, `population`, `outline`, `phrase`, `placeholder`, `passage_pair`, `link_target`, or `feature`, with the normalized text that the finding groups or counts. |
| `measurements` | Module-specific integers in a fixed order (see [Modules](#modules)). |
| `distribution` | Inventory modules only: one row per in-scope collection, sorted by name. Each row has `collection`, `occurrences`, `records`, `inspected_bytes`, and `per_million_bytes`. |
| `occurrences[]` | Exact locations in the original file: content-root-relative `path`, `record_id` (explicit or path-derived id, or `null`), `collection`, the block kind, the heading `section` path, the byte span `[byte_start, byte_end)`, the 1-based inclusive line range, and the 1-based byte `column` of `byte_start`. |
| `occurrences_listed` | The number of listed occurrences. It is less than `occurrence_count` only when the 500-location cap applies. |
| `rules[].excluded_sources` | Catalog entries that the rule's [scoped exclusions](rule-pack-v2.md#scoped-exclusions) removed from that rule. |
| `rules[].stale_exclusions` | Exclusion entries that matched no catalog entry: paths first, then record ids, each sorted. |
| `rules[].limits_reached` | Every bound that removed evidence from the rule, with a count in the bound's unit: `max_findings_per_rule` (findings dropped), `max_occurrences_per_finding` (findings whose occurrence list was cut), then module bounds such as `max_distinct_phrases` (occurrences not counted) and `max_words_per_source` (in-scope sources whose words were cut). Empty when the result is complete. |
| `exception` | The [reviewed exception](rule-pack-v2.md#reviewed-exceptions) for this finding, or `null`. The finding and its measurements are unchanged. |
| `summary.excepted_findings` | Findings that have an exception. They are still counted in `findings` and `blocking_intent_findings`. |
| `exceptions` | Every exception in the pack, sorted by id, with `matched` false when no emitted finding has that rule and finding id. |
| `occurrences[].memberships` | The populations whose member covers the occurrence's block, in population id order, with the member `role` (`standalone` or `embedded`). Empty when no evidence groups the record. |
| `populations.declarations` | Per declaration: candidate standalone records, populations by status, resolved populations by copy, and mapping keys that name no standalone record. |
| `populations.list` | Every population, sorted by id, with its evidence (`declared_by` is the declaring record's path, or `null` for a pack mapping) and its members. A member's span runs from its first to its last member block. `measurements` is `null` when the population is not resolved. |
| `provenance.catalog_digest` | SHA-256 over the discovery count, the truncation flags, each catalog entry's path, status, malformed reason, record id, and collection, and each refused entry. It changes when sources appear, disappear, or change identity, and not when only their bytes change. |
| `provenance.content_digest` | SHA-256 over each read entry's path and content SHA-256, in path order. |
| `provenance.rule_pack_digest` | The canonical pack digest (equal to `rule_pack.digest`). |
| `provenance.engine` | `release_id`, `findings_revision` (the row of the revision table below that this document implements), `inspection_semantics` (the shared inspection version that [instance digests](rule-pack-v1.md#canonical-form-and-digests) cover), and every native module with its version. |

### Contract evolution

`findings.v1.json` changes only by addition. A new key is appended at the end
of the object it belongs to, and every existing key keeps its position and its
meaning, so a reader written for an earlier revision of the document still
reads it correctly. A change that would alter the meaning of an existing key
requires a new file name and schema version (`findings.v2.json`).

| Revision | Added |
| --- | --- |
| 1 | The initial document. |
| 2 | `rules[].excluded_sources`, `rules[].stale_exclusions`, `summary.excepted_findings`, `summary.unmatched_exceptions`, `findings[].exception`, top-level `exceptions`. |
| 3 | `occurrences[].memberships`, top-level `populations`, the `bounds` keys `max_listed_populations`, `max_listed_divergences`, and `max_alignment_cells`, and the `population.companion-copies` finding keys `population`, `divergence_count`, `divergences_listed`, and `divergences` (after `measurements`, where inventory findings have `distribution`). |
| 4 | The `structure.section-fingerprints` module and the `outline` subject kind. No existing key changed. |
| 5 | `findings[].evidence_digest` (after `exception`) and top-level `provenance` (after `populations`). Finding ids and instance digests did not change. |
| 6 | `rules[].limits_reached`, the `words` index, the `text.phrase-frequency` and `text.placeholder-literals` modules, the `phrase` and `placeholder` subject kinds, and the `bounds` keys `max_words_per_source`, `max_distinct_phrases`, `max_phrase_bytes`, and `max_placeholder_bytes`. Existing finding ids, instance digests, and evidence digests did not change. |
| 7 | The `text.near-duplicate-passages` module, the `passage_pair` subject kind, its finding keys `match_count`, `matches_listed`, and `matches` (after `measurements`), and the `bounds` keys `max_passage_words`, `near_sketch_size`, `max_bucket_texts`, `max_candidate_pairs`, `max_compared_pairs`, and `max_listed_matches`. The evidence digest covers matches only for findings that have them. |
| 8 | The `inlines` index, the `text.link-inventory` and `structure.formatting-composition` modules, and the `link_target` and `feature` subject kinds. |

Strings use the same JSON escaping as poetry reports: valid UTF-8 is kept,
control bytes are escaped, and invalid bytes in paths use surrogate escapes.

## Run cost

`--run-cost` also writes `run-cost.v1.json`. It is **noncanonical**: its
durations differ on every run, so it is never byte-stable and no other
document depends on it. Without the flag the run reads no clock.

```json
{
  "format": "boris-content-audit-run-cost",
  "schema_version": 1,
  "canonical": false,
  "tool": {"release_id": "boris-content-audit/0.2.0", "version": "0.2.0"},
  "volume": {"sources": 12, "inspected": 11, "source_bytes": 5120, "rules": 4, "findings": 10, "previous_findings": 11},
  "total": {"wall_ns": 2100000, "cpu_ns": 1900000, "alloc_bytes": 7340032, "peak_rss_bytes": 19922944},
  "phases": [
    {"kind": "input", "name": "rule_pack", "wall_ns": 41000, "cpu_ns": 40000, "alloc_bytes": 8192, "peak_rss_bytes": 1638400},
    {"kind": "index", "name": "blocks", "wall_ns": 310000, "cpu_ns": 300000, "alloc_bytes": 524288, "peak_rss_bytes": 4718592},
    {"kind": "rule", "name": "cross-record-verse", "wall_ns": 52000, "cpu_ns": 50000, "alloc_bytes": 65536, "peak_rss_bytes": 5242880}
  ],
  "modules": [
    {"module": "text.exact-duplicate-passages", "rules": 1, "wall_ns": 52000, "cpu_ns": 50000, "alloc_bytes": 65536}
  ],
  "indexes": [
    {"index": "blocks", "builds": 1, "consumers": 4},
    {"index": "passages", "builds": 1, "consumers": 1}
  ]
}
```

| Field | Meaning |
| --- | --- |
| `volume` | Catalog entries, inspected sources, source bytes read, rules, current findings, and previous findings (`null` without `--previous-findings`). |
| `total` | From the start of generic mode to the manifest, on the monotonic (`wall_ns`) and process CPU (`cpu_ns`) clocks, the bytes requested from the run allocator (`alloc_bytes`), and the process's peak resident set (`peak_rss_bytes`, `null` where the platform does not report it). Publishing the output is not included. |
| `phases` | In execution order: `input` (`rule_pack`, `previous_findings`), `catalog` (`load`), `index` (one per built index), `rule` (one per rule id), and `emit` (`findings.v1.json`, which includes identity and evidence digests, and `baseline.v1.json`). Each phase has its durations, the bytes it requested from the run allocator, and the peak resident set when it ended. |
| `modules` | Rule phases summed per module, in first-rule order: the rules that ran it, and their durations and allocated bytes. |
| `indexes` | Every built index in build order: `builds` (corpus-wide constructions, always 1) and `consumers` (rules that read it directly or through an index built from it). Rules that share an index share one construction. |

`modules` and `indexes`, and the `alloc_bytes` and `peak_rss_bytes` keys,
were added without a schema change; readers ignore keys they do not know.
Byte counting wraps the run arena and the findings buffer allocator only
when `--run-cost` is given. The buffer releases old storage as it grows,
so cumulative requests are not a measure of live memory.

### Reference memory check

The ReleaseSafe audit must stay at or below **384 MiB peak RSS** on the
Filed `af5233a` content tree with the six population sample rules followed
by the five mechanism sample rules. This workload has 2,614 sources
(7,409,960 bytes) and produces 11,385 findings. The ceiling applies to this
workload, not to arbitrary packs or corpora.

From the repository root on macOS or Linux, use Python 3 and a local
Filed checkout containing that revision:

```sh
zig build -Doptimize=ReleaseSafe
reference=$(mktemp -d)
git -C /path/to/filed.fyi archive af5233a content | tar -x -C "$reference"
python3 fixtures/generic/check_memory.py zig-out/bin/boris-content-audit "$reference"
```

The check runs the CLI in a fresh process, measures peak RSS through
publication, and verifies the SHA-256 of the complete findings document
against the output from `b71ebd3`. It runs separately from `zig build test`
because the Filed corpus is not bundled. On macOS with Zig 0.17.1, the
original binary peaked at 491.6 MiB and the updated binary at 340.1 MiB.

## Bounds

| Bound | Value | Behavior when reached |
| --- | --- | --- |
| Occurrence locations per finding | 500 | The first 500 in path/offset order are listed. Counts stay exact. Modules keep only the listed occurrences in memory, so a subject repeated 100,000 times costs as much as one repeated 500 times. |
| Findings per rule | 5,000 | The first 5,000 in module order are kept. The rule reports its candidate count. |
| Sentence length | 1,024 bytes | Longer sentences are not indexed. |
| Populations listed | 50,000 | The first 50,000 in id order are listed. `population_count` stays exact. |
| Divergences per population finding | 500 | The first 500 in alignment order are listed. `divergence_count` stays exact. |
| Alignment table | 4,000,000 cells | The population's copy is `comparison_limit`. |
| Words per source | 250,000 | Later words are not indexed. Rules that read words report `max_words_per_source`. |
| Distinct phrases per rule | 1,000,000 | Unseen phrases are not counted. The rule reports `max_distinct_phrases`. |
| Phrase key | 256 bytes | Longer phrases are not counted. |
| Template token or bracket placeholder | 128 bytes | Longer spans do not match. |
| Near-duplicate passage | 2,000 words | Longer passages are not compared (`max_passage_words`). |
| Near-duplicate bucket | 64 texts | The bucket is skipped (`max_bucket_texts`). |
| Near-duplicate candidate pairs | 1,000,000 tracked, 200,000 measured | Further pairs are not tracked (`max_candidate_pairs`) or not measured (`max_compared_pairs`). |
| Matches per near-duplicate finding | 128 | The first 128 are listed. `match_count` stays exact. |

Source, block, and section bounds are in
[source-inspection.md](source-inspection.md).

### Adversarial input

The test `adversarial fanout, long lines, and malformed sources finish
within documented bounds` (in `src/modules.zig`) runs every text and structure module over 20
sources that each repeat one passage 5,000 times, a single 1 MiB line with
170,000 matches, and sources that exceed the block and section bounds,
leave a fence open, hold NUL bytes, nest 100,000 quote markers, or open
70,000 unmatched inline constructs. It requires every listed occurrence cap
to hold, every bound to be reported as an inspection issue, each rule to
allocate less than 1 MiB, and the run to finish in under 60 seconds in a
debug build.

Every index and module is linear in the bytes it reads, plus sorting its
findings. No module compares every pair of records: near-duplicate
candidates come from capped sketch buckets.
