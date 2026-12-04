# Generic source audit

The generic audit runs the native modules that a
[rule pack](rule-pack-v1.md) selects over every inspectable source. Sources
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

| Module | Reads |
| --- | --- |
| `text.exact-duplicate-passages` | `passages` |
| `text.repeated-sentences` | `sentences` |
| `text.literal-inventory` | `content_mask` |
| `text.punctuation-inventory` | `content_mask` |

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
`inspected_bytes` (the total length of in-scope blocks), and `per_10k_bytes`
(`occurrences × 10000 / inspected_bytes`, floored). They also report a
per-collection distribution with one row for every in-scope collection, even
a collection with no occurrences. Each row has `occurrences`, `records`,
`inspected_bytes`, and `per_10k_bytes`.

## Bounds

| Bound | Value | Behavior when reached |
| --- | --- | --- |
| Occurrence locations per finding | 500 | The first 500 in path/offset order are listed. Counts stay exact. |
| Findings per rule | 5,000 | The first 5,000 in module order are kept. The rule reports its candidate count. |
| Sentence length | 1,024 bytes | Longer sentences are not indexed. |

Source, block, and section bounds are in
[source-inspection.md](source-inspection.md).
