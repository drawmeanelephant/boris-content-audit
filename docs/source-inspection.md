# Source catalog and shallow Markdown inspection

The generic audit reads sources through two layers. Neither renders Markdown,
calls Boris or Oliver, or rewrites bytes. Every location they report indexes
the original file.

## Source catalog

[`src/catalog.zig`](../src/catalog.zig) wraps the loader that the poetry audit
already uses and keeps its semantics:

- Discovery: the same walk, reserved trees, page family, symlink and
  non-regular-file refusal, and sorted path order (see
  [Discovery](../README.md#discovery)).
- The same `50,000`-file deterministic prefix.
- The same bounded, no-follow page reads.
- The same identity: an explicit `id` wins, otherwise the path-derived id.
- The same malformed classification as poetry `report.json`
  (`invalid_path`, `oversized`, `invalid_utf8`, `bom_rejected`,
  `unclosed_frontmatter`, `malformed_field`, `duplicate_key`,
  `invalid_status`). A test checks it against the poetry audit.

Each catalog entry has one status:

| Status | Meaning |
| --- | --- |
| `inspectable` | The frontmatter was accepted, so the body offset is known and the file is valid UTF-8 and at most 1 MiB. An inspectable source can still have `invalid_path` (it then has no id). |
| `malformed` | The frontmatter was rejected. The body boundary is unknown, so the source is not inspected. |
| `unreadable` | The read failed. |
| `corpus_limit` | The catalog already holds 512 MiB of source bytes. This source and all later sources (in path order) are not read. |

## Markdown inspection

[`src/inspect.zig`](../src/inspect.zig) splits the body of one inspectable
source into blocks. Each block has a kind, a byte span `[start, end)` into the
file (the end excludes the final line terminator, including a `\r`), a
1-based inclusive line range, and the heading section that contains it. The
frontmatter span (both fences included) is reported separately and is never a
block.

| Kind | Recognized form |
| --- | --- |
| `heading` | ATX (`#` to `######`) and setext (`===`/`---` under a paragraph). A heading opens a section. Its title is trimmed of markers and cut to 256 bytes. |
| `paragraph` | Consecutive non-blank lines, including lazy continuations. |
| `blockquote` | Lines that start with `>`, plus lazy continuations. |
| `list_item` | One item per `-`, `*`, `+`, `1.`, or `1)` marker, with its indented or lazy continuation lines. |
| `table` | Consecutive lines that start with `\|`. |
| `html` | A block that starts with `<tag`, `</tag`, or `<!x` outside a paragraph, up to a blank line. |
| `code` | Fenced code (backtick or tilde, closed by a fence of the same character that is at least as long) and indented code (four columns, outside paragraphs and lists). |
| `comment` | A block that starts with `<!--`, up to the line that contains `-->`. |

Thematic breaks and blank lines are not blocks.

A section path is the list of heading titles from the outermost heading to the
innermost heading. A heading belongs to its own section.

### Content mask

Modules measure prose through a content mask. The mask is a copy of the file
in which every byte that is not visible prose is replaced by a space, so a
mask offset is a source offset. Comment and HTML blocks stay verbatim. Code
blocks stay verbatim except their fence lines, which are markup.
In the other blocks, the mask hides block markers (heading `#`, setext
underlines, quote `>`, list markers, table pipes and delimiter rows), inline
code spans, inline HTML and comments, autolinks, link destinations, the
target of a `[[target|label]]` wiki link, and the backslash of an escape.
Emphasis markers stay in the mask. Each module decides how to treat them.

### Malformed input and bounds

| Input | Behavior |
| --- | --- |
| Unclosed code fence | The code block runs to end of file. Issue `unclosed_fence`. |
| Unclosed `<!--` | The comment block runs to end of file. Issue `unclosed_comment`. |
| No final newline | The last line is a normal line. |
| CRLF line endings | Spans exclude the `\r`. |
| More than 20,000 blocks | Inspection stops at the bound. Issue `block_limit`. |
| More than 4,096 headings | Later headings do not open sections. Issue `section_limit`. |

### Unicode

The engine compares UTF-8 bytes. It applies no Unicode normalization:

| Distinction | Treatment |
| --- | --- |
| Precomposed and decomposed forms (`é` U+00E9 and `e` + U+0301) | Different text. NFC, NFD, NFKC, and NFKD are never applied. |
| Compatibility forms (fullwidth letters, ligatures, superscripts) | Different text. |
| Case | `case_sensitive: false` folds ASCII letters only. `É` and `é` stay different. |
| Quotes and apostrophes (`'` and U+2019, `"` and U+201C/U+201D) | Different characters. After a sentence terminator, segmentation accepts `'`, U+2019, `"`, and U+201D as closers. |
| Whitespace | Sentence keys collapse runs of space, tab, `\r`, and `\n`. Other Unicode spaces (U+00A0, U+2009) are text. |
| Invisible characters (U+200B, U+FEFF inside a body) | Text. A leading BOM is rejected by the catalog. |

So two passages that look the same but differ in normalization form are
not grouped, and their findings show the exact bytes. A site that wants
them grouped normalizes its sources first.

Block classification and inline masking are both linear in the source size.
Every inline search either consumes its match or stops at the next opener of
its own kind.
