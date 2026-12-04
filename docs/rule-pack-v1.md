# Rule pack schema v1

A rule pack is a repository-owned JSON document that selects native audit
modules for the generic source audit and supplies their parameters. It is data
only. It has no expressions, no scripting, no plugin hooks, and no query
language. The parser is [`src/rulepack.zig`](../src/rulepack.zig).

## Document

```json
{
  "format": "boris-content-audit-rule-pack",
  "schema_version": 1,
  "pack_id": "filed-generic",
  "pack_version": "2026.12.0",
  "description": "Optional free text.",
  "rules": [
    {
      "id": "aphorism-endings",
      "description": "Optional free text.",
      "module": "text.repeated-sentences",
      "module_version": 1,
      "severity": "info",
      "blocking": false,
      "scope": { "collections": ["aphorisms"], "blocks": ["paragraph"] },
      "params": { "min_words": 4, "min_records": 3, "position": "block_final" }
    }
  ]
}
```

Every object is **closed**: a key that this page does not list is rejected.
Duplicate keys are rejected. Numbers must be JSON integers (`2`, never `2.0`
or `2e0`).

| Key | Required | Value |
| --- | --- | --- |
| `format` | yes | Exactly `"boris-content-audit-rule-pack"`. |
| `schema_version` | yes | Exactly the integer `1`. |
| `pack_id` | yes | 1–64 bytes of `[a-z0-9._-]`, starting with `[a-z0-9]`. |
| `pack_version` | yes | 1–64 bytes of `[A-Za-z0-9._+-]`. Opaque to the engine. |
| `description` | no | At most 1,024 bytes, no control characters. |
| `rules` | yes | 1–128 rule objects. Rule order is the order of findings in the output. |

`format` and `schema_version` are checked before unknown keys, so a future
schema is reported as `unsupported_schema_version`, not as unknown keys.
This build also reads [schema version 2](rule-pack-v2.md), which adds scoped
exclusions and reviewed exceptions, and [schema version 3](rule-pack-v3.md),
which adds continuity declarations.

### Rule

| Key | Required | Value |
| --- | --- | --- |
| `id` | yes | Same grammar as `pack_id`. Unique within the pack. |
| `description` | no | Same as the pack description. |
| `module` | yes | A native module name (see below). |
| `module_version` | yes | The module version the pack was written against. It must equal the version this build implements. |
| `severity` | no | `"info"` (default) or `"warning"`. |
| `blocking` | no | Boolean, default `false`. Repository-declared blocking intent. The engine copies it into findings and never changes its exit status because of it; enforcement belongs to consumers. |
| `scope` | no | Scope object; omitted means the defaults below. |
| `params` | depends | Module parameter object; omitted means all defaults. Required when a module has a required parameter. |

### Scope

| Key | Default | Value |
| --- | --- | --- |
| `collections` | `[]` (every collection) | 0–256 unique top-level collection names (the first path segment under the content root; `""` is not allowed). Top-level pages are selected only by an empty list. |
| `blocks` | `["paragraph", "blockquote", "list_item"]` | 1 or more unique block kinds from `heading`, `paragraph`, `blockquote`, `list_item`, `table`, `html`, `code`, `comment`. |

Only body blocks are inspected. Frontmatter is never an audit target in v1.

## Modules

### `text.exact-duplicate-passages` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `min_lines` | `2` | 2–1000 |
| `min_records` | `2` | 2–100000 |

### `text.repeated-sentences` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `min_words` | `4` | 1–64 |
| `min_records` | `2` | 1–100000 |
| `min_occurrences` | `2` | 2–1000000 |
| `position` | `"any"` | `"any"` or `"block_final"` |
| `ignore_emphasis` | `true` | boolean |
| `case_sensitive` | `true` | boolean |

### `text.literal-inventory` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `literals` | required | 1–256 unique strings, each 1–128 bytes, no control characters, no leading or trailing space. With `case_sensitive: false`, two literals that differ only in ASCII case are duplicates. |
| `case_sensitive` | `false` | boolean (ASCII case folding only) |

### `text.link-inventory` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `kinds` | all six | 1–6 unique names from `link`, `image`, `autolink`, `wiki_link`, `reference_link`, `reference_definition` |
| `min_occurrences` | `1` | 1–1000000 |

### `structure.formatting-composition` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `features` | all | 1 or more unique names from `block.paragraph`, `block.heading`, `block.blockquote`, `block.list_item`, `block.table`, `block.code`, `block.html`, `block.comment`, `inline.emphasis`, `inline.strong`, `inline.strikethrough`, `inline.code_span`, `inline.link`, `inline.image`, `inline.autolink`, `inline.wiki_link`, `inline.reference_link`, `inline.html`, `inline.hard_break` |
| `whole_word` | `true` | boolean |
| `min_occurrences` | `1` | 1–1000000 |

### `text.punctuation-inventory` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `characters` | required | 1–64 unique strings, each exactly one Unicode scalar value that is not an ASCII letter, digit, space, or control character. |

### `structure.section-fingerprints` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `min_level` | `2` | 1–6 |
| `max_level` | `2` | `min_level`–6 |
| `min_records` | `2` | 2–100000 |
| `titles` | `true` | boolean |

This module reads headings only, so its `scope` must not set `blocks`.

### `text.phrase-frequency` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `n` | `3` | 2–8 words per phrase |
| `min_occurrences` | `3` | 2–1000000 |
| `min_records` | `2` | 1–100000 |
| `case_sensitive` | `false` | boolean (ASCII case folding only) |

### `text.placeholder-literals` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `classes` | all four | 0–4 unique names from `todo_markers`, `lorem_ipsum`, `template_tokens`, `bracket_placeholders` |
| `literals` | `[]` | 0–256 unique case-sensitive strings, with the same grammar as `text.literal-inventory` literals |
| `min_records` | `1` | 1–100000 |

At least one class or literal is required.

### `text.near-duplicate-passages` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `min_words` | `12` | `shingle_words`–2000 |
| `shingle_words` | `4` | 2–8 |
| `min_similarity` | `70` | 1–100 (percent) |
| `case_sensitive` | `false` | boolean (ASCII case folding only) |
`population.companion-copies` needs population declarations, so it is
specified with [schema 2](rule-pack-v2.md#populationcompanion-copies-version-1).

Module semantics and the findings contract are in
[generic-audit.md](generic-audit.md).

## Errors

A rejected pack produces exactly one diagnostic, for the first violation in
document order:

```
$.rules[2].params.min_words: out_of_range: expected integer in 1..64, found 65
```

The three parts are the JSON path, a stable code, and a human detail. The CLI
exits 4 for a missing, unreadable, or rejected rule pack.

| Code | Meaning |
| --- | --- |
| `invalid_json` | Not JSON. The detail names the line and column. |
| `duplicate_key` | An object repeats a key. The detail names the line and column. |
| `unknown_key` | A key outside the closed schema. The path names the key. |
| `missing_key` | A required key is absent. |
| `wrong_type` | A value has the wrong JSON type. |
| `invalid_value` | A string is outside its grammar or vocabulary. |
| `out_of_range` | An integer or list length is outside its range. |
| `too_many` | A list, or the document (over 1 MiB), exceeds its bound. |
| `unsupported_format` | `format` is not `boris-content-audit-rule-pack`. |
| `unsupported_schema_version` | `schema_version` is not an integer this build reads (`1`, `2`, or `3`). |
| `unknown_module` | No native module has that name. |
| `unsupported_module_version` | The pack pins a module version this build does not implement. |
| `duplicate_entry` | A list repeats an entry. |
| `duplicate_rule_id` | Two rules share an `id`. |
| `duplicate_rule_instance` | Two rules have the same module, scope, and params, so they would measure the same thing. |

## Canonical form and digests

The engine canonicalizes a valid pack:

- Every default is written out.
- Object keys are sorted by byte order. No whitespace is emitted.
- `collections` and `literals` are sorted by byte order (case-insensitive
  `literals` sort by ASCII-folded order, then byte order). `characters` are
  sorted by code point. `blocks` use the vocabulary order above.
- Rule order is preserved, because it is the output order.

The **pack digest** is `sha256:` plus the hex SHA-256 of the canonical bytes.
Reordering keys, reformatting, or reordering a set-valued list does not change
it. Changing any value, including a description, does.

Each rule has an **instance digest**: the SHA-256 of
`{"module":…,"module_version":…,"params":…,"scope":…}` in canonical form. It
covers behavior only. Renaming a rule or changing its `description`,
`severity`, or `blocking` keeps the instance digest, so findings stay
comparable across metadata edits.

The digest covers everything that can change what a rule measures:

| Input | How the digest covers it |
| --- | --- |
| Module id and version | `module` and `module_version`. A module's normalization (for example passage whitespace rules or sentence segmentation) is part of its version: a change that can alter findings for unchanged input bumps `module_version`. |
| Parameters | `params`, canonicalized with every default written out. Normalization switches such as `ignore_emphasis` and `case_sensitive` are parameters. |
| Effective scope | `scope` with defaults resolved, sorted collections, block kinds in vocabulary order, and (schema 2) exclusions. A population declaration a rule reads is embedded in its params. |
| Shared inspection semantics | Block classification, section paths, and the content mask have their own version (`inspection_semantics` in the findings provenance, currently 1). Version 1 is omitted from the canonical object, so existing digests are unchanged. A later version adds `"inspection_semantics":N`, which changes every instance digest at once. |

The rule `id` is deliberately outside the digest, and a rule has no
separate version: its behavior is fully described by the module version,
parameters, and scope. A deliberate migration from one instance to another is
declared, never inferred (see the baseline comparison in
[generic-audit.md](generic-audit.md)).
