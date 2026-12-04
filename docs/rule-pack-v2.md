# Rule pack schema v2

Schema version 2 is [schema version 1](rule-pack-v1.md) plus review inputs
(scoped exclusions and reviewed exceptions) and population declarations. Everything that page specifies
still applies, including closed objects, exact diagnostics, canonical form, and
digests. This page lists only the differences. The engine reads both
versions.

Set `"schema_version": 2` to use a key on this page. A schema 1 pack that uses
one is rejected with `unknown_key`. An engine that reads only schema 1 rejects
a schema 2 pack with `unsupported_schema_version`.

## Scoped exclusions

A rule's `scope` accepts two more keys:

| Key | Default | Value |
| --- | --- | --- |
| `exclude_paths` | `[]` | 0–1,024 unique content-root-relative paths, each 1–1,024 bytes, with no control characters, no leading `/`, and no empty, `.`, or `..` segment. |
| `exclude_records` | `[]` | 0–1,024 unique record ids, each 1–1,024 bytes, with no control characters. A record id is the explicit `id`, else the path-derived id. |

The rule does not inspect a source whose path is in `exclude_paths` or whose
record id is in `exclude_records`. Other rules still inspect it. Exclusions
change what the rule measures, so they are part of the rule's instance digest,
and editing them changes the rule's finding ids.

```json
"scope": {
  "collections": ["aphorisms"],
  "exclude_records": ["aphorisms/APH-0013"],
  "exclude_paths": ["aphorisms/drafts/notes.md"]
}
```

In canonical form, an exclusion list that is empty is omitted. So a rule
without exclusions has the same instance digest in a schema 1 pack and in a
schema 2 pack, and its finding ids do not change when the pack is upgraded.

## Reviewed exceptions

The pack accepts an optional top-level `exceptions` list with 0–10,000
objects. An exception records that a reviewer looked at one finding:

```json
"exceptions": [
  {
    "id": "ritual-ending-reviewed",
    "rule": "aphorism-generic-endings",
    "finding_id": "sha256:05d082bc5e01344f3c6917a0c00c0deec560d22af0ba200a6bd5d9b6d1fa3565",
    "reason": "Deliberate house refrain across aphorism records."
  }
]
```

| Key | Required | Value |
| --- | --- | --- |
| `id` | yes | Same grammar as a rule `id`. Unique within the list. |
| `rule` | yes | The `id` of a rule in this pack. |
| `finding_id` | yes | `sha256:` followed by 64 lowercase hex digits: a `finding_id` from `findings.v1.json`. |
| `reason` | yes | 1–1,024 bytes, no control characters. |

An exception is an annotation. It does not remove the finding, change its
measurements, or change the exit status. The finding is emitted with an
`exception` object, and the findings document lists every exception with a
`matched` flag. An exception whose finding no longer exists is reported as
unmatched, so a reviewer can retire it. Exceptions are not part of any
instance digest, so adding or editing one does not change any finding id.

Two exceptions that name the same rule and finding id are rejected.

## Population declarations

The pack accepts an optional top-level `populations` list with 0–64
declarations. A declaration says which records are standalone companions,
which records host embedded copies, and which explicit evidence associates
them. The semantics are in [populations.md](populations.md).

```json
"populations": [
  {
    "id": "mascot-aphorisms",
    "description": "Optional free text.",
    "standalone_collections": ["aphorisms"],
    "host_collections": ["mascots"],
    "host_sections": ["Aphorisms"],
    "blocks": ["paragraph"],
    "parent": false,
    "relation_kinds": ["filed_poetry_ownership"],
    "mappings": { "aphorisms/APH-0004": "mascots/M-0004" }
  }
]
```

| Key | Required | Value |
| --- | --- | --- |
| `id` | yes | Same grammar as a rule `id`. Unique within the list. |
| `description` | no | Same as a rule description. |
| `standalone_collections` | yes | 1–256 unique collection names. |
| `host_collections` | yes | 1–256 unique collection names, none of them a standalone collection. |
| `host_sections` | no, default `[]` | 0–64 unique heading titles, each 1–256 bytes, with no control characters and no edge spaces. `[]` means the whole host body. |
| `blocks` | no, default `["paragraph", "blockquote", "list_item"]` | The block kinds to compare, with the same vocabulary as `scope.blocks`. |
| `parent` | no, default `false` | Count a standalone record's frontmatter `parent` as evidence. |
| `relation_kinds` | no, default `[]` | 0–32 unique relation kinds, each 1–64 bytes of `[a-z0-9_-]`. |
| `mappings` | no, default `{}` | 0–100,000 entries from a standalone record id to a host record id, each 1–255 bytes with no control characters. |

A declaration needs at least one kind of evidence: `parent: true`, a
relation kind, or a mapping. Otherwise it is rejected with `invalid_value`.

Declared populations are resolved for every run, and every finding's
occurrences report their memberships, whether or not a rule reads them.

## `population.companion-copies` (version 1)

| Param | Default | Range |
| --- | --- | --- |
| `populations` | required | 1–64 unique declaration ids from this pack. |
| `report` | `"divergent"` | `"divergent"` reports populations that are ambiguous or unresolved, or whose copy is not `exact`. `"all"` also reports exact copies. |

`scope.collections` selects populations by the standalone record's
collection. A population with an excluded member record is not reported.
`scope.blocks` is rejected for this module: a population declares the blocks
it compares. The rule's instance digest covers the behavior of every
declaration it reads, so editing a declaration (other than its description)
changes the rule's finding ids.

## Canonical form

A schema 2 canonical pack always has an `exceptions` key, sorted by
exception `id`. Each exception is
`{"finding_id":…,"id":…,"reason":…,"rule":…}`. It also always has a
`populations` key, sorted by declaration `id`, with every default written out
and `mappings` keys sorted by byte order. In the pack's canonical form, a
companion-copies rule lists declaration ids. The canonical `schema_version` is
the pack's own version.

## Errors

Schema 2 adds two codes:

| Code | Meaning |
| --- | --- |
| `unknown_rule` | An exception names a rule id that the pack does not define. |
| `unknown_population` | A companion-copies rule names a declaration id that the pack does not define. |
