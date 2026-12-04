# Physical occurrences and logical populations

A **physical occurrence** is one span of bytes in one source file. Every
finding lists its occurrences with exact locations (see
[generic-audit.md](generic-audit.md#findingsv1json)).

A **logical population** is a group of physical records that a rule pack
declares to be one work. In Filed, `aphorisms/APH-0004` is a standalone
companion record, and `mascots/M-0004` hosts an embedded copy of the same
aphorisms under its `## Aphorisms` heading. The two records are one
population with two members.

The engine groups records only from explicit evidence. Two records that
contain equal text are not grouped because of that text. Repetition stays
visible as occurrences of a finding, and a population exists only when
evidence names it. The code is [`src/populations.zig`](../src/populations.zig).

## Declarations

A [schema 2 rule pack](rule-pack-v2.md#population-declarations) declares
populations. A declaration names:

- The **standalone collections**: records in them are standalone companions.
- The **host collections**: records in them can host embedded copies.
- The **host sections**: heading titles that open embedded-copy regions in a
  host.
- The **evidence** that associates a standalone record with a host.
- The **blocks** to compare.

## Evidence

Each inspectable record with a record id in a standalone collection is a
candidate. These are the only kinds of evidence:

| Kind | Source | Counts when |
| --- | --- | --- |
| `mapping` | The declaration's `mappings` object: standalone record id to host record id. | Always. A mapping is an explicit site rule, so it is kept even when it names a record that does not exist or is outside the host collections. |
| `parent` | The standalone record's frontmatter `parent`, when the declaration sets `parent: true`. | The parent is not the record's own collection name and resolves to a record in a host collection. |
| `relation` | A frontmatter relation whose kind is in `relation_kinds`, declared by the standalone record (toward the host) or by a host record (toward the standalone record). | The other end is a record in a host collection. |

A candidate without evidence is not a population. A candidate with evidence
becomes a population with id `<declaration id>:<standalone record id>`.

## Resolution

The engine resolves a population without ranking one piece of evidence
above another:

| Status | Reason | When |
| --- | --- | --- |
| `ambiguous` | `conflicting_hosts` | The evidence names more than one host id. |
| `ambiguous` | `duplicate_standalone_id` | More than one standalone record has the population's record id. All of them are standalone members. |
| `ambiguous` | `duplicate_host_id` | The host id resolves to more than one record. |
| `unresolved` | `missing_host` | The host id resolves to no inspectable record. |
| `unresolved` | `host_out_of_scope` | The host id resolves to a record outside the host collections. |
| `resolved` | none | One host id, one standalone record, and one host record in a host collection. |

An ambiguous or unresolved population has only standalone members and no
comparison. Nothing is guessed. A mapping that names a host whose number does
not look like the standalone record's number (Filed's `APH-0013` belongs to
`M-0403`) is still a declared association, and it resolves like any other.

## Expected-copy comparison

For a resolved population, the expected copy is the standalone record's
compared blocks: every block whose kind the declaration lists. The engine
locates the embedded copy in the host and compares it block by block.

### Host regions

A host heading whose title is a declared host section opens a region at the
heading's level. A trailing `{#anchor}` attribute is ignored when titles are
compared. Another declared section heading keeps the region open. A heading
at the same or a higher level that is not a declared section closes it.
Section headings are not compared. With no declared sections, the whole host
body is one region.

The region rule follows declared titles, not the heading tree, because
real hosts nest copies irregularly. Filed's `mascots/M-0004` has
`## Haiku Log`, then `### Boily McPlaterton`, then `## Haikus`, then the
verses. With `host_sections: ["Haiku Log", "Haikus"]`, all of those verses
are in the region, and `## Limerick Log` closes it.

### Alignment

Two block keys are computed from the original bytes:

- The **strict key** removes `\r` and trailing spaces and tabs from each
  line, like [exact passages](generic-audit.md#textexact-duplicate-passages-v1).
- The **loose key** also removes `*` and `_` and collapses each whitespace
  run to one space.

The engine aligns standalone blocks with region blocks by the longest common
subsequence of loose keys. On a tie, the alignment skips the standalone
block, so the result is deterministic. Then it classifies every block:

| Kind | Meaning |
| --- | --- |
| exact | A matched pair with equal strict keys. Not listed as a divergence. |
| `formatting_differs` | A matched pair whose strict keys differ: emphasis or whitespace only. |
| `text_differs` | Between two matched pairs, unmatched standalone and host runs of equal length pair up, block by block. |
| `missing_from_embedded` | A standalone block with no counterpart: in an unequal run between matches, or before the first or after the last match. |
| `extra_in_embedded` | A host block in an unequal run between two matches. |

Host blocks before the first match and after the last match are outside the
embedded copy. They often belong to another companion, so they are not
reported. The embedded member is the matched, `text_differs`, and
`extra_in_embedded` host blocks.

| Copy | When |
| --- | --- |
| `exact` | Every standalone block matched with equal strict keys. |
| `formatting_differs` | Every block matched, and some differ only in formatting. |
| `diverged` | At least one `text_differs`, `missing_from_embedded`, or `extra_in_embedded` block. |
| `not_located` | No standalone block matched a region block. The population has no embedded member. |
| `comparison_limit` | Standalone blocks × region blocks exceeds 4,000,000. The pair is not aligned. |

## Memberships

Every occurrence in `findings.v1.json` has a `memberships` list. A
standalone member covers its whole record. An embedded member covers only
its member blocks, so a copy of the same verse elsewhere in the same host is
not a member. Consumers group occurrences by `population_id` and need no
population logic of their own.

## Fixtures

[`fixtures/populations`](../fixtures/populations) holds Filed records from
filed.fyi commit `af5233a8`. Run
[`scripts/derive-population-fixtures.sh`](../scripts/derive-population-fixtures.sh)
to re-derive them from a checkout at that commit. The fixtures also hold a
few records written for the ambiguity cases. The compat suite pins the
findings in
[`fixtures/compat/golden/populations`](../fixtures/compat/golden/populations).

| Pattern | Records |
| --- | --- |
| Exact embedded copy, nested section headings | `haikus/HAI-0004` in `mascots/M-0004` |
| Formatting-only copy (emphasis added in the standalone record) | `aphorisms/APH-0004` in `mascots/M-0004` |
| Permitted wrong-looking association | `aphorisms/APH-0013` in `mascots/M-0403` |
| One stanza differs by an apostrophe (`'` and `’`) | `limericks/LIM-LC-0004-SOFT-GREEN-SEAL` in `mascots/M-0084` |
| Equal stanzas in a host that no evidence names: occurrences, no membership | The LC-04 stanzas in `mascots/M-0004` |
| Standalone companion with no embedded copy, related in both directions | `limericks/LIM-LLG-0941-VEST-QUORUM` and `lorelog/LLG-0941-VEST-QUORUM` |
| Conflicting evidence | `haikus/HAI-0900`: a mapping and a relation name different mascots |
| Missing host, stale mapping | `haikus/HAI-0901`, `haikus/HAI-0999` |
| Duplicate host id | `limericks/LIM-0903` and two `lorelog/LLG-TWIN` records |
| Repetition without evidence | `haikus/HAI-0902` repeats Velv's verses from `mascots/M-0004` |
| Intentional refrain with a reviewed exception | `lorelog/LLG-0950-STANDING-REFRAIN` |
