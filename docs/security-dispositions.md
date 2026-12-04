# Security finding dispositions

This file records the disposition of every finding from the independent
security audit (issue #19, epic #18). Implementation slices #20-#26 must not
change discovery, output ownership, or security-sensitive input handling
before each relevant finding has an entry here.

The private advisories are unpublished drafts. This file names each one by
identifier and class only. Reproduction details stay in the advisory.

Each disposition was checked against `main` at `731cac0` with a live
`ReleaseSafe` run of the advisory's reproduction and repeated on this branch.

## Private advisories

| Advisory | Severity | Class | Disposition | Fix | Regression tests |
|---|---|---|---|---|---|
| GHSA-cvwm-q62m-c57x | critical | Source/output aliasing and forgeable ownership | Fixed. A symlink alias or case alias of the root is refused with exit 3, and a forged marker beside a foreign entry is refused with exit 3. The source tree is not changed. | #33 | `aliased root and forged output marker cannot replace content`, `case-aliased output inside content is refused by filesystem identity`, `forged marker with foreign output entries is refused`, `compat: output ownership` |
| GHSA-4f7v-9656-h445 | high | Unbounded memory growth from exception accumulation | Fixed. Exceptions grow amortized and are capped at 10,000 with one structural `limit_exceeded` row. The advisory-scale input peaks at about 14 MB RSS. | #34 | `exception accumulation is capped and linear in memory` (added here; asserts the cap, one limit row, exit 1, and under 256 MiB allocated; about 26 MB is measured) |
| GHSA-354m-58gv-8837 | medium | Crash on deeply nested contract input | Fixed. Nesting is limited to 64 containers before any recursive decode, so 20,000 and 200,000 levels exit 4. | #34 | `deeply nested previous reports are contract errors not crashes` |
| GHSA-cq6g-cwq9-5pc2 | medium | Auxiliary inputs: symlinks, size, file kind | Fixed. A symlink, directory, FIFO, device, or oversized file exits 4. The remaining gap was a symlinked ancestor directory, which was still followed and was exit 0 on `main`. This branch closes it with exit 4. | #34, this PR | `symlinked auxiliary inputs are contract errors` (extended with an ancestor case), `device fifo directory and oversized auxiliary inputs are contract errors` (added here) |

All four advisories look ready to publish once a release with these fixes is
tagged (see #28). GHSA-cq6g-cwq9-5pc2 needs this PR for the ancestor case.

## Public audit issues

| Issue | State | Disposition |
|---|---|---|
| #27 report and CLI contract gaps | closed | Fixed by #35 and #37 |
| #28 build provenance and release plumbing | open | Fixed by #36 and #38. Only the `v0.2.0` tag is pending, and it has no code impact on this slice. |
| #29 robustness sweep | closed | Fixed by #40: fd-bounded walk, `skipped_entry`, no-follow discovery |
| #30 consumer workflow trusted baseline | closed | Fixed by #38 |
| #31 docs consistency | closed | Fixed by #39 |
| #32 path handling | closed | Fixed by #37 |

## Residual TOCTOU races

| Race | Disposition |
|---|---|
| Page reads resolved the content root and page directories by path, so a directory swapped for a symlink after discovery redirected the read | Fixed here. `util.openDirNoFollow` opens each component relative to the previous descriptor without following symlinks. Discovery, page reads, `--root`, and auxiliary inputs use it. Test: `no-follow directory open refuses a symlink at any component`. |
| Output stage, backup, and final renames resolved `--out` ancestors by path after the symlink check | Fixed here. The `--out` parent is opened once with `openDirNoFollow`. Every stat, open, rename, and delete in `src/output.zig` is then a single-name operation relative to that descriptor. `deleteTree` does not follow child symlinks. |
| The filesystem-identity overlap check runs on paths before the root and output parent are pinned | Deferred. Exploiting it needs a concurrent local actor that can rename real directories outside the audited repository between two syscalls. Committed content, symlinks, and markers cannot do this. Closing it means computing identities from the pinned descriptors. Revisit if slice #20 restructures root or output opening. |
| A page that is a regular file at discovery can be replaced by a FIFO before it is read, so the open blocks | Deferred. This also needs a concurrent writer to the content tree during the run, which CI checkouts do not have. A non-blocking open is not available through the current `std.Io` file options. Revisit with the slice #20 source catalog. |
| An entry inside the pinned output parent can be swapped between validation and rename | Accepted. The actor needs write access to the output parent, so it can already replace the reports. A rename moves a symlink itself, never its target. |

## Coordination

There is no active security-audit work to race. No open PRs exist, and the
local `t3/security-wellformedness-audit` and `t3/slice0-security-baselines`
branches have no commits beyond `main`. The audit's output is the four
advisories and #27-#32 above.
