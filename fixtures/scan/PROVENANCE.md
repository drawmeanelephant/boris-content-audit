# Scan conformance fixtures

`boris-scan.json` and `generic.boris-scan.json` are unmodified `boris scan`
output (`boris-source-model/1.0.0`) from Boris `2026.11.0` at commit
`c3176f31` (drawmeanelephant/boris `main`, PR #1199), built with
`zig build -Doptimize=ReleaseSafe -Dvcs-revision=c3176f31`:

```sh
cd fixtures/scan    && boris scan --input content > boris-scan.json
cd fixtures/generic && boris scan --input content > ../scan/generic.boris-scan.json
```

Both runs exit 1 (graph validation fails: the fixtures have no collection
trunk pages, so every `parent` is `EPARENTMISSING`) and still emit the
document, as the source-model contract specifies.

`content/` is `fixtures/compat/cases/malformed/content/` without
`Bad Dir/page.md`: Boris refuses the whole tree for an invalid page path
(`EINVALIDPATH`, zero pages), which would leave nothing to compare.

The tests never run Boris. Regenerate these files only from a Boris build
whose `boris scan` implements schema `1.0.0`, and review the diff.
