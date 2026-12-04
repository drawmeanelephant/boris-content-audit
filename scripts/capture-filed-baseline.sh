#!/bin/sh
# Capture the Filed poetry-report consumer baseline (issue #19).
# usage: scripts/capture-filed-baseline.sh BIN FILED_CHECKOUT OUT_DIR > manifest
# OUT_DIR must be outside FILED_CHECKOUT and free of symlinked components
# (on macOS use /private/tmp/...). FILED_CHECKOUT is only read.
set -eu
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
filed=$(cd "$2" && pwd -P)
out=$3
policy=metadata/content-audit-policy/policy.json

cd "$filed"
collections=$(python3 -c 'import json,sys; print("\n".join(sorted(json.load(open(sys.argv[1]))["eligible_collections"])))' "$policy")
common="--mode=poetry --root=. --content-root=content --policy=$policy --fail-on=none --format=all --quiet"
# shellcheck disable=SC2086
"$bin" $common --out="$out/full"
scoped=""
for c in $collections; do scoped="$scoped --collection=$c"; done
# shellcheck disable=SC2086
"$bin" $common $scoped --out="$out/scoped"
# shellcheck disable=SC2086
"$bin" $common --out="$out/repeat"

echo "# boris-content-audit Filed poetry-report baseline"
echo "tool_build_info: $("$bin" --build-info)"
echo "filed_commit: $(git rev-parse HEAD)"
echo "filed_content_clean: $(test -z "$(git status --porcelain -- content "$policy")" && echo yes || echo no)"
echo "policy_sha256: $(shasum -a 256 "$policy" | cut -d' ' -f1)"
echo "scoped_collections: $(echo $collections)"
echo "repeat_byte_identical: $(diff -r "$out/full" "$out/repeat" >/dev/null && echo yes || echo no)"
echo "totals_full: $(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["totals"], sort_keys=True))' "$out/full/report.json")"
echo "totals_scoped: $(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["totals"], sort_keys=True))' "$out/scoped/report.json")"
echo "# sha256 (verify: cd OUT_DIR && shasum -a 256 -c, after dropping these header lines)"
cd "$out"
for run in full scoped; do
  for f in report.json report.v2.json REPORT.md; do shasum -a 256 "$run/$f"; done
done
