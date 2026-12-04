#!/bin/sh
# Re-derive the Filed excerpts in fixtures/populations/content from a Filed
# checkout at the pinned commit. Each excerpt keeps whole line ranges of the
# original file, so byte offsets inside a kept range shift only by the bytes
# of the dropped ranges before it. The synthetic fixtures (ambiguity,
# refrain, unclaimed copy) are committed directly and are not touched.
#
# usage: scripts/derive-population-fixtures.sh FILED_CHECKOUT
# FILED_CHECKOUT is only read.
set -eu
filed=$1
pinned=af5233a8
here=$(cd "$(dirname "$0")/.." && pwd)
dest=$here/fixtures/populations/content
head=$(git -C "$filed" rev-parse --short=8 HEAD)
[ "$head" = "$pinned" ] || { echo "expected Filed at $pinned, found $head" >&2; exit 1; }

# excerpt SOURCE DEST RANGE...  (RANGE is FIRST,LAST, 1-based, inclusive)
excerpt() {
  src=$filed/content/$1
  out=$dest/$2
  shift 2
  mkdir -p "$(dirname "$out")"
  : > "$out"
  for range in "$@"; do sed -n "${range}p" "$src" >> "$out"; done
}

# Host: mascot with embedded aphorisms, haikus (nested `## Haikus` under a
# `###` companion heading), Velv's haikus, and an LC-04 limerick copy that no
# evidence assigns to this mascot.
excerpt mascots/004.boily-mcplaterton.md mascots/004.boily-mcplaterton.md 1,28 61,194 276,278 569,634
excerpt aphorisms/APH-004.boily-mcplaterton.md aphorisms/APH-004.boily-mcplaterton.md 1,999
excerpt haikus/hai-004-boily-mcplaterton.md haikus/hai-004-boily-mcplaterton.md 1,999
# Host of the LC-04 limericks: one stanza differs only by an apostrophe.
excerpt mascots/084.lc-04-soft-green-seal.md mascots/084.lc-04-soft-green-seal.md 1,10 104,171
excerpt limericks/lim-lc-04-soft-green-seal.md limericks/lim-lc-04-soft-green-seal.md 1,999
# Permitted wrong-looking association: APH-0013 belongs to M-0403.
excerpt mascots/403.htaccessius-the-doorman.md mascots/403.htaccessius-the-doorman.md 1,10 96,153
excerpt aphorisms/APH-013.htaccessius-the-doorman.md aphorisms/APH-013.htaccessius-the-doorman.md 1,999
# Standalone companion associated by relations in both directions, with no
# embedded copy in its host.
excerpt lorelog/LLG-0941-VEST-QUORUM.md lorelog/LLG-0941-VEST-QUORUM.md 1,999
excerpt limericks/LIM-LLG-0941-VEST-QUORUM.md limericks/LIM-LLG-0941-VEST-QUORUM.md 1,999
