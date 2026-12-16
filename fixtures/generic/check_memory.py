"""Check ReleaseSafe peak RSS and findings against Filed af5233a."""

import hashlib
import json
from pathlib import Path
import resource
import subprocess
import sys
import tempfile


fixtures = Path(__file__).resolve().parents[1]
limit = 384 * 1024 * 1024
# Captured from b71ebd3 with the two sample packs below.
expected = "0ee12d03e3c826e42968b1b2ecf1b8b21bdabcd24d6ccf9cd6c14908921c8589"

if len(sys.argv) != 3 or sys.platform not in ("darwin", "linux"):
    sys.exit("Usage (macOS or Linux): python3 check_memory.py BINARY FILED_ROOT")

pack = json.loads((fixtures / "populations/filed-populations.rules.json").read_bytes())
pack["rules"].extend(json.loads((fixtures / "mechanisms/mechanisms.rules.json").read_bytes())["rules"])

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    rules = root / "rules.json"
    rules.write_text(json.dumps(pack), encoding="utf-8")
    out = root / "out"
    subprocess.run([
        Path(sys.argv[1]).resolve(), "--mode=generic", "--run-cost",
        f"--root={Path(sys.argv[2]).resolve()}", "--content-root=content",
        f"--rules={rules}", f"--out={out}",
    ], check=True)
    # The audit is the only child. Include publication, after --run-cost ends.
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    if sys.platform == "linux":
        peak *= 1024
    with (out / "findings.v1.json").open("rb") as findings:
        digest = hashlib.sha256()
        for chunk in iter(lambda: findings.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        sys.exit(f"Unexpected findings SHA-256: {digest.hexdigest()}. Check Filed af5233a and the sample packs.")
    print(f"Peak RSS: {peak / 2**20:.1f} MiB; findings SHA-256 matches")
    if not 0 < peak <= limit:
        sys.exit(f"Expected a positive peak RSS at or below {limit // 2**20} MiB")
