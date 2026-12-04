# GitHub Actions consumer example

`boris-content-audit` is a **consumer-side** tool: a content repository that
uses Boris can run it to audit poetry coverage without any changes to Boris
CI. This document shows a workflow for a consumer repository.

## What the workflow does

1. Checks out the consumer content repository.
2. Acquires a pinned `boris-content-audit` binary by **building it from a
   pinned checkout of this repository** (the default path below), or by
   downloading a pinned, verified binary kit published from this repository.
3. Runs the poetry audit into a temporary output directory (never into the
   content tree), **capturing the exit status** so findings never lose the
   report. On `pull_request`, audit policy is read from the trusted base ref,
   never from the untrusted PR head. The `--previous-report` delta baseline
   comes from the latest successful `main` push run's report artifact, never
   from the PR.
4. Uploads the complete report as an Actions artifact **even when the audit
   fails** (`if: always()`).
5. Writes the Markdown executive summary to `$GITHUB_STEP_SUMMARY`
   **even when the audit fails** (`if: always()`).
6. Fails the job in a **final, always-run step** when the captured audit
   status requires failure (`--fail-on`).
7. On main or manual dispatch, uploads `site/` as a GitHub Pages artifact
   using the **same pinned tool acquisition**.
8. Never commits generated reports back into the consumer content repository.
9. Uses read-only repository permissions except for the Pages deployment job.

## Acquisition paths

**Path A (recommended): build from a pinned checkout of this repository.**

Pin the exact tag of `boris-content-audit`, check it out, build it, and copy
the binary to `PATH`. Pinning both the tool tag and the Zig toolchain version
keeps the consumer audit reproducible. No Boris checkout is needed: the tool
has no Boris build dependency, and the grammar it validates is pinned by tag
in [the README](README.md#boris-pins).

```yaml
- name: Install Zig (pinned)
  uses: mlugg/setup-zig@v2
  with:
    version: 0.17.1

- name: Check out pinned boris-content-audit
  uses: actions/checkout@v4
  with:
    repository: drawmeanelephant/boris-content-audit
    ref: v0.2.0              # pin the tool tag, not a moving branch
    path: content-audit

- name: Build boris-content-audit from source
  run: |
    zig build --build-file content-audit/build.zig
    install -m 0755 \
      content-audit/zig-out/bin/boris-content-audit \
      /usr/local/bin/boris-content-audit
```

**Path B: download a pinned, verified binary kit from a GitHub release.**

Pushing a `v*` tag to this repository runs `.github/workflows/release.yml`,
which publishes a GitHub release containing
`boris-content-audit-<tag>-linux-x86_64`,
`boris-content-audit-<tag>-macos-aarch64`, and `SHA256SUMS`. Use Path B only
for a tag that has such a release. Download the binary for the exact pinned
tag and check it against a checksum that you copy into your workflow. The
`SHA256SUMS` file in the same release proves only that the download is intact.
It does not protect you if the release itself changes.

```yaml
- name: Download pinned binary kit
  env:
    GH_TOKEN: ${{ github.token }}
  run: |
    gh release download v0.2.0 \
      --repo drawmeanelephant/boris-content-audit \
      --pattern boris-content-audit-v0.2.0-linux-x86_64 \
      --dir /tmp/boris-kit

- name: Verify and install binary kit
  run: |
    # Paste the linux-x86_64 line from the release's SHA256SUMS here.
    echo "<sha256>  boris-content-audit-v0.2.0-linux-x86_64" > /tmp/boris-kit/expected.sha256
    (cd /tmp/boris-kit && sha256sum -c expected.sha256)
    install -m 0755 /tmp/boris-kit/boris-content-audit-v0.2.0-linux-x86_64 \
      /usr/local/bin/boris-content-audit
```

Pick exactly one path and delete the other from the workflow you copy. The
**echo-only placeholder is never an operative step** — the audit must run a
real binary.

## Trusted policy on pull requests

`pull_request` workflows run with the PR head checked out. Treating
`content-audit-policy.json` from that checkout as audit policy would let a PR
weaken or erase the rules being enforced. The workflow therefore extracts the
policy from `github.base_ref` for pull requests and only uses the working-copy
policy on trusted `main` pushes or manual dispatch. The content itself remains
the PR head content being audited; only the rulebook comes from the base.

**Treat everything in the PR head as untrusted except the content under
audit.** That includes `content-audit-policy.json` and any earlier
`report.json` committed to the PR. A policy that is valid but empty, such as
`{"eligible_collections": {}, "poetry_collections": {}}`, empties the audit
population and makes the gate pass. Do not pass a path from the PR head to
`--policy`.

The same rule applies to `--previous-report`. Take the delta baseline from the
`poetry-audit-report` artifact of the latest successful `push` run on `main`,
never from a file in the PR. Filter on the `push` event: a fork can name its
own branch `main`, so a branch filter alone also matches fork PR runs. If no
baseline artifact exists, run without `--previous-report`. Do not fall back to
a file from the PR.

## Workflow file

`.github/workflows/content-audit.yml` in the consumer repository:

```yaml
name: content-audit

on:
  pull_request:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read   # read-only everywhere; Pages job overrides below

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read   # download main's baseline report artifact
    steps:
      - name: Check out content repository
        uses: actions/checkout@v4

      # ---- Pinned acquisition (Path A; swap for Path B if the pinned tag has a release kit) ----
      - name: Install Zig (pinned)
        uses: mlugg/setup-zig@v2
        with:
          version: 0.17.1

      - name: Check out pinned boris-content-audit
        uses: actions/checkout@v4
        with:
          repository: drawmeanelephant/boris-content-audit
          ref: v0.2.0
          path: content-audit

      - name: Build boris-content-audit from source
        run: |
          zig build --build-file content-audit/build.zig
          install -m 0755 \
            content-audit/zig-out/bin/boris-content-audit \
            /usr/local/bin/boris-content-audit

      - name: Resolve trusted audit policy
        run: |
          if [ "${{ github.event_name }}" = "pull_request" ]; then
            git fetch --depth=1 origin "${{ github.base_ref }}"
            git show FETCH_HEAD:content-audit-policy.json > /tmp/trusted-policy.json
          else
            cp content-audit-policy.json /tmp/trusted-policy.json
          fi

      # Baseline comes from main's last successful push run, never the PR.
      - name: Resolve trusted delta baseline
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          run_id="$(gh run list --repo "${{ github.repository }}" \
            --workflow content-audit.yml --branch main --event push \
            --status success --limit 1 --json databaseId --jq '.[0].databaseId // empty')"
          if [ -n "${run_id}" ] && gh run download "${run_id}" \
              --repo "${{ github.repository }}" \
              --name poetry-audit-report --dir /tmp/baseline; then
            echo "BASELINE_REPORT=/tmp/baseline/report.json" >> "$GITHUB_ENV"
          else
            echo "no main baseline artifact; running without --previous-report"
          fi

      # ---- Audit with exit capture ----
      - name: Run poetry audit
        id: audit
        continue-on-error: true   # findings must not discard the report
        run: |
          set +e
          boris-content-audit \
            --mode=poetry \
            --root=. \
            --content-root=content \
            --policy=/tmp/trusted-policy.json \
            ${BASELINE_REPORT:+"--previous-report=$BASELINE_REPORT"} \
            --out=/tmp/poetry-audit \
            --format=all \
            --fail-on=structural
          audit_status=$?
          echo "audit_status=$audit_status" >> "$GITHUB_OUTPUT"
          echo "## Audit exit status" >> "$GITHUB_STEP_SUMMARY"
          echo "The content audit exited with **${audit_status}** (0 = clean, 1 = selected findings, 3 = output/ownership error, 4 = contract error)." >> "$GITHUB_STEP_SUMMARY"
          exit 0

      # ---- Report is uploaded even when the audit fails ----
      - name: Upload report artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: poetry-audit-report
          path: /tmp/poetry-audit
          if-no-files-found: error

      # ---- Summary is written even when the audit fails ----
      - name: Write executive summary to step summary
        if: always()
        run: |
          {
            echo "## Poetry content audit"
            echo ""
            sed -n '1,40p' /tmp/poetry-audit/REPORT.md
          } >> "$GITHUB_STEP_SUMMARY"

      # ---- Fail the job last, only when the captured status requires it ----
      - name: Enforce audit status
        if: always()
        run: |
          status="${{ steps.audit.outputs.audit_status }}"
          if [ -z "${status}" ]; then
            echo "no audit status captured; failing" >&2
            exit 1
          fi
          if [ "${status}" = "0" ]; then
            echo "audit passed"
          elif [ "${status}" = "1" ]; then
            echo "audit completed with selected findings; report uploaded" >&2
            exit 1
          else
            echo "audit failed with status ${status}; report uploaded" >&2
            exit 1
          fi

  publish-pages:
    # Main branch or manual dispatch only: publish the static site.
    if: github.event_name == 'push' && github.ref == 'refs/heads/main' || github.event_name == 'workflow_dispatch'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pages: write
      id-token: write
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    steps:
      - name: Check out content repository
        uses: actions/checkout@v4

      # Same pinned acquisition as the audit job.
      - name: Install Zig (pinned)
        uses: mlugg/setup-zig@v2
        with:
          version: 0.17.1

      - name: Check out pinned boris-content-audit
        uses: actions/checkout@v4
        with:
          repository: drawmeanelephant/boris-content-audit
          ref: v0.2.0
          path: content-audit

      - name: Build boris-content-audit from source
        run: |
          zig build --build-file content-audit/build.zig
          install -m 0755 \
            content-audit/zig-out/bin/boris-content-audit \
            /usr/local/bin/boris-content-audit

      - name: Run poetry audit
        run: |
          boris-content-audit \
            --mode=poetry \
            --root=. \
            --content-root=content \
            --policy=content-audit-policy.json \
            --out=/tmp/poetry-audit

      - name: Setup Pages
        uses: actions/configure-pages@v5

      - name: Upload Pages artifact
        uses: actions/upload-pages-artifact@v3
        with:
          path: /tmp/poetry-audit/site

      - name: Deploy to GitHub Pages
        id: deployment
        uses: actions/deploy-pages@v4
```

## Notes

- The audit output directory is always a temporary location
  (`/tmp/poetry-audit`); generated reports are **never** committed back into
  the consumer content repository.
- **Exit capture never discards the report.** The `Run poetry audit` step uses
  `continue-on-error: true` and records the status to `GITHUB_OUTPUT`; the
  artifact upload and step summary run with `if: always()`, and a final
  always-run step fails the job only when the captured status requires it.
- `--fail-on` defaults to `structural`, so a run with only missing or
  placeholder poetry still succeeds — use `--fail-on=policy` if the
  repository wants policy-level findings to fail CI.
- The report site is static and self-contained; it can be served from
  `file://` or published to Pages without any build step.
- The tool has no Boris build dependency. Only the grammar it validates is
  pinned, by Boris release tag, in [the README](README.md#boris-pins).
- Boris CI does **not** clone private or external dogfood repositories; this
  workflow lives in the consumer repository, not in Boris.
