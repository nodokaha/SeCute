# secute-tower

The control tower, in Rust. This crate began as a port of the
Python `tower.py`; after output-parity verification it replaced
the Python implementation (2026-12-03), which is no longer in
the tree.

## Compatibility contract

- Same CLI: `--base` plus `asset add|list`, `engage add`,
  `check-web`, `run`, `import-report`, `report`, with the same
  messages and exit codes (0 ok / 1 error / 2 engagement refusal).
- Rust-era addition: `session start|finish|list` records black-box
  challenge work (CTF sessions etc.) in `sessions.json`. Starting a
  session passes the same engagement gate (suggested technique
  tags: `bb-observe`, `bb-probe`, `bb-exploit`, `bb-rev-static`,
  `bb-rev-dynamic`); finishing as `solved` requires `--evidence`
  (the verifiable proof, e.g. the captured flag). Sessions are
  kept separate from scanner findings on purpose. See
  `docs/plan-blackbox.md`.
- Same state files: `assets.json`, `engagements.json`,
  `findings.json`, `posture.json` are byte-compatible with the
  Python version (modulo timestamps), so both implementations can
  share one store directory. Finding IDs, severities, details and
  the rendered dashboard HTML match the Python output exactly
  (verified by a side-by-side scenario run, 2026-12-03).
- Rust-era addition: `roe propose|adopt|validate|check` manages
  an operator-owned rules-of-engagement file (`roe.json`;
  candidates land in `roe.candidate.json` and only an explicit
  adopt promotes them). When a canonical RoE exists, active work
  must also be inside its in/out scope and authorized time
  windows (blackout windows stop execution; refusals and resume
  times are recorded in `gate-events.json`). `evidence pack`
  zips explicitly selected files with `INDEX.md` and
  `SHA256SUMS`; nothing is redacted. See
  `docs/plan-roe-evidence.md`.
- Rust-era addition: `check-waf <asset>` fingerprints the WAF in
  front of a url asset with an operator-installed
  [wafw00f](https://github.com/EnableSecurity/wafw00f) (PATH, or
  `--wafw00f-bin`; SeCute neither bundles nor installs it, so its
  version is not pinned and the version that ran is recorded).
  wafw00f sends attack-looking requests, so unlike `check-web`
  it is an explicit command of its own and needs an engagement
  covering the dedicated `waf-fingerprint` technique — a
  `blackbox` authorization does not cover it — plus the
  canonical RoE gate when one exists. Redirects are never
  followed (`--noredirect`), so probes cannot leave the
  authorized scope. Results land in `waf.json` (not
  `findings.json`: a detected WAF is not a vulnerability; not
  `posture.json`: detected/not-detected is not pass/fail).
  "Not detected" is recorded as exactly that — it does not prove
  no WAF is present. A missing tool, non-zero exit, unparsable
  output, or timeout (`--timeout`, default 60s) is an error and
  leaves any earlier record untouched. See
  `docs/plan-waf-fingerprint.md`.
- Rust-era addition: `overdose <asset> --level 1|2 [--execute]`
  runs fixed Kali tool bundles (level 1 recon: whatweb/wafw00f/
  sslscan/nmap of the single host:port; level 2 active:
  nikto/nuclei/ffuf against the origin root) in disposable Docker
  containers, plan-only by default, under the dedicated
  `od-recon` / `od-active` techniques. `overdose shell <asset>`
  opens an interactive Kali container for manual work under the
  separate `od-shell` technique, with an entry warning and typed
  confirmation; destinations inside the shell are not technically
  restricted, and command history is not recorded. The image is
  operator-built from `Dockerfile.overdose` (profiles `web` /
  `full`); a run never pulls or builds it. Raw output and a
  manifest land in the output directory; nothing is imported
  into findings. See `docs/plan-overdose.md`.

## Build & test

```bash
cargo build --release   # binary: target/release/secute-tower (~1 MB)
cargo test              # ports of tests/test_tower.py (4 tests)
```

Dependencies are deliberately few: `clap`, `serde`, `serde_json`, `sha2`.
HTTP uses raw TCP; TLS uses the `openssl` CLI (verification with
`-verify_return_error`/`-verify_hostname`, expiry read via
`openssl x509`), following the precedent of
`traffic-audit-rs/` (Rust + openssl CLI only).

## Known divergences from the Python version

- The engagement gate's "today" is the UTC date; Python uses the
  local date (`date.today()`).
- The CLI is parsed with clap (since the Rust-only tree): usage
  errors and `--help` print clap's text instead of argparse's
  (exit code 2 is the same).
- `posture.json` check keys are stored in alphabetical order;
  Python keeps check-execution order. JSON object order carries no
  meaning and the dashboard sorts keys either way.
- `run` invokes the Rust `seccheck` binary (probed under
  `harness-rs/target/release/`, falling back to PATH), where the
  Python version invoked `python3 harness/seccheck.py`.

## Observation from the port

Python's `check_web` probes the HTTP→HTTPS redirect through the
same redirect-following `http_get` used elsewhere, so for a site
that redirects correctly the probe most likely observes the final
200 response and reports `http_redirect` as failed. This port
mirrors the observed behavior for parity; whether to fix the probe
(in both implementations) is an open question for the full port.
