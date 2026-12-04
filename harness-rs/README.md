# secute-harness

The scan harness (`seccheck`), in Rust. This crate began as a
port of the Python `seccheck.py`; after output-parity
verification it replaced the Python implementation
(2026-12-03), which is no longer in the tree.

## Compatibility contract

- Same CLI: `seccheck run --target DIR [--profile …] [--out …]
  [--network none|bridge] [--timeout 900]`, same messages and
  flow (image check/build → container run → container.log →
  report.json).
- `report.json` (schema_version 2) is byte-compatible with the
  Python version: same keys in the same order, same per-check
  statuses and detail strings, same provenance sections.
- The generated in-container scan script is byte-identical to
  Python's for all five profiles (repo / sbom / sast / iac /
  full), so the scanner image and its baked-in tooling are reused
  unchanged.

## Verification (2026-12-03)

- All 29 tests from `tests/test_harness.py` ported to
  `tests/harness_tests.rs` and passing, including the seccomp-flag
  regression test (via a factored-out `docker_run_args`) and the
  gitleaks dir-mode test.
- Side-by-side normalize runs over the real field-test outputs
  (DVWA and OWASP Juice Shop, repo + sast profiles — 220–358
  findings per report) produced identical report.json files
  (modulo the finished_at timestamp).

## Build & test

```bash
cargo build --release   # binary: target/release/seccheck (~0.8 MB)
cargo test
```

Dependencies: `clap`, `serde_json` and `sha2`. External commands are
the same ones the Python version uses: docker, git, and `date`
(for the local UTC offset — see below).

## Known divergences from the Python version

- Timestamps are naive local time like Python's, but the offset
  comes from `date +%z` once per process instead of the full tz
  database; equivalent except in theory around DST transitions.
- When the docker CLI itself is missing, Python dies with a
  traceback while this port prints the OS error and exits 1.
- The CLI is parsed with clap (since the Rust-only tree): usage
  errors and `--help` print clap's text, and invalid option values
  are rejected instead of silently defaulted (exit code 2 is the
  same as argparse's).
- `run` locates `Dockerfile.scanner` by probing paths relative to
  the executable (the Python version uses its own file location).
