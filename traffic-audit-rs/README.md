# secute-traffic-audit

The traffic audit proxy, in Rust. This crate began as a port of
the Python `traffic_audit.py`; after output-parity verification
it replaced the Python implementation (2026-12-03), which is no
longer in the tree.

## Compatibility contract

- Same CLI: `traffic-audit run --out … [--allow …] [--source …]
  [--no-mitm] [--map-host …] [--timeout …] -- <cmd>` and
  `traffic-audit demo`, with the same summary output.
- Same outputs: report.json (schema_version 2), capture.json and
  canaries.json are byte-compatible in shape and key order with
  the Python version. The redaction invariant is unchanged:
  canary values, header secrets and bodies never reach the
  report or the capture.
- Same coverage honesty: blind CONNECT tunnels are recorded as
  uninspected and force an overall `partial`.

## How the TLS pieces map

Rust's standard library has no TLS, so — consistent with the
rest of SeCute's openssl-CLI approach:

- The audit CA and per-host leaf certificates are minted with
  the openssl CLI exactly as in Python (same commands, same file
  names, key files mode 0600).
- MITM termination bridges the client connection to an
  `openssl s_server` subprocess holding the leaf certificate;
  the decrypted stream is the subprocess's stdio. A flush watch
  in the bridge waits for the response to pass before teardown.
- Upstream HTTPS runs over `openssl s_client` streams with SNI
  and hostname verification (against the audit CA for host-mapped
  targets, the system trust store otherwise).
- Every subprocess exchange carries an explicit deadline
  (Python's timeouts: 15 s upstream, 30 s tunnel idle).

## Verification (2026-12-03)

- All 8 tests from `tests/test_traffic.py` ported and passing,
  including the blind-tunnel test and the full MITM test
  (driven by Python fixtures mirroring the original test's
  ssl upstream and http.client tunnel client).
- Side-by-side demo runs: capture.json identical (modulo
  per-run timestamps and body hashes), findings / observations /
  coverage / status identical (modulo per-run canary hashes);
  the only structural difference is the demo's target string —
  `python3 -c …` here vs the interpreter path Python records
  for sys.executable.

## Build & test

```bash
cargo build --release   # binary: target/release/traffic-audit (~3.4 MB)
cargo test
```

Dependencies: clap, serde_json, regex, sha2. The demo's fake app is
the same Python script the original runs, launched with
`python3` (the original uses sys.executable).

## Known divergences from the Python version

- Upstream error strings in records (e.g. connect failures)
  carry Rust I/O error text instead of Python exception names;
  the report's error *counts* and statuses match.
- If the audited command cannot be spawned at all, Python dies
  with a traceback while this port writes a report with no
  records (and no target.log).
- MITM fallback: when MITM *setup* fails (CA / s_server start),
  the port falls back to a blind tunnel like Python. A failure
  after the 200 response was already sent closes the connection
  instead of attempting Python's (equally unworkable) late
  fallback onto a consumed TLS stream.
