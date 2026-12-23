# Control tower

The governance layer over the harness, tracker and newsroom:
asset registry, written authorization (engagements), unified
findings, and a zero-trust posture dashboard. Design and the
boundaries it enforces: `docs/plan-control-tower.md`.

```bash
cargo build --release --manifest-path tower-rs/Cargo.toml
TOWER=./tower-rs/target/release/secute-tower

# 1. Register only assets that are yours to audit
$TOWER asset add --id web1 --name "Public site" \
    --type url --target https://example.com/ --owner "your name"

# 2. Record an engagement: what may be checked, how, until when
$TOWER engage add --asset web1 --techniques blackbox \
    --from 2026-12-02 --to 2026-12-09 --by "your name"

# 3. Run the built-in black-box posture checks (refused without
#    a valid engagement)
$TOWER check-web web1

# 3b. Optional: fingerprint the WAF in front of the site with an
#     operator-installed wafw00f. This sends attack-looking
#     requests, so it needs its own engagement technique
#     (a blackbox engagement does not cover it)
$TOWER engage add --asset web1 --techniques waf-fingerprint \
    --from 2026-12-02 --to 2026-12-09 --by "your name"
$TOWER check-waf web1   # -> waf.json (not a finding, not posture)

# 4. SAST etc. via the harness, under a "sast" engagement
$TOWER run web1 --profile sast        # repo assets
$TOWER import-report web1 path/to/report.json

# 5. Render the dashboard
$TOWER report   # -> site/index.html
```

## What the tower does and does not do

- **Does**: registry, authorization gate, orchestration of the
  existing harness profiles, non-destructive outside-in posture
  checks (HTTPS/TLS validity and expiry, HTTP→HTTPS redirect,
  HSTS, CSP, content-type options, frame protection,
  Referrer-Policy, cookie flags, version disclosure,
  security.txt), one findings ledger for every source, and a
  static dashboard with per-asset zero-trust posture.
- **Does not**: touch unregistered assets, run anything outside
  an engagement's window/techniques, or automate intrusion.
  Penetration work is performed by humans (or external tools)
  inside an engagement; results are imported and tracked here.
  The one active probe beyond posture checks is `check-waf`
  (wafw00f fingerprinting), kept as a separate explicit command
  under its own `waf-fingerprint` technique; see
  `docs/plan-waf-fingerprint.md`.

Findings from every source share one shape
(`asset / source / check / severity / title / detail / evidence /
found_at / status`) and are de-duplicated by content hash, so
re-running a check never floods the ledger.
