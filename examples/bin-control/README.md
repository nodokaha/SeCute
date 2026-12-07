# bin-control — positive control for the `bin` profile

A training fixture for the binary-analysis pipeline
(`docs/plan-binary-analysis.md`). The C program plants three
recognizable patterns:

- `copy_input`: `strcpy` into a fixed 32-byte stack buffer
- `check_login`: a hardcoded credential string
  (`hardcoded-password: Tempest-7429`)
- `checksum`: a simple polynomial rolling checksum

## What is checked, and how

Two layers, mirroring the code-fix control:

1. **Engine layer** (CI only — it needs the rev image): the
   fixture is compiled and analyzed by Ghidra headless;
   `scripts/assert_bin_bundle.py` checks the generated bundle
   really contains the planted functions, the `strcpy` import and
   the credential string. This proves the deterministic engine
   sees what was planted.

2. **Verification layer** (runs anywhere): `bundle.json` in this
   directory is a canned bundle in the engine's format, and
   `analyses-good/` / `analyses-bad/` are canned AI records
   against it.

   - `analyses-good`: correct citations → `cited` for the three
     read functions; `main` deliberately has no record, so the
     run lands on `partial` with `main` at `no_analysis` — the
     control proves an unread function cannot hide.
   - `analyses-bad`: the `copy_input` record cites an address
     that does not exist in the bundle → `citation_drifted`.

   `scripts/assert_bin_control.py <report.json> good|bad` checks
   the outcomes.

The canned bundle's addresses are illustrative: the compiled
fixture's real addresses depend on the toolchain, which is why
the canned bundle carries no `binary.sha256` (a supplied bundle
that does carry one is rejected when it does not match the
target). The engine-generated bundle is the one whose addresses
are real, and layer 1 checks it directly.

## Run it

```sh
cc -O0 -g -fno-stack-protector -no-pie -o /tmp/bin-control examples/bin-control/bin_control.c

# canned flow (no Docker needed)
seccheck run --profile bin --target /tmp/bin-control \
  --bundle examples/bin-control/bundle.json \
  --analyses examples/bin-control/analyses-good

# engine flow (needs the rev image)
docker build -f harness/Dockerfile.rev -t secute-rev harness
seccheck run --profile bin --target /tmp/bin-control
```
