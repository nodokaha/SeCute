# Triage control

A planted target for `seccheck triage` (design:
`docs/plan-triage.md`). Both pinned packages carry known
vulnerabilities, but only one of them is used by the code:

- `jinja2==2.10` — imported by `app.py` (`from jinja2 import
  Template`), so every jinja2 finding must come out
  `used_directly` with evidence pointing at `app.py`.
- `pyyaml==5.3.1` — pinned but never imported anywhere (its
  import name `yaml` appears in no source file), so every
  pyyaml finding must come out `no_direct_use_found`:
  deprioritized, not deleted, and not claimed safe.

CI scans this directory with the sbom profile, runs triage over
the report, and asserts the split with
`scripts/assert_triage_control.py`.
