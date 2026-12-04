# Fix control

A planted target for `seccheck fix` (Phase 1: dependency version
bumps). `requirements.txt` pins:

- `jinja2==2.10` — old, with known vulnerabilities whose fixed
  versions exist (2.10.1 / 2.11.3 and later). The fix flow must
  plan a bump to the highest required fix, apply it to a copy,
  and — after a re-scan — report the findings as `fixed`.
- `six==1.16.0` — the clean companion. No fix action may touch
  this line.

CI runs the full loop on this sample (scan with the sbom
profile, then fix, then `scripts/assert_fix_control.py`). If a
scanner or normalization change ever makes the fix flow claim a
fix it did not verify, the assertion fails.
