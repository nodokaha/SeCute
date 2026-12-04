#!/usr/bin/env python3
"""Assert that a `seccheck fix` run over examples/fix-control
actually fixed what the sample plants.

The fix control is the positive control for the fix flow: the
sample pins jinja2 2.10 (known vulnerabilities with fixed
versions) next to a clean companion (six). The fix run must plan
a bump for jinja2, apply it to a copy, and — crucially — only
report it "fixed" after its own re-scan verification. If the
flow ever starts claiming fixes it did not verify, or stops
being able to fix the planted pin, this script fails.

Usage: assert_fix_control.py <path-to-fix-report.json> <path-to-patch.diff>

The exact target version is deliberately NOT asserted: it comes
from the scanner DB's fix data and moves as new vulnerabilities
are published. What is asserted is the shape of an honest fix:
planned from the report, applied to the copy, verified gone.
"""
import json
import sys

FAILURES = []


def check(cond, message):
    print(("ok   " if cond else "FAIL ") + message)
    if not cond:
        FAILURES.append(message)


def main(report_path, patch_path):
    with open(report_path, encoding="utf-8") as f:
        report = json.load(f)
    with open(patch_path, encoding="utf-8") as f:
        patch = f.read()

    check(report.get("kind") == "secute-fix-report",
          f"report kind is secute-fix-report (got {report.get('kind')})")
    verification = report.get("verification", {})
    check(verification.get("status") == "verified",
          f"verification ran (got {verification.get('status')})")

    actions = report.get("actions", [])
    jinja2 = [a for a in actions if a.get("package") == "jinja2"]
    check(len(jinja2) >= 1, "at least one fix action for jinja2")
    check(all(a.get("status") == "fixed" for a in jinja2),
          "every jinja2 action is fixed (verified by re-scan): "
          + ", ".join(f"{a.get('id')}={a.get('status')}" for a in jinja2))
    check(all(a.get("from_version") == "2.10" for a in jinja2),
          "jinja2 actions start from the planted 2.10 pin")
    targets = {a.get("to_version") for a in jinja2}
    check(len(targets) == 1 and None not in targets,
          f"jinja2 actions agree on one target version (got {targets})")

    six = [a for a in actions if a.get("package") == "six"]
    check(len(six) == 0, "no fix action touches the clean companion (six)")

    target_version = next(iter(targets), None)
    check(f"+jinja2=={target_version}" in patch,
          f"patch bumps the pin to {target_version}")
    check("-jinja2==2.10" in patch, "patch removes the planted 2.10 pin")
    changed = [ln for ln in patch.splitlines()
               if ln.startswith(("+", "-")) and not ln.startswith(("+++", "---"))]
    check(not any("six" in ln for ln in changed),
          "no changed patch line touches six (context lines may quote it)")

    summary = report.get("summary", {})
    check(summary.get("fixed", 0) >= 1, "summary counts at least one fixed")
    check(summary.get("still_present", 0) == 0,
          "summary counts nothing still present")
    check(summary.get("applied_unverified", 0) == 0,
          "summary counts nothing left unverified")

    if FAILURES:
        print(f"\n{len(FAILURES)} assertion(s) failed")
        return 1
    print("\nfix control: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
