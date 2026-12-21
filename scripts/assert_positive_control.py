#!/usr/bin/env python3
"""Assert that a harness run over examples/positive-control
actually detected what the sample plants.

This is the positive control that keeps the whole toolkit honest:
if a scanner upgrade, a rule change or a normalization bug ever
turns a real detection into a silent zero, this script fails.

Usage: assert_positive_control.py <path-to-report.json>

The sample also ships suppression configuration (.gitleaks.toml,
.gitleaksignore, osv-scanner.toml, .syft.yaml, .grype.yaml,
.semgrepignore, trivy.yaml, .trivyignore, zizmor.yml, plus inline
gitleaks:allow / nosemgrep comments) that tries to hide the
planted findings. The harness must ignore all of it, so these
assertions double as the check that a target cannot hide its own
findings.

Expectations are strict exactly where the detections were verified
with the pinned real tools (gitleaks, osv-scanner, opengrep,
trivy-config). For syft/grype the assertion is liveness (the check
ran and produced a verdict), because their counts depend on the
target's package metadata.
"""
import json
import sys

FAILURES = []


def check(cond, message):
    print(("ok   " if cond else "FAIL ") + message)
    if not cond:
        FAILURES.append(message)


def rules(tool_entry):
    return {f.get("rule") or f.get("id") for f in tool_entry["findings"]}


def main(path):
    with open(path, encoding="utf-8") as f:
        report = json.load(f)
    tools = report.get("tools", {})

    check(report.get("status") == "complete",
          f"overall status is complete (got {report.get('status')})")
    for name in ("gitleaks", "osv-scanner", "sca-manifest", "syft",
                 "grype", "opengrep", "trivy-config"):
        check(name in tools, f"report contains the {name} check")
        if name in tools:
            check(tools[name]["status"] not in
                  ("error", "timeout", "invalid"),
                  f"{name} ran to a verdict "
                  f"(got {tools[name]['status']})")

    # The positive control declares no Cargo/Gradle manifests, so
    # the manifest fallback must say not_applicable (not error),
    # and coverage must show the requirements.txt ecosystem as
    # actually scanned.
    m = tools.get("sca-manifest", {"status": "?"})
    check(m["status"] == "not_applicable",
          f"sca-manifest is not_applicable on a manifest-free "
          f"target (got {m['status']})")
    coverage = report.get("coverage") or {}
    check(coverage.get("PyPI", {}).get("status") == "scanned",
          f"coverage marks PyPI scanned "
          f"(got {coverage.get('PyPI', {}).get('status')})")

    g = tools.get("gitleaks", {"findings": [], "status": "?"})
    check(g["status"] == "findings", "gitleaks reports findings")
    check("aws-access-token" in rules(g),
          "gitleaks flags the planted AWS-shaped key")
    check("generic-api-key" in rules(g),
          "gitleaks flags the planted generic API key")

    o = tools.get("osv-scanner", {"findings": [], "status": "?"})
    check(o["status"] == "findings", "osv-scanner reports findings")
    check(len(o["findings"]) >= 5,
          f"osv-scanner finds the vulnerable pins "
          f"(got {len(o['findings'])}, verified 28 with pinned tools)")

    s = tools.get("opengrep", {"findings": [], "status": "?"})
    check(s["status"] == "findings", "opengrep reports findings")
    check("python.lang.security.audit.eval-detected" in rules(s),
          "opengrep flags the planted eval()")
    check(any("avoid-pickle" in (r or "") for r in rules(s)),
          "opengrep flags the planted pickle.loads")

    t = tools.get("trivy-config", {"findings": [], "status": "?"})
    check(t["status"] == "findings", "trivy-config reports findings")
    check("AVD-AWS-0107" in rules(t),
          "trivy flags the planted open SSH security group")
    check("AVD-AWS-0092" in rules(t),
          "trivy flags the planted public S3 ACL")

    if FAILURES:
        print(f"\n{len(FAILURES)} assertion(s) failed")
        return 1
    print("\npositive control: all assertions passed")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
