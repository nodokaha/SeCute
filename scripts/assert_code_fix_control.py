#!/usr/bin/env python3
"""Assert that a `seccheck fix --proposals` run over
examples/code-fix-control actually resolved what the sample
plants — with a canned proposal, no LLM involved.

The sample's vuln.php draws two findings from SeCute's own
supplemental XSS rule (the fragment assignment and the echo).
The canned proposal wraps the tainted value in htmlspecialchars,
which the rule models as a sanitizer. Both actions must end
pattern_resolved: applied by the fix flow and verified gone by
its sast re-scan, with nothing new appearing. pattern_resolved
claims the pattern is gone, not that the code is semantically
correct — that distinction is the design's, and this script only
asserts the machine-checkable half.

Usage: assert_code_fix_control.py <fix-report.json> <patch.diff>
"""
import json
import sys

FAILURES = []
RULE = "secute.php.security.xss.tainted-output"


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
    check(report.get("mode") == "code",
          f"report mode is code (got {report.get('mode')})")
    verification = report.get("verification", {})
    check(verification.get("status") == "verified",
          f"verification ran (got {verification.get('status')})")

    actions = [a for a in report.get("actions", [])
               if a.get("kind") == "code" and a.get("id") == RULE]
    check(len(actions) == 2,
          f"two actions for the planted rule (got {len(actions)})")
    check(all(a.get("status") == "pattern_resolved" for a in actions),
          "every planted action is pattern_resolved: "
          + ", ".join(f"L{a.get('line')}={a.get('status')}" for a in actions))
    check({a.get("line") for a in actions} == {2, 3},
          "the actions cover both planted lines (2 and 3)")

    check("htmlspecialchars" in patch,
          "patch carries the sanitizer fix")
    check("$_GET['name'] . '</pre>'" in patch,
          "patch removes the raw tainted concatenation")

    summary = report.get("summary", {})
    check(summary.get("pattern_resolved", 0) >= 2,
          "summary counts both resolutions")
    for key in ("still_present", "regressed", "rejected_by_guard",
                "apply_failed", "applied_unverified"):
        check(summary.get(key, 0) == 0, f"summary counts no {key}")

    if FAILURES:
        print(f"\n{len(FAILURES)} assertion(s) failed")
        return 1
    print("\ncode fix control: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
