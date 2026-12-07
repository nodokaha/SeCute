#!/usr/bin/env python3
"""Assert that a `seccheck triage` run over examples/triage-control
splits the planted packages the way the sample intends.

The sample pins two vulnerable packages: jinja2 (imported by
app.py) and pyyaml (pinned but never imported). Every jinja2
finding must be used_directly with evidence in app.py; every
pyyaml finding must be no_direct_use_found — deprioritized,
never deleted, never claimed safe. Both packages must actually
appear, so an empty triage cannot pass silently.

Usage: assert_triage_control.py <triage-report.json>
"""
import json
import sys

FAILURES = []


def check(cond, message):
    print(("ok   " if cond else "FAIL ") + message)
    if not cond:
        FAILURES.append(message)


def main(path):
    with open(path, encoding="utf-8") as f:
        report = json.load(f)

    check(report.get("kind") == "secute-triage-report",
          f"report kind is secute-triage-report (got {report.get('kind')})")
    entries = report.get("entries", [])

    jinja2 = [e for e in entries if e.get("package") == "jinja2"]
    pyyaml = [e for e in entries if e.get("package") == "pyyaml"]
    check(len(jinja2) >= 1, f"jinja2 findings were triaged (got {len(jinja2)})")
    check(len(pyyaml) >= 1, f"pyyaml findings were triaged (got {len(pyyaml)})")

    check(all(e.get("verdict") == "used_directly" for e in jinja2),
          "every jinja2 finding is used_directly: "
          + ", ".join(f"{e.get('id')}={e.get('verdict')}" for e in jinja2))
    check(all(
        any(ev.get("file") == "app.py" for ev in e.get("evidence", []))
        for e in jinja2),
        "jinja2 evidence points at app.py")
    check(all(e.get("verdict") == "no_direct_use_found" for e in pyyaml),
          "every pyyaml finding is no_direct_use_found: "
          + ", ".join(f"{e.get('id')}={e.get('verdict')}" for e in pyyaml))
    check(all(
        e.get("priority", 10**9) > max((j.get("priority", 0) for j in jinja2),
                                       default=0)
        for e in pyyaml) if jinja2 and pyyaml else False,
        "used packages sort ahead of unused ones")

    summary = report.get("summary", {})
    check(summary.get("used_directly", 0) == len(jinja2),
          "summary counts the used_directly entries")
    check(summary.get("no_direct_use_found", 0) == len(pyyaml),
          "summary counts the no_direct_use_found entries")
    check(summary.get("total", 0) == len(entries),
          "no finding was deleted by triage")

    if FAILURES:
        print(f"\n{len(FAILURES)} assertion(s) failed")
        return 1
    print("\ntriage control: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
