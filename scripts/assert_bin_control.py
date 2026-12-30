#!/usr/bin/env python3


import json
import sys

failures = []


def check(cond, message):
    print(("ok: " if cond else "FAIL: ") + message)
    if not cond:
        failures.append(message)


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ("good", "bad"):
        print("usage: assert_bin_control.py <report.json> <good|bad>")
        return 2
    with open(sys.argv[1]) as fh:
        report = json.load(fh)
    mode = sys.argv[2]

    check(report.get("profile") == "bin", "profile is bin")
    ba = report.get("binary_analysis", {})
    statuses = {
        f.get("address"): f.get("status") for f in ba.get("functions", [])
    }
    summary = ba.get("summary", {})
    coverage = report.get("coverage", {}).get("binary", {})

    if mode == "good":
        check(statuses.get("0x401126") == "cited",
              "copy_input is cited (good)")
        check(statuses.get("0x40117e") == "cited",
              "check_login is cited (good)")
        check(statuses.get("0x401153") == "cited",
              "checksum is cited (good)")
        check(statuses.get("0x4011a8") == "no_analysis",
              "main has no record and shows as no_analysis")
        check(summary.get("cited") == 3, "summary counts 3 cited")
        check(report.get("status") == "partial",
              "run is partial, not complete, while main is unread")
        check(coverage.get("status") == "partial",
              "binary coverage is partial")
        check(coverage.get("cited") == 3, "coverage counts 3 cited")
    else:
        check(statuses.get("0x401126") == "citation_drifted",
              "copy_input cites a nonexistent address: citation_drifted")
        check(statuses.get("0x401153") == "cited",
              "checksum stays cited (bad)")
        check(summary.get("citation_drifted") == 1,
              "summary counts 1 citation_drifted")

    if failures:
        print(f"\n{len(failures)} expectation(s) failed")
        return 1
    print("\nbin control expectations held")
    return 0


if __name__ == "__main__":
    sys.exit(main())
