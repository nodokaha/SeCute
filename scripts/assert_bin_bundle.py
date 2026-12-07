#!/usr/bin/env python3
"""Positive control for the bin profile's engine layer.

Usage: assert_bin_bundle.py <bundle.json>

The bundle here is the one Ghidra headless generated from the
compiled bin-control fixture (CI builds the rev image and runs
it). The planted patterns must be visible to the deterministic
engine: the four functions by name, the strcpy import on
copy_input, and the hardcoded credential string. If the engine
cannot see what was planted, nothing downstream means anything.

Exit code 0 means every expectation held.
"""

import json
import sys

failures = []


def check(cond, message):
    print(("ok: " if cond else "FAIL: ") + message)
    if not cond:
        failures.append(message)


def main():
    if len(sys.argv) != 2:
        print("usage: assert_bin_bundle.py <bundle.json>")
        return 2
    with open(sys.argv[1]) as fh:
        bundle = json.load(fh)

    check(bundle.get("kind") == "secute-analysis-bundle",
          "bundle kind is secute-analysis-bundle")
    functions = {f.get("name"): f for f in bundle.get("functions", [])}
    for name in ("copy_input", "checksum", "check_login", "main"):
        check(name in functions, f"function {name} is in the bundle")

    copy_input = functions.get("copy_input", {})
    check("strcpy" in copy_input.get("imports", []),
          "copy_input imports strcpy")
    call_names = [c.get("name") for c in copy_input.get("calls", [])]
    check("strcpy" in call_names, "copy_input calls strcpy")

    all_strings = [s.get("value", "") for s in bundle.get("strings", [])]
    check(any("hardcoded-password: Tempest-7429" in s for s in all_strings),
          "the hardcoded credential string is in the bundle")
    login_strings = [
        s.get("value", "")
        for s in functions.get("check_login", {}).get("strings", [])
    ]
    check(any("Tempest-7429" in s for s in login_strings),
          "check_login references the credential string")

    import_names = [i.get("name") for i in bundle.get("imports", [])]
    check("strcpy" in import_names, "strcpy is among the binary imports")

    if failures:
        print(f"\n{len(failures)} expectation(s) failed")
        return 1
    print("\nbin bundle expectations held")
    return 0


if __name__ == "__main__":
    sys.exit(main())
