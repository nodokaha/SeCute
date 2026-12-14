#!/usr/bin/env python3
"""Assert that the scanner job's executions were recorded in the
project-local history store (.secute/events.sqlite).

Recording is best-effort by design — a store failure warns but
never fails the scan — so a green scan alone does not prove the
history was written. This assertion closes that gap: after the
job's run / fix / triage executions, the store must contain a
session for each of them, tool actions must be searchable across
sessions, and doctor must report a healthy, gitignored store.

Usage: assert_history.py <seccheck-binary> [min-sessions]
"""
import subprocess
import sys

FAILURES = []


def check(cond, message):
    print(("ok   " if cond else "FAIL ") + message)
    if not cond:
        FAILURES.append(message)


def run(binary, *args):
    proc = subprocess.run(
        [binary, "history", *args],
        capture_output=True, text=True, timeout=60,
    )
    return proc.returncode, proc.stdout + proc.stderr


def main(binary, min_sessions):
    code, doctor = run(binary, "doctor")
    check(code == 0, f"history doctor exits 0 (got {code})")
    check("integrity: ok" in doctor, "history store integrity is ok")
    check(".secute/ ignored" in doctor, ".secute/ is gitignored")

    code, sessions = run(binary, "sessions", "--limit", "100")
    lines = [l for l in sessions.splitlines() if l.strip()]
    check(code == 0, f"history sessions exits 0 (got {code})")
    check(len(lines) >= min_sessions,
          f"at least {min_sessions} sessions recorded (got {len(lines)})")
    for command in ("run", "fix", "triage"):
        check(any(f"  {command}  " in l for l in lines),
              f"a {command} session was recorded")

    code, actions = run(binary, "actions", "--search", "gitleaks")
    check(code == 0 and "gitleaks" in actions,
          "tool actions are searchable across sessions (gitleaks)")

    code, findings = run(binary, "actions", "--status", "findings")
    check(code == 0 and "findings" in findings,
          "findings actions are recorded with their status")

    if FAILURES:
        print(f"\n{len(FAILURES)} history assertion(s) failed")
        return 1
    print("\nhistory assertions passed")
    return 0


if __name__ == "__main__":
    binary = sys.argv[1]
    min_sessions = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    sys.exit(main(binary, min_sessions))
