#!/usr/bin/env python3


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
