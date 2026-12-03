# Usage examples

Worked examples of the audit loop: point the harness at code, read
the report, act on it. The running example is DVWA, a public
intentionally vulnerable training app — the same target used in
`docs/field-test-2026-12-02.md`, where the full measurements live.
Scan only code you own or are authorized to inspect; the harness
analyzes code, it never executes the target.

## Setup (once)

```console
$ docker build -f harness/Dockerfile.scanner -t secute-scanner harness
```

The first build downloads the tools and bakes in the vulnerability
databases and rule sets (several hundred MB). Scans afterwards run
offline, except `osv-scanner`, which consults OSV.dev — give the run
`--network bridge` if you want dependency results (everything else
works with the default `--network none`).

## Example 1: audit a training app end to end

```console
$ git clone --depth 1 https://github.com/digininja/DVWA.git dvwa
$ ./harness-rs/target/release/seccheck run \
    --target ./dvwa --profile full --out results-dvwa --network bridge
```

Open `results-dvwa/report.json`. What to look at, in order:

1. **`status`** — `complete` means every check reached a verdict.
   `partial` means something could not run; find out why before
   trusting the rest.
2. **`tools.<name>.status`** — per check: `findings`, `passed`,
   `not_applicable` (with a reason, e.g. "no IaC files in the
   target"), `error`, `timeout`, `invalid`.
3. **`tools.<name>.findings[]`** — each finding has a `rule`, a
   `severity`, a `file`/`line`, and a human-readable `title`.
4. **`provenance`** — the tool versions, the pinned rules commit
   (`opengrep_rules`), the SHA256 of SeCute's supplemental rules
   (`secute_rules`), and hashes of the raw tool outputs, so a report
   can be re-verified later.

Representative results for DVWA (counts vary with the target's
commit): the `sast` check reports on the order of 150 findings
(measured: 116 from the upstream rule set, 43 from SeCute's
supplemental rules). The ones a reviewer opens first:

```json
{"rule": "secute.php.security.xss.tainted-output",
 "severity": "high",
 "file": "vulnerabilities/xss_r/source/low.php", "line": 8,
 "title": "Request data reaches HTML output … without escaping …"}
```

That is DVWA's reflected-XSS exercise, caught by SeCute's
supplemental rule because the page is assembled into an HTML
fragment string rather than echoed. The command-injection and SQL
injection exercises are caught by upstream rules
(`tainted-exec`, `tainted-sql-string`); the open-redirect exercise
by `secute.php.security.redirect.tainted-header`.

## Example 2: read findings like an auditor

Three real findings from the field test, and what to do with each:

- **`tainted-sql-string`, `routes/login.ts:34` (Juice Shop)** — a
  login query built by string concatenation. Action: switch to a
  parameterized query; this class is exploitable as-is, so it goes
  to the top of the fix list.
- **osv finding, `lodash 2.4.2` (Juice Shop)** — a known-vulnerable
  version in the dependency tree. The finding names the fixed
  version when one exists (`fix_available`). Action: upgrade, or
  record why the vulnerable code path is unreachable in your app.
- **`weak-crypto`, a hardened file (DVWA "impossible" level)** —
  md5 flagged in code that is otherwise the *fixed* variant. SAST
  cannot see guard-based validation or every sanitizer. Action:
  verify by reading the code, then dismiss with a note — do not
  let a minority of such findings discredit the rest of the report.

Rule of thumb: a finding means "this pattern deserves a look", not
"this is exploitable". The report's job is to make the look cheap
and the evidence (provenance) solid.

## Example 3: check a fix with a negative control

When you fix a flagged pattern, keep the vulnerable and fixed
variants side by side — DVWA's levels are exactly this shape — and
re-run just the SAST check:

```console
$ ./harness-rs/target/release/seccheck run \
    --target ./dvwa --profile sast --out results-sast
```

The supplemental XSS rule fires on the low/medium/high variants of
the exercise and stays silent on the hardened variant, because the
fixed code escapes the value (`htmlspecialchars`) before output.
If your fix still fires, the taint still reaches the output
somewhere; if it goes silent for the wrong reason (the file was not
scanned), the check's `artifacts`/scanned-file count and the raw
`opengrep.json` in the output directory will show it.

## Where to go next

- Profile and status reference: `harness/README.md`.
- How these examples were measured, including what the tools
  *miss* (DOM XSS, database-mediated stored XSS):
  `docs/field-test-2026-12-02.md`.
- The positive-control sample (`examples/positive-control/`) is a
  five-minute smoke test that the whole pipeline works on your
  machine: every planted flaw in it must be found.
