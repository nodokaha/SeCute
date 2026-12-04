# Code fix control

A planted target for the code half of `seccheck fix`
(design: `docs/plan-code-fix.md`). `vuln.php` assembles an HTML
fragment from `$_GET` and echoes it — the exact shape SeCute's
supplemental rule `secute.php.security.xss.tainted-output` was
written for. The rule reports **two** findings for it: the
fragment assignment (line 2) and the echo (line 3).

`proposals/` holds the canned correct fix: wrap the tainted
value in `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`, which the
rule models as a sanitizer. Both findings reference the same
diff; the fix flow applies an identical diff once and marks
every action it answers.

CI runs the loop deterministically — no LLM involved: scan with
the sast profile, then `seccheck fix --proposals proposals/`,
then `scripts/assert_code_fix_control.py`. Both actions must end
`pattern_resolved` (verified gone by the re-scan, nothing new
appeared). If the guards, the application or the verification
ever weaken, the assertion fails.
