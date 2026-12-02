# Field test 2026-12-02: intentionally vulnerable apps as ground truth

The positive-control sample proves SeCute detects what it planted
itself. This field test asks the harder question: does it detect what
*other people* planted? Two public, intentionally vulnerable training
applications were scanned with the exact tool versions pinned in
`harness/Dockerfile.scanner`:

- **DVWA** (PHP, github.com/digininja/DVWA, commit 502ac15) — CTF /
  training staple; every module ships the same flaw at four security
  levels (low / medium / high / impossible), which makes it a rare
  ground truth with built-in negative controls: a good rule fires on
  low–high and stays silent on the hardened "impossible" variant.
- **OWASP Juice Shop** (Node/TypeScript, main as of 2026-12-02) —
  the flagship vulnerable web app, with ~100 challenges including
  canonical SQL injection endpoints and deliberately outdated
  components.

Method: the tools ran outside Docker (the test machine has none),
with command lines mirroring `seccheck.build_scan_script`, and the
raw outputs were fed through `seccheck.normalize`, so the reports
below are the harness's own report format. Target code was never
executed; this is static analysis and lockfile scanning only.

## DVWA results

repo profile (complete): gitleaks 1 finding — a generic-api-key in a
CSRF *help page* (example text; a false positive of the harmless
kind). osv-scanner 0 findings: DVWA's composer dependencies are
currently maintained, so there was nothing to find.

sast profile (complete): **116 findings** over 250 scanned files.

Detected as planted:

| Planted class | Result |
|---|---|
| Command injection (`exec`) | 24 findings (exec-use, tainted-exec) |
| SQL injection (`sqli`, `sqli_blind`, `bac`) | 14 tainted-sql-string |
| File inclusion (`fi`) | tainted-filename |
| Weak crypto (weak_id, brute, captcha) | 19 weak-crypto (md5 & friends) |
| JavaScript module flaws | eval-detected, md5-loose-equality, unsafe-dynamic-method |

Missed entirely by the upstream rule set:

| Planted class | Findings |
|---|---|
| Reflected XSS (`xss_r`) | **0** |
| Stored XSS (`xss_s`) | **0** |
| DOM XSS (`xss_d`) | **0** |
| Open redirect (`open_redirect`) | **0** |

Root cause for the XSS miss: DVWA assembles the page into an HTML
fragment string (`$html .= '<pre>Hello ' . $_GET['name'] . '</pre>'`)
instead of echoing directly, and the upstream `echoed-request` rule
only sinks on `echo`. The open-redirect shape
(`header("location: " . $_GET['redirect'])`) simply has no upstream
PHP rule.

Precision: 15 of the 116 findings (13%) land in `impossible` files —
the hardened variants. The upstream taint rules flag sinks even when
the value passed through a sanitizer they do not model
(escapeshellarg, strict validation), and weak-crypto fires on md5
used for token generation in hardened code. SAST noise is not
hypothetical; it is measurable against ground truth.

## Refinement shipped: SeCute supplemental rules

`harness/rules/secute.yaml` adds two taint rules (harness 0.7.0),
baked into the scanner image as the `secute` Opengrep config, with
the file's SHA256 recorded in report provenance:

- `secute.php.security.xss.tainted-output` — request data reaching
  `echo`/`print` **or an HTML fragment string** (assignment/append
  whose right-hand side contains an HTML-looking literal), with
  htmlspecialchars/htmlentities/strip_tags/numeric casts as
  sanitizers.
- `secute.php.security.redirect.tainted-header` — request data
  reaching a `header(...)` call unsanitized.

Validation against DVWA (whole tree, 43 supplemental findings):

- `xss_r`: fires on low / medium / high, **silent on impossible**
  (htmlspecialchars is modelled). Medium's `str_replace('<script>')`
  and high's `preg_replace` are correctly *not* treated as
  sanitizers — both levels remain bypassable in reality.
- `open_redirect`: fires on low / medium / high, **silent on
  impossible** (the target is rebuilt from an allow-list via
  `intval`, so no taint reaches the header).
- Stored XSS write paths no longer false-fire on sanitizer-attempt
  assignments (an early version of the rule did; the sink now
  requires an HTML literal combined with concatenation or
  interpolation).
- Remaining supplemental hits in hardened files: brute (3),
  exec (1), upload (1) — all the *guard-validation* class: the value
  is validated by `is_numeric`/extension checks or a non-HTML
  sanitizer before output. Taint engines structurally cannot credit
  guard-based validation; this is recorded as a known limitation,
  not engineered around.
- One scope-sensitive case: the CSP module's impossible variant
  reflects a parameter whose mitigation is the CSP *response
  header*. The rule fired in a module-scope run and not in the
  whole-tree run. Header-based mitigation is invisible to SAST
  either way.

Still missed after the refinement, by design of the technique:
DOM XSS (the sink lives in JavaScript embedded in a PHP page, which
neither the PHP nor the JS rule sets parse) and stored XSS via the
database (second-order flow through storage and framework rendering
is beyond intra-file taint). Both need a dynamic check (DAST) —
static tooling should say so rather than imply coverage.

## Juice Shop results

repo profile (complete): **220 findings**.

- gitleaks 70 (generic-api-key 55, jwt 12, private-key 3). Juice
  Shop intentionally plants secrets and ships extensive test
  fixtures, so the true/false split needs human triage — the
  detector itself demonstrably works on foreign code.
- osv-scanner **150 vulnerabilities across 45 packages**, including
  the deliberately ancient components Juice Shop bundles for its
  vulnerable-component challenges: sanitize-html 1.4.2,
  jsonwebtoken 0.1.0 / 0.4.0, lodash 2.4.2. Dependency scanning is
  the strongest profile against real-world code.

sast profile (complete): **358 findings** over 1,335 scanned files.

- The canonical SQL injection endpoints are found:
  `javascript.express.security.injection.tainted-sql-string` fires
  on `routes/login.ts:34` and `routes/search.ts:23`; sequelize
  raw-query / injection rules add 12 more.
- Noise profile: 89 `package-dependencies-check` notices (npm
  metadata, not code flaws), plus Solidity/Terraform findings from
  challenge artifacts bundled in the repo — context a human
  discards in seconds, but they dominate the count.
- 62 Opengrep errors, all warnings: 44 partial-parsing and 16
  syntax errors, mostly on minified/bundled assets (e.g. three.js),
  plus one rule timeout. Findings were still produced, so the check
  reports normally — but "files scanned" overstates real coverage.
  Surfacing parse-error counts in the check detail is a recorded
  follow-up.

## Conclusions

1. The harness works on foreign, deliberately vulnerable code, not
   just its own sample: dependency scanning is strong, SAST is
   strong on injection sinks, weak on PHP output encoding — now
   narrowed by the supplemental rules.
2. Ground truth with negative controls (DVWA's levels) is what
   turned "XSS seems thin" into two precise, validated rules. Any
   future rule work should be validated the same way: fire on the
   vulnerable variants, silence on the hardened ones.
3. The next refinement frontier is not more rules but triage:
   severity/context ranking that keeps a Juice-Shop-scale result
   (358 findings) readable, and honest coverage reporting
   (parse errors, unscanned file classes) in the check details.
