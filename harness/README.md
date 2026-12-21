# Harness

Runs security scanners against a target inside a disposable Docker
container and returns a normalized JSON report. The target is treated
as untrusted code: it may get built or executed by the scanners, so
everything happens inside the sandbox.

## Usage

From the repository root:

```bash
cargo build --release --manifest-path harness-rs/Cargo.toml
docker build -f harness/Dockerfile.scanner -t secute-scanner harness
./harness-rs/target/release/seccheck run \
    --target /path/to/repo --profile repo --out results/
```

Output lands in `results/<YYYYMMDD-HHMMSS>/`:

- `report.json` — normalized result (this is what the tracker ingests)
- `gitleaks.json` / `osv.json` / `grype.json` — raw tool output
- `sbom.cdx.json` — CycloneDX SBOM of the target (sbom profile; kept as evidence)
- `versions.txt`, `grype-db.json` — version banners and Grype DB metadata, recorded as evidence (see Provenance)
- `*.log`, `*.exit` — tool logs and exit codes
- `container.log` — the scan container's own output; the first place to look when a run fails before producing tool outputs (its tail is also printed when the run does not complete)

## Fix mode (Phase 1: dependency version bumps)

```bash
./harness-rs/target/release/seccheck fix \
    --target /path/to/repo --report results/<ts>/report.json --out fix-results/
```

`fix` consumes a report from an earlier run and tries to repair
what it found — under the same honesty rules as scanning:

- The **original target is never modified**. Work happens on a
  copy (`original/` and `patched/` under the output directory);
  the deliverables are the patched copy, a unified `patch.diff`
  (paths rewritten to `a/` and `b/` so it applies at a target
  root), and `fix-report.json`.
- Planning is driven by the report itself: a finding becomes a
  fix action only when it carries `fix_versions` (grype findings
  do). The package must reach the highest required fix across
  its findings.
- Phase 1 has exactly one editor: exact (`==`) pins in a PyPI
  `requirements.txt`. Other ecosystems are planned but marked
  `unsupported`; findings without a fixed version are
  `no_fix_available`; a package that is not an exact pin is
  `edit_failed`, never silently rewritten.
- A fix is reported **`fixed` only after verification**: the
  patched copy is re-scanned with the source report's profile,
  and the finding must be gone — and absence counts only from
  tools that actually ran in the re-scan. When the scanner
  image is unavailable, applied fixes stay `applied_unverified`;
  a fix that survives the re-scan is `still_present`.
- `fix-report.json` (schema_version 1) records the source
  report's SHA256, per-action statuses and the verification
  outcome. Exit code is 1 when anything is `still_present` or
  `edit_failed`.

CI runs the whole loop against `examples/fix-control` (a planted
vulnerable pin next to a clean companion) and asserts the shape
of an honest fix with `scripts/assert_fix_control.py`.

Code findings (SAST) are handled in the same command with
`--proposals <dir>` (design: `docs/plan-code-fix.md`). Proposals
are unified diffs supplied from outside the harness — a directory
with `proposals.json` mapping (rule, file, line) to diff files;
an LLM proposer can be attached behind the same intake later.
The harness guards each diff mechanically (no suppression
comments, no deletion-only hunks, only the flagged file, size
and context-window bounds), applies it to the copy, and verifies
with a `sast` re-scan. The success status is deliberately weaker
than the dependency one: `pattern_resolved` means the flagged
pattern is gone and nothing new appeared — it does **not** claim
the code is semantically correct, and the harness never executes
target code, so human review of the patch remains the semantic
check. CI exercises this deterministically against
`examples/code-fix-control` with a canned proposal
(`scripts/assert_code_fix_control.py`).

## Triage mode (reachability ordering for SCA findings)

```bash
seccheck triage --target app --report out/report.json [--llm]
```

Triage orders a report's package findings by likely
reachability so the findings a human should look at first come
first (design: `docs/plan-triage.md`, in the shape of OWASP
Xpsd's funnel). The deterministic stage resolves each package's
import names (including renames such as PyYAML → `yaml`) and
searches first-party source — dependency directories and
manifests are never evidence — for import sites. Findings are
`used_directly` (with file:line evidence) or
`no_direct_use_found`. With `--llm` and `SECUTE_LLM_*`
configured, directly used findings additionally get an LLM
reachability judgment, and a `not_reachable` verdict is
re-examined by an adversarial second pass whose disagreement
wins. The output is a separate `triage-report.json` with a
priority order; the source report is never modified and no
finding is ever deleted. `no_direct_use_found` deprioritizes —
it does **not** clear a finding: transitive and
framework-mediated use is invisible to an import search, and
the LLM verdicts are judgments, not proofs. CI exercises the
deterministic stage against `examples/triage-control`
(`scripts/assert_triage_control.py`).

## Profiles

| profile | tools | notes |
|---|---|---|
| `repo` | gitleaks, osv-scanner, sca-manifest | Secrets in the working tree + dependency vulnerabilities. osv-scanner v2 runs fully offline against OSV DBs baked into the scanner image (ten ecosystems; rebuild the image to refresh), with transitive resolution off — it reports what the target's lockfiles actually pin. `sca-manifest` is the fallback for repos without lockfiles: it parses Cargo.toml, Gradle version catalogs and build scripts, checks only the exact-pinned direct dependencies (`=1.2.3` in Cargo; plain versions in Gradle), and records everything else (ranges, dynamic versions, BOM-managed and versionless declarations) as unresolved in the report's `coverage` instead of pretending it was checked. A target with no manifests at all reports `not_applicable` |
| `ci` | zizmor | GitHub Actions workflow audit (unpinned actions, credential persistence, template injection, ...). Runs offline (`--no-online-audits`); a target without `.github/workflows/` reports `not_applicable`. Deliberately separate from `full` |
| `sbom` | syft, grype | SBOM-based scan (the approach Coolify uses): Syft catalogs the target's packages into an SBOM, Grype matches it against its vulnerability DB. Syft runs with `--catalogers all`, so packages embedded in artifacts that ship inside the repo (jars, Go binaries, cargo-auditable Rust binaries, archives) are cataloged too and recorded in `coverage.basis`. Findings carry `fix_versions` and a `fix_available` / `no_fix` status. The target needs lockfiles, pinned versions, installed package metadata or identifiable artifacts — unpinned declarations (e.g. a bare `fastapi` line in requirements.txt) identify nothing. The Grype DB is baked into the scanner image, so scans run with `--network none`; rebuild the image to refresh the DB |
| `sast` | opengrep | Static analysis of the target's own code (Semgrep-compatible rules). The rule set is baked into the scanner image, pinned to a commit of the opengrep-rules repository, and scans run fully offline; the rules commit is recorded in the report's provenance (`opengrep_rules`). Findings carry the rule ID, a severity mapped from the rule (ERROR→high, WARNING→medium, INFO→low), the file/line, and the rule's CWE when provided. SAST is noisy by nature: a finding means "this pattern deserves a look", not "this is exploitable". If Opengrep reports engine/rule errors and produces no findings, the check is marked `error`, never `passed`. Note the generic rules also match some secrets, so a sast run can overlap with gitleaks findings. The image also carries SeCute's own supplemental rules (`harness/rules/secute.yaml`, the `secute` config; SHA256 in provenance as `secute_rules`) covering PHP reflected-XSS and open-redirect shapes the upstream set under-detects — validated against DVWA in `docs/field-test-2026-12-02.md` |
| `iac` | trivy (config) | Misconfiguration scan of IaC and config files (Terraform, Dockerfile, Kubernetes manifests, CloudFormation, ...). Trivy's checks bundle is pre-downloaded into the scanner image's cache, so scans run with `--network none`; the bundle digest is recorded in the report's provenance (`trivy_checks`). Findings carry the check ID (e.g. `AVD-AWS-0107`), severity, file/line and the suggested resolution. The report's `artifacts` count for this check is the number of config targets Trivy examined — 0 means the target held no config files at all, which is not the same as "scanned and clean" |
| `full` | all of the above except `ci` | Everything at once: the union of `repo`, `sbom`, `sast` and `iac`. Checks whose subject matter is absent from the target report `not_applicable` with a reason instead of a silent pass (see Statuses) |
| `bin` | ghidra (headless) + an AI reader (optional) | A single binary file instead of a directory; see "Binary analysis" below. The target is never executed |
| `image` | trivy | planned |

## Binary analysis (the `bin` profile)

```bash
cargo build --release --manifest-path harness-rs/Cargo.toml

# one-time: build the deterministic engine image (Ghidra 12.1.4,
# pinned by version and SHA256 like every other tool)
docker build -f harness/Dockerfile.rev -t secute-rev harness

# analyze a single binary (ELF x86-64 in v1); the target is only
# ever read — never executed, never modified
./harness-rs/target/release/seccheck run --profile bin \
    --target /path/to/binary --out results/
```

How it works, in the same shape as the code-fix flow (a
deterministic engine, a finite queue, a replaceable proposer, a
deterministic verifier):

- **Engine.** Ghidra headless (in the `secute-rev` image, run
  with the same isolation as the scanner: `--network none`,
  read-only target mount, all capabilities dropped) exports an
  *analysis bundle*: every function with its address, name,
  decompiled C, call targets, referenced strings and imports.
  The bundle is the ground truth everything else is checked
  against. `--bundle <file>` supplies a pre-generated bundle and
  skips the engine entirely; a bundle that carries a `sha256`
  for a different binary is rejected.
- **Selector.** Functions are ranked deterministically —
  dangerous imports (strcpy, gets, system, ...), input-taking
  imports, suspicious referenced strings, entry points — and cut
  to a finite queue (default 50, `--queue-limit`). Functions
  outside the queue are recorded as `not_covered`, never silently
  dropped.
- **Reader.** The AI step is replaceable: canned records from
  `--analyses <dir>` (an `analyses.json` of records with
  `address` / `suggested_name` / `summary` / `claims[]`), or an
  LLM behind `SECUTE_LLM_BASE_URL` / `SECUTE_LLM_MODEL` /
  `SECUTE_LLM_API_KEY` (any OpenAI-compatible endpoint, including
  a local one — the same variables the code-fix design uses).
  With neither configured, queued functions are recorded as
  `not_configured` instead of being silently skipped.
- **Citation verification.** Every claim must cite evidence — an
  address, a referenced string, or a call — and the harness
  checks each citation against the bundle mechanically. The
  per-function status is one of:

  | status | meaning |
  |---|---|
  | `cited` | every claim's evidence exists in the bundle and matches |
  | `citation_drifted` | some evidence does not exist in the bundle, or does not match |
  | `uncited` | the record has no claims, or a claim without evidence |
  | `analysis_invalid` | the record breaks the contract schema |
  | `no_analysis` | a reader was configured but produced no record for this function |
  | `not_configured` | no AI source was configured at all |

  A suspicion stays a suspicion: `cited` means the *citations*
  check out, not that the claim is true, and no status in this
  profile claims a vulnerability is real. Strings and
  decompilation from the target are untrusted input — the LLM
  prompt fences them as data, and the citation check is what
  keeps a steered answer from becoming a finding.

The report gains a `binary_analysis` section (engine, queue, AI
source, per-function verdicts) and `coverage.binary`. The run is
`complete` only when every function was queued and cited;
anything less is `partial`, and no bundle at all is `failed`.
CI exercises both layers against `examples/bin-control` (a
fixture with a planted `strcpy`, a hardcoded credential string
and a checksum routine): the engine bundle is asserted by
`scripts/assert_bin_bundle.py`, the canned analyses by
`scripts/assert_bin_control.py`. The design note is
`docs/plan-binary-analysis.md`.

## Traffic audit (the `traffic-audit-rs/` crate)

An original egress-audit tool — no third-party proxy package. It is a
small forward proxy written in Rust, with TLS handled through the
`openssl` CLI (a throwaway local CA, `s_server` for MITM
termination, `s_client` for upstream connections), built to answer
a different question from the scanners above: not "what is in the
code" but "what does the running app actually send, and where".

```bash
cargo build --release --manifest-path traffic-audit-rs/Cargo.toml

# built-in self-check: a fake app talks to an allowed API and to an
# unlisted tracker; only the tracker traffic is flagged
./traffic-audit-rs/target/release/traffic-audit demo --out results/

# audit a trusted, disposable command only (host execution; not a sandbox).
# The unsafe flag is mandatory until a container-isolated runner exists.
./traffic-audit-rs/target/release/traffic-audit run --unsafe-host-execution --out results/ \
    --allow api.example.com --source /path/to/repo \
    -- python3 your_app.py
```

Important: the current `run` mode executes the target on the host.
It is disabled unless `--unsafe-host-execution` is explicitly supplied.
Do not use it with untrusted repositories or third-party code. The
minimal child environment and log redaction below are defense in depth,
not container isolation or network-egress enforcement.

How it works:

- Each run generates synthetic canary values (email, phone, device
  id, display name, chat message, access token) and exports them to
  the target as `SECUTE_CANARY_*`. If a canary shows up in traffic to
  a destination that is not allowlisted, that is a deterministic
  `canary_egress` finding — no inference involved.
- The target's `http_proxy` / `https_proxy` point at the audit proxy.
  HTTPS is decrypted locally with a per-run CA (handed to the target
  via `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `NODE_EXTRA_CA_CERTS` /
  `CURL_CA_BUNDLE`). CONNECT tunnels that cannot be decrypted are
  relayed blind and recorded as uninspected — the report status drops
  to `partial` instead of pretending they were clean.
- Further deterministic checks: sensitive field names or
  `Authorization` / `Cookie` headers sent to non-allowlisted hosts,
  unknown destinations, and sensitive data over plain HTTP.
- With `--source`, findings are mapped back to candidate code
  locations by searching the source tree for the destination host,
  the request path and the field names (file + line, like gitleaks).
- `--map-host host=ip:port` redirects a destination's TCP target, so
  local stand-ins can replace external services during an audit.

Output lands in `results/<YYYYMMDD-HHMMSS>/` as a schema_version 2
`report.json` (tool name `egress-proxy`) plus:

- `capture.json` — redacted request log: field names, body SHA256 and
  sizes, headers with secrets replaced. Bodies and canary values are
  never written here or into `report.json` (hashes only).
- `canaries.json` — the planted values (mode 0600). This one file
  *does* contain the canary values; treat it as a secret and delete
  it with the results.
- `ca/` — the throwaway CA and per-host certificates. The CA is only
  trusted by the audited process, via environment variables, for the
  duration of the run. Never install it system-wide; delete it with
  the results.
- `target.log` — the target command's stdout/stderr.

Limits, honestly: this is a standalone runner, not yet a seccheck
profile, because it *executes* the target instead of scanning a
read-only mount — containerising it needs the stronger isolation
treatment first. Certificate pinning, QUIC, DNS-over-HTTPS and code
that ignores proxy environment variables can bypass the proxy; see
"coverage honesty" above. Apps that do not take their data from the
environment need the canaries planted by hand (fixture data, a test
account, a seed file) — the values are in `canaries.json`.

## Safety properties

- One throwaway container per run (`--rm`), target mounted read-only
- Host Docker socket is never passed into the container
- Network disabled by default, and no check needs it: every
  vulnerability database (Grype, OSV) and rule set is baked into the
  scanner image. `--network bridge` remains available for debugging;
  it grants full outbound (and LAN) access, so it is not an
  allowlist. With `--network none`, a check that cannot do its work
  (e.g. osv-scanner meeting an ecosystem whose DB is not baked in)
  reports `error` rather than silently returning nothing
- Limits: 2 GiB memory, 2 CPUs, 256 pids, hard timeout (default 900 s)
- All Linux capabilities dropped (`--cap-drop ALL`),
  `--security-opt no-new-privileges`, the default seccomp profile
  applied explicitly, read-only root filesystem with a 512 MB tmpfs
  on /tmp
- The container never runs as root: the harness passes the host user's
  uid/gid, and the scanner image itself defaults to a non-root user.
  The Grype DB is baked into a fixed, world-readable path
  (`/opt/grype/db`) so non-root runs still find it
- Only the results directory is writable from inside
- Suppression configuration inside the target is not trusted:
  every scanner is pointed at empty trusted configuration under
  `/out/.trusted-config/` (outside the target) and, where the tool
  supports it, inline suppressions are disabled (`gitleaks:allow`,
  `nosemgrep`, zizmor ignore comments). A target therefore cannot
  hide its own findings with `.gitleaks.toml`, `osv-scanner.toml`,
  `.semgrepignore`, `.trivyignore` and the like; the positive
  control plants exactly those files and CI asserts the findings
  still appear. Known residual: no switch was found to disable
  inline `trivy:ignore` comments in IaC files
- gitleaks matches are reported as rule/file/line only — the secret
  values themselves are never copied into `report.json`
- No production credentials are ever passed to a check; if a target
  needs a token, use a read-only, short-lived, disposable one

## Supply chain

The scanner image pins everything it is built from:

- The base image (and the Trivy stage) is pinned by digest in
  `Dockerfile.scanner`.
- Every downloaded tool archive is verified against a SHA256 pinned
  next to its version before it is unpacked; downloads are never
  piped straight into `tar` or `sh`.
- Trivy publishes no binary archives or checksums file on its GitHub
  releases, so the binary is copied from the official
  `aquasec/trivy` image (also digest-pinned) instead.

To update a tool: bump its version, replace its SHA256 with the value
from the new release's published checksums file, and refresh the base
image digest with the tag's current manifest-list digest. Rebuild the
image afterwards — this also refreshes the baked-in Grype DB.

## Check statuses

A check that failed is never reported as a check that found nothing.
Each tool entry in `report.json` carries a `status`:

| status | meaning |
|---|---|
| `passed` | the check ran and found nothing |
| `findings` | the check ran and found something |
| `not_applicable` | the check ran, but its subject matter does not exist in this target (no IaC files, no files in the rule set's languages, no identifiable packages); the reason is recorded in `detail`. Counts toward `complete`, never silently |
| `error` | the tool exited abnormally or produced no output |
| `timeout` | the container timeout cut the check off |
| `invalid` | the tool's output was not valid JSON |

The report as a whole is `complete` when every check ran, `partial`
when some did, and `failed` when none did. If Grype cannot run
because Syft produced no SBOM, its `detail` says so.

## Coverage

`report.json` also carries a `coverage` section: per dependency
ecosystem, whether the run actually checked it — `scanned` (a
lockfile was matched against the vulnerability DB), `partial`
(only some declarations could be checked; `basis` says on what
evidence and `unresolved` lists the rest, each with the reason it
could not be resolved), or `not_covered` (manifests exist but
nothing in them could be checked). An ecosystem with no presence
in the target gets no entry. A run whose coverage contains any
`partial` or `not_covered` ecosystem is never reported as
`complete` — it is `partial`, so a lockfile-less repository can no
longer look silently green. The design note is
`docs/plan-coverage-expansion.md`; `examples/manifest-control/`
is the fixture that pins the fallback's behavior.

The `bin` profile reports `coverage.binary` instead of ecosystem
entries: `scanned` only when the selector queue covered every
function in the bundle and every queued function came back
`cited`; `partial` otherwise (with the unqueued addresses in
`unresolved`); `not_covered` when no bundle could be produced.

## Provenance

`report.json` carries `schema_version` (currently 2) and a
`provenance` section so a result can be re-checked later against the
exact data it was derived from:

- `harness_version`, `started_at` / `finished_at`, and the run
  `settings` (profile, network, timeout)
- `scanner_image`: the image id and repo digests that ran the scan
- `tools`: each tool's version, parsed from the banner the tool
  printed about itself inside the container (raw banner kept)
- `grype_db`: build timestamp and schema version of the baked-in
  vulnerability DB (sbom profile)
- `target_git`: the target's commit SHA, branch, and dirty flag when
  the target is a git work tree
- `raw_outputs`: SHA256 and size of each tool's raw output file

When the planned `image` profile lands, the scanned image's digest
will be recorded here as well; for directory targets the git commit
above is the equivalent anchor.

## Feeding results into the tracker

`report.json` findings map onto tracker items with:

- overview: tool + rule/vulnerability id + summary
- scope: file or package that matched
- response: (to fill in) rotate the secret / bump the dependency
