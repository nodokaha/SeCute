//! Ports of tests/test_harness.py: per-check statuses, report
//! integrity, provenance. Fabricated tool outputs (exit-code files
//! and JSON) are fed to normalize instead of running containers;
//! a failed or incomplete check must never normalize into a clean
//! result.

use secute_harness as h;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "secute-harness-test-{}-{}",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn scenario(tag: &str, files: &[(&str, String)], profile: &str) -> Value {
    scenario_timed(tag, files, profile, false)
}

fn scenario_timed(
    tag: &str,
    files: &[(&str, String)],
    profile: &str,
    timed_out: bool,
) -> Value {
    let dir = temp_dir(tag);
    for (name, content) in files {
        std::fs::write(dir.join(name), content).unwrap();
    }
    h::normalize(&dir, "/target", profile, Some(0), "", timed_out, None)
}

fn status<'a>(report: &'a Value, tool: &str) -> &'a str {
    report["tools"][tool]["status"].as_str().unwrap()
}

#[test]
fn clean_run_is_complete() {
    let r = scenario(
        "clean",
        &[
            ("gitleaks.exit", "0".into()),
            ("osv.exit", "0".into()),
            ("osv.json", json!({"results": []}).to_string()),
            ("osv-manifest.exit", "0".into()),
            ("osv-manifest.json", json!({"results": []}).to_string()),
            ("manifest-inventory.json", json!({"lockfiles": {}, "manifests": {}, "deps": []}).to_string().into()),
        ],
        "repo",
    );
    assert_eq!(r["status"], "complete");
    assert_eq!(status(&r, "gitleaks"), "passed");
    assert_eq!(status(&r, "osv-scanner"), "passed");
    assert_eq!(status(&r, "sca-manifest"), "not_applicable");
    assert_eq!(r["summary"]["total_findings"], 0);
}

#[test]
fn findings_and_failure_make_partial_and_never_leak_secrets() {
    let r = scenario(
        "leak",
        &[
            ("gitleaks.exit", "1".into()),
            (
                "gitleaks.json",
                json!([{
                    "RuleID": "generic-api-key", "Description": "d",
                    "File": "a.py", "StartLine": 3,
                    "Secret": "MUST-NOT-LEAK",
                }])
                .to_string(),
            ),
            ("osv.exit", "1".into()),
            ("osv-manifest.exit", "0".into()),
            ("osv-manifest.json", json!({"results": []}).to_string()),
            (
                "manifest-inventory.json",
                json!({"lockfiles": {}, "manifests": {}, "deps": []}).to_string(),
            ),
        ],
        "repo",
    );
    assert_eq!(r["status"], "partial");
    assert_eq!(status(&r, "gitleaks"), "findings");
    assert!(!serde_json::to_string(&r).unwrap().contains("MUST-NOT-LEAK"));
    assert_eq!(status(&r, "osv-scanner"), "error");
}

#[test]
fn broken_json_is_invalid_not_zero_findings() {
    let r = scenario(
        "broken",
        &[
            ("gitleaks.exit", "0".into()),
            ("osv.exit", "0".into()),
            ("osv.json", "{not json".into()),
            ("osv-manifest.exit", "0".into()),
            ("osv-manifest.json", json!({"results": []}).to_string()),
            (
                "manifest-inventory.json",
                json!({"lockfiles": {}, "manifests": {}, "deps": []}).to_string(),
            ),
        ],
        "repo",
    );
    assert_eq!(status(&r, "osv-scanner"), "invalid");
    assert_eq!(r["status"], "partial");
}

#[test]
fn container_timeout_marks_tools_timeout() {
    let r = scenario_timed("timeout", &[], "repo", true);
    assert_eq!(r["status"], "failed");
    assert!(r["tools"]
        .as_object()
        .unwrap()
        .values()
        .all(|t| t["status"] == "timeout"));
}

#[test]
fn timeout_invalidates_parseable_partial_output_even_with_exit_marker() {
    let r = scenario_timed(
        "timeout-partial-json",
        &[
            ("gitleaks.exit", "0".into()),
            ("osv.exit", "0".into()),
            ("osv.json", json!({"results": []}).to_string()),
            ("osv-manifest.exit", "0".into()),
            ("osv-manifest.json", json!({"results": []}).to_string()),
        ],
        "repo",
        true,
    );
    assert_eq!(r["status"], "failed");
    assert!(r["tools"]
        .as_object()
        .unwrap()
        .values()
        .all(|tool| tool["status"] == "timeout"));
}

#[test]
fn parseable_output_without_exit_marker_is_not_success() {
    let r = scenario(
        "missing-exit-marker",
        &[("osv.json", json!({"results": []}).to_string())],
        "repo",
    );
    assert_eq!(status(&r, "osv-scanner"), "error");
    assert!(r["tools"]["osv-scanner"]["detail"]
        .as_str()
        .unwrap()
        .contains("completion marker"));
}

#[test]
fn unexpected_exit_code_is_error_even_with_parseable_output() {
    let r = scenario(
        "badexit",
        &[
            ("gitleaks.exit", "0".into()),
            ("osv.exit", "127".into()),
            ("osv.json", json!({"results": []}).to_string()),
            ("osv-manifest.exit", "0".into()),
            ("osv-manifest.json", json!({"results": []}).to_string()),
            (
                "manifest-inventory.json",
                json!({"lockfiles": {}, "manifests": {}, "deps": []}).to_string(),
            ),
        ],
        "repo",
    );
    assert_eq!(status(&r, "osv-scanner"), "error");
}

fn sbom_files() -> (Value, Value) {
    let sbom = json!({"bomFormat": "CycloneDX",
                      "components": [{"name": "a"}, {"name": "b"}]});
    let grype = json!({"matches": [{
        "vulnerability": {
            "id": "GHSA-x", "description": "d", "severity": "High",
            "cvss": [{"metrics": {"baseScore": 7.5}}],
            "fix": {"versions": ["2.0"]},
        },
        "artifact": {"name": "pkg", "version": "1.0", "type": "python"},
        "relatedVulnerabilities": [
            {"id": "CVE-2026-0001", "description": "cve d"}],
    }]});
    (sbom, grype)
}

#[test]
fn sbom_run_complete_and_cve_preferred() {
    let (sbom, grype) = sbom_files();
    let r = scenario(
        "sbom",
        &[
            ("syft.exit", "0".into()),
            ("sbom.cdx.json", sbom.to_string()),
            ("grype.exit", "0".into()),
            ("grype.json", grype.to_string()),
        ],
        "sbom",
    );
    assert_eq!(r["status"], "complete");
    assert_eq!(r["tools"]["syft"]["artifacts"], 2);
    let finding = &r["tools"]["grype"]["findings"][0];
    assert_eq!(status(&r, "grype"), "findings");
    assert_eq!(finding["id"], "CVE-2026-0001");
    assert_eq!(finding["status"], "fix_available");
}

#[test]
fn sbom_syft_failure_is_a_knock_on_error_for_grype() {
    let r = scenario(
        "knockon",
        &[("syft.exit", "2".into()), ("grype.exit", "1".into())],
        "sbom",
    );
    assert_eq!(status(&r, "syft"), "error");
    assert_eq!(status(&r, "grype"), "error");
    assert!(r["tools"]["grype"]["detail"]
        .as_str()
        .unwrap()
        .contains("syft"));
    assert_eq!(r["status"], "failed");
}

// --- provenance --------------------------------------------------------

#[test]
fn scan_script_records_tool_versions() {
    let script = h::build_scan_script("sbom");
    assert!(script.contains("syft version") && script.contains("grype version"));
    assert!(script.contains("versions.txt"));
    assert!(script.contains("grype-db.json"));
    let repo_script = h::build_scan_script("repo");
    assert!(repo_script.contains("gitleaks version"));
    assert!(!repo_script.contains("grype-db.json"));
}

#[test]
fn tool_versions_parsed_from_banners() {
    let dir = temp_dir("versions");
    std::fs::write(
        dir.join("versions.txt"),
        "== syft\nApplication:   syft\nVersion:       1.57.1\n\
         == grype\nApplication:   grype\nVersion:       0.121.3\n\
         Supported DB Schema: 6\n",
    )
    .unwrap();
    let v = h::read_tool_versions(&dir, "sbom");
    assert_eq!(v["syft"]["version"], "1.57.1");
    assert_eq!(v["grype"]["version"], "0.121.3");
    assert!(v["grype"]["raw"].as_str().unwrap().contains("Supported DB Schema"));
    assert!(h::read_tool_versions(Path::new("/nonexistent"), "sbom").is_empty());
}

#[test]
fn grype_db_info_parsed() {
    let dir = temp_dir("grypedb");
    std::fs::write(
        dir.join("grype-db.json"),
        json!({"built": "2026-11-10T00:00:00Z", "schemaVersion": 6}).to_string(),
    )
    .unwrap();
    assert_eq!(
        h::read_grype_db_info(&dir).unwrap(),
        json!({"built": "2026-11-10T00:00:00Z", "schema_version": 6})
    );
}

#[test]
fn raw_output_hashes_match_content() {
    use sha2::{Digest, Sha256};
    let dir = temp_dir("hashes");
    let payload = json!({"results": []}).to_string();
    std::fs::write(dir.join("osv.json"), &payload).unwrap();
    let hashes = h::raw_output_hashes(&dir, "repo");
    let expect: String = Sha256::digest(payload.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hashes["osv.json"]["sha256"], expect);
    assert_eq!(hashes["osv.json"]["bytes"], payload.len());
    assert!(hashes.get("gitleaks.json").is_none()); // missing output is skipped
}

fn git(cwd: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed");
}

#[test]
fn target_git_info_works() {
    let dir = temp_dir("gitinfo");
    git(&dir, &["init", "-q", "."]);
    git(&dir, &["config", "user.email", "t@example.invalid"]);
    git(&dir, &["config", "user.name", "t"]);
    std::fs::write(dir.join("a.txt"), "x").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);
    let head = std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let head = String::from_utf8_lossy(&head.stdout).trim().to_string();
    let info = h::target_git_info(dir.to_str().unwrap()).unwrap();
    assert_eq!(info["commit"], head);
    assert_eq!(info["dirty"], false);
    std::fs::write(dir.join("b.txt"), "y").unwrap();
    let info = h::target_git_info(dir.to_str().unwrap()).unwrap();
    assert_eq!(info["dirty"], true);
}

#[test]
fn target_git_info_for_non_repo() {
    let dir = temp_dir("nogit");
    assert!(h::target_git_info(dir.to_str().unwrap()).is_none());
}

#[test]
fn normalize_carries_schema_version_and_provenance() {
    let prov = json!({"harness_version": h::HARNESS_VERSION,
                      "tools": {"syft": {"version": "1.57.1", "raw": "..."}}});
    let dir = temp_dir("prov");
    for (name, content) in [
        ("gitleaks.exit", "0".to_string()),
        ("osv.exit", "0".to_string()),
        ("osv.json", json!({"results": []}).to_string()),
    ] {
        std::fs::write(dir.join(name), content).unwrap();
    }
    let r = h::normalize(
        &dir,
        "/target",
        "repo",
        Some(0),
        "",
        false,
        Some(prov),
    );
    assert_eq!(r["schema_version"], h::REPORT_SCHEMA_VERSION);
    assert_eq!(r["provenance"]["tools"]["syft"]["version"], "1.57.1");
    let r2 = h::normalize(&dir, "/target", "repo", Some(0), "", false, None);
    assert!(r2.get("provenance").is_none());
}

// --- sast --------------------------------------------------------------

fn opengrep_output(results: Value, errors: Value, scanned: Option<Value>) -> String {
    json!({
        "version": "2.1.0",
        "results": results,
        "errors": errors,
        "paths": {"scanned": scanned.unwrap_or(json!(["/target/src/app.py"]))},
    })
    .to_string()
}

fn opengrep_result(rule: &str, severity: &str, line: u64) -> Value {
    json!({
        "check_id": rule,
        "path": "/target/src/app.py",
        "start": {"line": line, "col": 1},
        "end": {"line": line, "col": 10},
        "extra": {
            "message": "m",
            "severity": severity,
            "metadata": {"category": "security", "cwe": "CWE-95"},
        },
    })
}

#[test]
fn sast_run_normalizes_opengrep_findings() {
    let r = scenario(
        "sast",
        &[
            ("opengrep.exit", "0".into()),
            (
                "opengrep.json",
                opengrep_output(
                    json!([
                        opengrep_result("python.lang.security.audit.eval-detected", "ERROR", 3),
                        opengrep_result("python.lang.security.audit.x", "WARNING", 9),
                        opengrep_result("python.lang.correctness.y", "INFO", 12),
                    ]),
                    json!([]),
                    None,
                ),
            ),
        ],
        "sast",
    );
    assert_eq!(r["status"], "complete");
    let tool = &r["tools"]["opengrep"];
    assert_eq!(tool["status"], "findings");
    let sevs: Vec<&str> = tool["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["severity"].as_str().unwrap())
        .collect();
    assert_eq!(sevs, ["high", "medium", "low"]);
    let first = &tool["findings"][0];
    assert_eq!(first["rule"], "python.lang.security.audit.eval-detected");
    assert_eq!(first["file"], "src/app.py"); // /target/ prefix stripped
    assert_eq!(first["line"], 3);
    assert_eq!(first["cwe"], "CWE-95");
    assert_eq!(r["summary"]["total_findings"], 3);
}

#[test]
fn sast_clean_run_passes() {
    let r = scenario(
        "sastclean",
        &[
            ("opengrep.exit", "0".into()),
            ("opengrep.json", opengrep_output(json!([]), json!([]), None)),
        ],
        "sast",
    );
    assert_eq!(status(&r, "opengrep"), "passed");
    assert_eq!(r["status"], "complete");
}

#[test]
fn sast_errors_without_findings_is_error_not_passed() {
    let r = scenario(
        "sasterr",
        &[
            ("opengrep.exit", "0".into()),
            (
                "opengrep.json",
                opengrep_output(
                    json!([]),
                    json!([{"code": 7, "level": "error",
                            "message": "rule parse failed"}]),
                    None,
                ),
            ),
        ],
        "sast",
    );
    let tool = &r["tools"]["opengrep"];
    assert_eq!(tool["status"], "error");
    assert!(tool["detail"].as_str().unwrap().contains("error(s)"));
    assert_eq!(r["status"], "failed");
}

#[test]
fn sast_scan_script_uses_baked_rules_offline() {
    let script = h::build_scan_script("sast");
    assert!(script.contains("opengrep scan"));
    assert!(script.contains("--config python"));
    assert!(script.contains("--disable-version-check"));
    assert!(script.contains("RULES_VERSION"));
    assert!(!h::build_scan_script("repo").contains("opengrep"));
}

#[test]
fn sast_scan_script_includes_secute_supplemental_rules() {
    let script = h::build_scan_script("sast");
    assert!(script.contains("--config secute"));
    assert!(script.contains("secute-rules.sha256"));
    assert!(h::build_scan_script("full").contains("--config secute"));
}

#[test]
fn scan_script_ignores_target_suppression_config() {
    // The target is untrusted: no scanner may honor suppression
    // configuration shipped inside it (.gitleaks.toml,
    // osv-scanner.toml, .syft.yaml, .grype.yaml, trivy.yaml,
    // .trivyignore, .semgrepignore, .gitignore, zizmor.yml) or
    // inline suppression comments where a switch exists. Every
    // scanner is pointed at trusted empty configuration under
    // /out instead.
    let full = h::build_scan_script("full");
    assert!(full.contains("mkdir -p /out/.trusted-config"));
    assert!(full.contains("--config /out/.trusted-config/gitleaks.toml"));
    assert!(full.contains("--gitleaks-ignore-path /out/.trusted-config"));
    assert!(full.contains("--ignore-gitleaks-allow"));
    assert!(full.contains("--config=/out/.trusted-config/osv-scanner.toml"));
    assert!(full.contains("--config /out/.trusted-config/syft.yaml"));
    assert!(full.contains("--config /out/.trusted-config/grype.yaml"));
    assert!(full.contains("--disable-nosem"));
    assert!(full.contains("--no-git-ignore"));
    assert!(full.contains("--x-ignore-semgrepignore-files"));
    assert!(full.contains("--config /out/.trusted-config/trivy.yaml"));
    assert!(full.contains("--ignorefile /out/.trusted-config/trivyignore"));
    let ci = h::build_scan_script("ci");
    assert!(ci.contains("--no-config"));
    assert!(ci.contains("--no-ignores"));
}

#[test]
fn secute_rules_provenance_is_read() {
    let dir = temp_dir("secuterules");
    let digest = "a".repeat(64);
    std::fs::write(
        dir.join("secute-rules.sha256"),
        format!("{digest}  /opt/opengrep-rules/secute/secute.yaml\n"),
    )
    .unwrap();
    assert_eq!(
        h::read_secute_rules_info(&dir).unwrap(),
        json!({"sha256": digest})
    );
    assert!(h::read_secute_rules_info(&dir.join("nope")).is_none());
}

#[test]
fn secute_rules_file_ships_both_rules() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../harness/rules/secute.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains("php.security.xss.tainted-output"));
    assert!(text.contains("php.security.redirect.tainted-header"));
}

// --- iac ---------------------------------------------------------------

fn trivy_output(results: Option<Value>) -> String {
    let mut out = json!({"SchemaVersion": 2, "ArtifactType": "filesystem"});
    if let Some(r) = results {
        out["Results"] = r;
    }
    out.to_string()
}

fn trivy_result(misconfigs: Value, target: &str) -> Value {
    json!({"Target": target, "Class": "config", "Type": "terraform",
           "Misconfigurations": misconfigs})
}

fn misconfig(rule: &str, severity: &str, line: u64) -> Value {
    json!({"ID": rule, "Title": "t", "Description": "d",
           "Resolution": "fix it", "Severity": severity,
           "Status": "FAIL", "CauseMetadata": {"StartLine": line}})
}

#[test]
fn iac_run_normalizes_trivy_findings() {
    let r = scenario(
        "iac",
        &[
            ("trivy-config.exit", "0".into()),
            (
                "trivy-config.json",
                trivy_output(Some(json!([
                    trivy_result(
                        json!([
                            misconfig("AVD-AWS-0107", "HIGH", 17),
                            misconfig("AVD-AWS-9999", "CRITICAL", 3),
                        ]),
                        "main.tf",
                    ),
                    trivy_result(json!([]), "Dockerfile"),
                ]))),
            ),
        ],
        "iac",
    );
    assert_eq!(r["status"], "complete");
    let tool = &r["tools"]["trivy-config"];
    assert_eq!(tool["status"], "findings");
    assert_eq!(tool["artifacts"], 2);
    let sevs: Vec<&str> = tool["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["severity"].as_str().unwrap())
        .collect();
    assert_eq!(sevs, ["high", "critical"]);
    let first = &tool["findings"][0];
    assert_eq!(first["rule"], "AVD-AWS-0107");
    assert_eq!(first["file"], "main.tf");
    assert_eq!(first["line"], 17);
    assert_eq!(first["resolution"], "fix it");
    assert_eq!(first["config_type"], "terraform");
}

#[test]
fn iac_target_without_config_files_is_not_applicable() {
    let r = scenario(
        "iacna",
        &[
            ("trivy-config.exit", "0".into()),
            ("trivy-config.json", trivy_output(None)),
        ],
        "iac",
    );
    let tool = &r["tools"]["trivy-config"];
    assert_eq!(tool["status"], "not_applicable");
    assert_eq!(tool["artifacts"], 0);
    assert!(tool["detail"].as_str().unwrap().contains("no IaC/config files"));
    assert_eq!(r["status"], "complete");
}

#[test]
fn sast_target_without_matching_files_is_not_applicable() {
    let r = scenario(
        "sastna",
        &[
            ("opengrep.exit", "0".into()),
            (
                "opengrep.json",
                opengrep_output(json!([]), json!([]), Some(json!([]))),
            ),
        ],
        "sast",
    );
    let tool = &r["tools"]["opengrep"];
    assert_eq!(tool["status"], "not_applicable");
    assert_eq!(tool["artifacts"], 0);
    assert_eq!(r["status"], "complete");
}

#[test]
fn sbom_empty_target_is_not_applicable_for_both_tools() {
    let r = scenario(
        "sbomna",
        &[
            ("syft.exit", "0".into()),
            ("sbom.cdx.json", json!({"components": []}).to_string()),
            ("grype.exit", "0".into()),
            ("grype.json", json!({"matches": []}).to_string()),
        ],
        "sbom",
    );
    assert_eq!(status(&r, "syft"), "not_applicable");
    assert_eq!(status(&r, "grype"), "not_applicable");
    assert!(r["tools"]["grype"]["detail"]
        .as_str()
        .unwrap()
        .contains("syft"));
    assert_eq!(r["status"], "complete");
}

#[test]
fn full_profile_is_the_union_and_builds_all_tools() {
    let mut tools: Vec<&str> = h::profile_tools("full");
    tools.sort();
    let mut union = vec![
        "gitleaks",
        "osv-scanner",
        "sca-manifest",
        "syft",
        "grype",
        "opengrep",
        "trivy-config",
    ];
    union.sort();
    assert_eq!(tools, union);
    let script = h::build_scan_script("full");
    for marker in [
        "gitleaks",
        "osv-scanner",
        "--sbom",
        "syft",
        "grype",
        "opengrep scan",
        "trivy config",
    ] {
        assert!(script.contains(marker), "missing {marker}");
    }
}

#[test]
fn iac_scan_script_uses_baked_checks_offline() {
    let script = h::build_scan_script("iac");
    assert!(script.contains("trivy config"));
    assert!(script.contains("--skip-check-update"));
    assert!(script.contains("--cache-dir /opt/trivy-cache"));
    assert!(script.contains("trivy-checks.json"));
    assert!(!h::build_scan_script("repo").contains("trivy config"));
}

#[test]
fn run_container_uses_portable_docker_flags() {
    // The production docker invocation must not name a seccomp
    // profile explicitly (CI failure, 2026-12-02); the daemon
    // default applies when unnamed.
    let args = h::docker_run_args("/tmp/t", "/tmp/o", "repo", "none", "secute-test");
    let joined = args.join(" ");
    assert!(!joined.contains("seccomp"));
    assert!(joined.contains("no-new-privileges"));
    assert!(joined.contains("--cap-drop"));
}

#[test]
fn gitleaks_scans_the_working_tree_not_git_history() {
    let script = h::build_scan_script("repo");
    assert!(script.contains("gitleaks dir /target"));
    assert!(!script.contains("gitleaks detect"));
}

#[test]
fn sbom_scan_script_enables_all_syft_catalogers() {
    let script = h::build_scan_script("sbom");
    assert!(script.contains("syft dir:/target --config /out/.trusted-config/syft.yaml --catalogers all"));
}

#[test]
fn osv_scanner_v2_runs_offline_without_transitive_resolution() {
    let script = h::build_scan_script("repo");
    assert!(script.contains(
        "osv-scanner scan source --config=/out/.trusted-config/osv-scanner.toml --recursive --no-ignore --no-resolve --offline"
    ));
    assert!(script.contains("--sbom /out/osv-manifest-input.cdx.json"));
    // The v1 bare invocation must not survive anywhere.
    assert!(!script.contains("osv-scanner --format json"));
}

// --- ci (zizmor) -----------------------------------------------------------

fn zizmor_finding(rule: &str, severity: &str, row: u64) -> Value {
    json!({
        "ident": rule,
        "desc": "d",
        "url": "https://docs.zizmor.sh/audits/",
        "determinations": {"confidence": "High", "severity": severity,
                           "persona": "Regular"},
        "locations": [{
            "symbolic": {
                "key": {"Local": {"verbatim_path": "/target/.github/workflows/ci.yml"}},
                "annotation": "a", "kind": "Primary",
            },
            "concrete": {
                "location": {"start_point": {"row": row, "column": 8}},
                "feature": "uses: actions/checkout@v4",
            },
        }],
        "ignored": false,
    })
}

#[test]
fn ci_run_normalizes_zizmor_findings() {
    let r = scenario(
        "ci",
        &[
            ("zizmor.exit", "14".into()),
            ("zizmor-workflows.txt", "2\n".into()),
            (
                "zizmor.json",
                json!([
                    zizmor_finding("unpinned-uses", "High", 6),
                    zizmor_finding("artipacked", "Medium", 6),
                ])
                .to_string(),
            ),
        ],
        "ci",
    );
    assert_eq!(r["status"], "complete");
    let tool = &r["tools"]["zizmor"];
    assert_eq!(tool["status"], "findings");
    assert_eq!(tool["artifacts"], 2);
    let first = &tool["findings"][0];
    assert_eq!(first["rule"], "unpinned-uses");
    assert_eq!(first["severity"], "high");
    assert_eq!(first["confidence"], "high");
    assert_eq!(first["file"], ".github/workflows/ci.yml");
    assert_eq!(first["line"], 7); // zizmor rows are 0-based
    assert_eq!(r["summary"]["total_findings"], 2);
}

#[test]
fn ci_target_without_workflows_is_not_applicable() {
    let r = scenario(
        "cina",
        &[
            ("zizmor.exit", "0".into()),
            ("zizmor-workflows.txt", "0\n".into()),
            ("zizmor.json", "[]".into()),
        ],
        "ci",
    );
    let tool = &r["tools"]["zizmor"];
    assert_eq!(tool["status"], "not_applicable");
    assert!(tool["detail"]
        .as_str()
        .unwrap()
        .contains("no GitHub Actions workflow files"));
    assert_eq!(r["status"], "complete");
}

#[test]
fn ci_profile_is_zizmor_only_and_stays_out_of_full() {
    assert_eq!(h::profile_tools("ci"), vec!["zizmor"]);
    assert!(!h::profile_tools("full").contains(&"zizmor"));
    let script = h::build_scan_script("ci");
    assert!(script.contains("zizmor --format json --no-online-audits"));
    assert!(script.contains("zizmor-workflows.txt"));
    assert!(script.contains("zizmor --version"));
}

// --- sca-manifest (manifest fallback) -------------------------------------

fn osv_finding_json(name: &str, version: &str, ecosystem: &str, id: &str) -> String {
    json!({"results": [{"source": {"path": "/out/osv-manifest-input.cdx.json",
                                   "type": "sbom"},
                        "packages": [{
                            "package": {"name": name, "version": version,
                                        "ecosystem": ecosystem},
                            "vulnerabilities": [{
                                "id": id, "summary": "s",
                                "severity": [{"type": "CVSS_V3",
                                              "score": "CVSS:3.1/AV:N"}],
                            }],
                        }]}]})
    .to_string()
}

#[test]
fn manifest_fallback_detects_exact_pin_and_reports_the_rest() {
    let target = temp_dir("mf-target");
    write_tree(
        &target,
        &[(
            "Cargo.toml",
            "[dependencies]\nregex = \"=1.5.4\"\nserde = \"1\"\n",
        )],
    );
    let out = temp_dir("mf-out");
    let inv = h::prepare_manifest_scan(&target, &out);
    assert_eq!(h::exact_pins(&inv).len(), 1);
    let input = std::fs::read_to_string(out.join("osv-manifest-input.cdx.json")).unwrap();
    assert!(input.contains("pkg:cargo/regex@1.5.4"));
    // Fabricate the scanner's verdict on that input.
    std::fs::write(out.join("osv-manifest.exit"), "1").unwrap();
    std::fs::write(
        out.join("osv-manifest.json"),
        osv_finding_json("regex", "1.5.4", "crates.io", "RUSTSEC-2022-0013"),
    )
    .unwrap();
    std::fs::write(out.join("gitleaks.exit"), "0").unwrap();
    std::fs::write(out.join("osv.exit"), "0").unwrap();
    std::fs::write(out.join("osv.json"), json!({"results": []}).to_string()).unwrap();
    let r = h::normalize(
        &out,
        target.to_str().unwrap(),
        "repo",
        Some(0),
        "",
        false,
        None,
    );
    let tool = &r["tools"]["sca-manifest"];
    assert_eq!(tool["status"], "findings");
    assert_eq!(tool["artifacts"], 1);
    assert_eq!(tool["findings"][0]["id"], "RUSTSEC-2022-0013");
    assert_eq!(tool["findings"][0]["package"], "regex");
    // Coverage tells the other half of the story: serde was seen
    // but could not be checked.
    let rust = &r["coverage"]["crates.io"];
    assert_eq!(rust["status"], "partial");
    assert_eq!(rust["unresolved"][0]["name"], "serde");
    assert_eq!(r["status"], "partial");
}

#[test]
fn manifest_fallback_without_manifests_is_not_applicable() {
    let target = temp_dir("mf-target-none");
    write_tree(&target, &[("README.md", "hi\n")]);
    let out = temp_dir("mf-out-none");
    h::prepare_manifest_scan(&target, &out);
    // No exact pins -> no scanner input is staged.
    assert!(!out.join("osv-manifest-input.cdx.json").exists());
    std::fs::write(out.join("osv-manifest.exit"), "0").unwrap();
    std::fs::write(out.join("osv-manifest.json"), json!({"results": []}).to_string())
        .unwrap();
    std::fs::write(out.join("gitleaks.exit"), "0").unwrap();
    std::fs::write(out.join("osv.exit"), "0").unwrap();
    std::fs::write(out.join("osv.json"), json!({"results": []}).to_string()).unwrap();
    let r = h::normalize(
        &out,
        target.to_str().unwrap(),
        "repo",
        Some(0),
        "",
        false,
        None,
    );
    let tool = &r["tools"]["sca-manifest"];
    assert_eq!(tool["status"], "not_applicable");
    assert!(tool["detail"]
        .as_str()
        .unwrap()
        .contains("no Cargo or Gradle manifests"));
}

#[test]
fn manifest_fallback_without_exact_pins_is_not_applicable() {
    let target = temp_dir("mf-target-nopins");
    write_tree(&target, &[("Cargo.toml", "[dependencies]\nserde = \"1\"\n")]);
    let out = temp_dir("mf-out-nopins");
    h::prepare_manifest_scan(&target, &out);
    assert!(!out.join("osv-manifest-input.cdx.json").exists());
    std::fs::write(out.join("osv-manifest.exit"), "0").unwrap();
    std::fs::write(out.join("osv-manifest.json"), json!({"results": []}).to_string())
        .unwrap();
    std::fs::write(out.join("gitleaks.exit"), "0").unwrap();
    std::fs::write(out.join("osv.exit"), "0").unwrap();
    std::fs::write(out.join("osv.json"), json!({"results": []}).to_string()).unwrap();
    let r = h::normalize(
        &out,
        target.to_str().unwrap(),
        "repo",
        Some(0),
        "",
        false,
        None,
    );
    let tool = &r["tools"]["sca-manifest"];
    assert_eq!(tool["status"], "not_applicable");
    assert!(tool["detail"]
        .as_str()
        .unwrap()
        .contains("no exact-pinned dependencies"));
    // ...and coverage still records serde as not covered.
    assert_eq!(r["coverage"]["crates.io"]["status"], "not_covered");
    assert_eq!(r["status"], "partial");
}

#[test]
fn manifest_control_fixture_yields_the_planted_pins() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../examples/manifest-control");
    let inv = h::inventory_target(&fixture);
    let pins = h::exact_pins(&inv);
    assert_eq!(
        pins,
        vec![
            ("Maven".into(), "com.google.guava:guava".into(), "31.1-jre".into()),
            (
                "Maven".into(),
                "org.apache.logging.log4j:log4j-core".into(),
                "2.14.1".into()
            ),
            ("crates.io".into(), "regex".into(), "1.5.4".into()),
        ]
    );
    let deps = inv["deps"].as_array().unwrap();
    let unresolved_names: Vec<&str> = deps
        .iter()
        .filter(|d| d["exact"].is_null())
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(unresolved_names.len(), 5);
    assert!(unresolved_names.contains(&"serde"));
    assert!(unresolved_names.contains(&"helper"));
    assert!(unresolved_names
        .iter()
        .any(|n| n.contains("spring-boot-dependencies")));
    assert!(unresolved_names
        .iter()
        .any(|n| n.contains("spring-boot-starter-web")));
    assert!(unresolved_names.iter().any(|n| n.contains("dynlib")));
}

// --- coverage ------------------------------------------------------------

fn write_tree(root: &Path, files: &[(&str, &str)]) {
    for (rel, content) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
}

fn normalize_on_target(tag: &str, target: &Path, out_files: &[(&str, String)]) -> Value {
    let out = temp_dir(tag);
    for (name, content) in out_files {
        std::fs::write(out.join(name), content).unwrap();
    }
    // Mirror a real run: the manifest fallback was prepared
    // (inventory staged) and produced an empty result.
    std::fs::write(out.join("osv-manifest.exit"), "0").unwrap();
    std::fs::write(
        out.join("osv-manifest.json"),
        json!({"results": []}).to_string(),
    )
    .unwrap();
    std::fs::write(
        out.join("manifest-inventory.json"),
        serde_json::to_string(&h::inventory_target(target)).unwrap(),
    )
    .unwrap();
    h::normalize(
        &out,
        target.to_str().unwrap(),
        "repo",
        Some(0),
        "",
        false,
        None,
    )
}

fn clean_osv_files() -> Vec<(&'static str, String)> {
    vec![
        ("gitleaks.exit", "0".into()),
        ("osv.exit", "0".into()),
        ("osv.json", json!({"results": []}).to_string()),
    ]
}

#[test]
fn coverage_marks_lockfile_ecosystem_scanned() {
    let target = temp_dir("cov-target-lock");
    write_tree(
        &target,
        &[
            ("Cargo.lock", "# lock\n"),
            ("Cargo.toml", "[dependencies]\nregex = \"1\"\n"),
            ("extension/package-lock.json", "{}"),
        ],
    );
    let files = clean_osv_files();
    let r = normalize_on_target("cov-lock", &target, &files);
    assert_eq!(r["coverage"]["crates.io"]["status"], "scanned");
    assert_eq!(r["coverage"]["npm"]["status"], "scanned");
    // A lockfile governs: the run may still call itself complete.
    assert_eq!(r["status"], "complete");
}

#[test]
fn coverage_gap_downgrades_complete_to_partial() {
    // The local-pass shape: an npm lockfile exists, Rust and Gradle
    // manifests exist, but neither has a lockfile. Before coverage
    // existed this run reported complete; the Rust/Gradle silence
    // must now surface.
    let target = temp_dir("cov-target-gap");
    write_tree(
        &target,
        &[
            ("Cargo.toml", "[dependencies]\nserde = \"1\"\n"),
            ("extension/package-lock.json", "{}"),
            (
                "android/build.gradle.kts",
                "dependencies {\n    implementation(\"com.example:lib:1.+\")\n}\n",
            ),
        ],
    );
    let files = clean_osv_files();
    let r = normalize_on_target("cov-gap", &target, &files);
    assert_eq!(r["coverage"]["npm"]["status"], "scanned");
    let rust = &r["coverage"]["crates.io"];
    assert_eq!(rust["status"], "not_covered");
    let unresolved = rust["unresolved"].as_array().unwrap();
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved[0]["name"], "serde");
    assert!(unresolved[0]["reason"]
        .as_str()
        .unwrap()
        .contains("caret"));
    let maven = &r["coverage"]["Maven"];
    assert_eq!(maven["status"], "not_covered");
    assert_eq!(maven["unresolved"][0]["name"], "com.example:lib");
    assert!(maven["unresolved"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("dynamic"));
    // Every check passed, yet the run is only partial.
    assert_eq!(status(&r, "osv-scanner"), "passed");
    assert_eq!(r["status"], "partial");
}

#[test]
fn coverage_exact_pins_make_partial_not_not_covered() {
    let target = temp_dir("cov-target-pins");
    write_tree(
        &target,
        &[("Cargo.toml", "[dependencies]\nregex = \"=1.5.4\"\nserde = \"1\"\n")],
    );
    let files = clean_osv_files();
    let r = normalize_on_target("cov-pins", &target, &files);
    let rust = &r["coverage"]["crates.io"];
    assert_eq!(rust["status"], "partial");
    assert_eq!(rust["unresolved"].as_array().unwrap().len(), 1);
    assert_eq!(rust["unresolved"][0]["name"], "serde");
    assert_eq!(r["status"], "partial");
}

#[test]
fn inventory_parses_cargo_and_gradle_manifests() {
    let target = temp_dir("cov-inventory");
    write_tree(
        &target,
        &[
            (
                "Cargo.toml",
                "[workspace]\n[workspace.dependencies]\nanyhow = \"1\"\n",
            ),
            (
                "crates/a/Cargo.toml",
                "[dependencies]\nregex = \"=1.5.4\"\nanyhow = { workspace = true }\n\
                 helper = { path = \"../helper\" }\nserde = { version = \"1\", features = [\"derive\"] }\n",
            ),
            (
                "gradle/libs.versions.toml",
                "[versions]\nguava = \"31.1-jre\"\n\
                 [libraries]\nguava = { group = \"com.google.guava\", name = \"guava\", version.ref = \"guava\" }\n",
            ),
            (
                "app/build.gradle.kts",
                "dependencies {\n\
                 implementation(\"org.apache.logging.log4j:log4j-core:2.14.1\")\n\
                 implementation(platform(\"org.springframework.boot:spring-boot-dependencies:3.3.0\"))\n\
                 implementation(\"org.springframework.boot:spring-boot-starter-web\")\n\
                 implementation(libs.guava)\n}\n",
            ),
        ],
    );
    let inv = h::inventory_target(&target);
    let pins: Vec<(String, String, String)> = h::exact_pins(&inv);
    assert!(pins.contains(&(
        "crates.io".into(),
        "regex".into(),
        "1.5.4".into()
    )));
    assert!(pins.contains(&(
        "Maven".into(),
        "org.apache.logging.log4j:log4j-core".into(),
        "2.14.1".into()
    )));
    assert!(pins.contains(&(
        "Maven".into(),
        "com.google.guava:guava".into(),
        "31.1-jre".into()
    )));
    let deps = inv["deps"].as_array().unwrap();
    let unresolved: Vec<(&str, &str)> = deps
        .iter()
        .filter(|d| d["exact"].is_null())
        .map(|d| (d["name"].as_str().unwrap(), d["reason"].as_str().unwrap()))
        .collect();
    // anyhow inherits the workspace's caret range; helper is a path
    // dep; serde's "1" is a range; the BOM and the versionless
    // starter are unresolvable from the build file alone.
    assert!(unresolved.iter().any(|(n, r)| *n == "anyhow" && r.contains("caret")));
    assert!(unresolved.iter().any(|(n, r)| *n == "helper" && r.contains("path")));
    assert!(unresolved.iter().any(|(n, r)| *n == "serde" && r.contains("caret")));
    assert!(unresolved
        .iter()
        .any(|(n, r)| n.contains("spring-boot-dependencies") && r.contains("BOM")));
    assert!(unresolved
        .iter()
        .any(|(n, r)| n.contains("spring-boot-starter-web") && r.contains("no version")));
    // The generated SBOM carries exactly the exact pins, as purls.
    let sbom = h::manifest_sbom(&inv);
    let purls: Vec<&str> = sbom["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["purl"].as_str().unwrap())
        .collect();
    assert_eq!(purls.len(), 3);
    assert!(purls.contains(&"pkg:cargo/regex@1.5.4"));
    assert!(purls.contains(&"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"));
    assert!(purls.contains(&"pkg:maven/com.google.guava/guava@31.1-jre"));
}

// ---------------------------------------------------------------------------
// Fix mode (Phase 1): planning, the requirements.txt editor, and
// the end-to-end flow. The re-scan cannot run here (no scanner
// image in the test environment), so the honest end state is
// applied_unverified — never "fixed".
// ---------------------------------------------------------------------------

#[test]
fn fix_version_compare_orders_dotted_versions() {
    use std::cmp::Ordering::*;
    assert_eq!(h::compare_versions("2.11.3", "2.10"), Greater);
    assert_eq!(h::compare_versions("2.10.1", "2.10"), Greater);
    assert_eq!(h::compare_versions("2.10", "2.10.0"), Equal);
    assert_eq!(h::compare_versions("1.9", "1.10"), Less);
    assert_eq!(h::compare_versions("3.0", "3.0"), Equal);
}

#[test]
fn fix_plan_groups_by_package_and_marks_statuses() {
    let report = json!({"profile": "sbom", "tools": {"grype": {"status": "findings", "findings": [
        {"id": "CVE-1", "package": "jinja2", "version": "2.10", "ecosystem": "python", "fix_versions": ["2.10.1"]},
        {"id": "CVE-2", "package": "jinja2", "version": "2.10", "ecosystem": "python", "fix_versions": ["2.11.3"]},
        {"id": "CVE-3", "package": "leftpad", "version": "1.0", "ecosystem": "npm", "fix_versions": ["1.1.0"]},
        {"id": "CVE-4", "package": "oldpkg", "version": "0.9", "ecosystem": "python", "fix_versions": []},
        {"id": "CVE-5", "package": "nofixdata", "version": "1.0", "ecosystem": "python"}
    ]}}});
    let actions = h::plan_fixes(&report);
    assert_eq!(actions.len(), 4, "findings without fix_versions are not actions");
    let by_id = |id: &str| actions.iter().find(|a| a.vuln_id == id).unwrap();
    assert_eq!(by_id("CVE-1").status, "planned");
    assert_eq!(by_id("CVE-1").to_version.as_deref(), Some("2.10.1"));
    assert_eq!(by_id("CVE-3").status, "unsupported");
    assert_eq!(by_id("CVE-4").status, "no_fix_available");
    assert_eq!(
        h::fix_target_version(&actions, "jinja2", "python").as_deref(),
        Some("2.11.3"),
        "the package must reach the highest required fix"
    );
}

#[test]
fn fix_edit_requirements_rewrites_only_the_pin() {
    let dir = temp_dir("fix-edit");
    std::fs::write(
        dir.join("requirements.txt"),
        "# a comment\njinja2==2.10\nflask>=1.0\nsix==1.16.0 ; python_version >= \"3.0\"\n",
    )
    .unwrap();
    let detail = h::edit_requirements_txt(&dir, "Jinja2", "2.11.3").unwrap();
    assert!(detail.contains("2.10 -> 2.11.3"), "{detail}");
    h::edit_requirements_txt(&dir, "six", "1.17.0").unwrap();
    let text = std::fs::read_to_string(dir.join("requirements.txt")).unwrap();
    assert!(text.contains("jinja2==2.11.3"), "{text}");
    assert!(text.contains("flask>=1.0"), "other lines untouched: {text}");
    assert!(
        text.contains("six==1.17.0 ; python_version"),
        "environment marker preserved: {text}"
    );
    assert!(
        h::edit_requirements_txt(&dir, "flask", "2.0").is_err(),
        "a non-exact pin is not silently rewritten"
    );
    assert!(h::edit_requirements_txt(&dir, "missing", "1.0").is_err());
}

#[test]
fn fix_run_end_to_end_marks_unverified_without_scanner() {
    let target = temp_dir("fix-e2e-target");
    std::fs::write(target.join("requirements.txt"), "jinja2==2.10\n").unwrap();
    let report_path = target.join("report.json");
    std::fs::write(
        &report_path,
        json!({"profile": "sbom", "tools": {"grype": {"status": "findings", "findings": [
            {"id": "CVE-2", "package": "jinja2", "version": "2.10", "ecosystem": "python", "fix_versions": ["2.11.3"]}
        ]}}})
        .to_string(),
    )
    .unwrap();
    let out = temp_dir("fix-e2e-out");
    let outcome = h::run_fix(&target, &report_path, &out);
    assert_eq!(outcome.exit_code, 0);
    let doc = &outcome.report;
    assert_eq!(doc["kind"], "secute-fix-report");
    let action = &doc["actions"][0];
    assert_eq!(action["package"], "jinja2");
    assert_eq!(action["to_version"], "2.11.3");
    assert_eq!(
        action["status"], "applied_unverified",
        "without a re-scan, fixed must not be claimed"
    );
    let patch = std::fs::read_to_string(out.join("patch.diff")).unwrap();
    assert!(patch.contains("+jinja2==2.11.3"), "{patch}");
    assert!(patch.contains("-jinja2==2.10"), "{patch}");
    let original = std::fs::read_to_string(target.join("requirements.txt")).unwrap();
    assert_eq!(original, "jinja2==2.10\n", "the original target is never modified");
    let patched =
        std::fs::read_to_string(out.join("patched/requirements.txt")).unwrap();
    assert_eq!(patched, "jinja2==2.11.3\n");
    assert!(out.join("fix-report.json").exists());
}

// ---------------------------------------------------------------------------
// Code fix mode: proposal guards, verdicts, and the end-to-end
// flow (docs/plan-code-fix.md). Without the scanner image the
// honest end state is applied_unverified, never pattern_resolved.
// ---------------------------------------------------------------------------

const GOOD_DIFF: &str = "--- a/vuln.php\n+++ b/vuln.php\n@@ -1,3 +1,3 @@\n <?php\n-$html = '<pre>Hello ' . $_GET['name'] . '</pre>';\n+$html = '<pre>Hello ' . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . '</pre>';\n echo $html;\n";

#[test]
fn code_fix_guards_reject_cheats_and_accept_honest_diff() {
    assert!(h::check_proposal_guards(GOOD_DIFF, "vuln.php", 2).is_ok());
    // suppression comment
    let cheat = GOOD_DIFF.replace(
        "htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8')",
        "$_GET['name'] // nosemgrep",
    );
    assert!(h::check_proposal_guards(&cheat, "vuln.php", 2).is_err());
    // another file
    let other = GOOD_DIFF.replace("vuln.php", "other.php");
    assert!(h::check_proposal_guards(&other, "vuln.php", 2).is_err());
    // deletion only
    let del = "--- a/vuln.php\n+++ b/vuln.php\n@@ -1,3 +1,2 @@\n <?php\n-$html = '<pre>Hello ' . $_GET['name'] . '</pre>';\n echo $html;\n";
    assert!(h::check_proposal_guards(del, "vuln.php", 2).is_err());
    // hunk far from the finding
    let far = "--- a/vuln.php\n+++ b/vuln.php\n@@ -90,3 +90,3 @@\n <?php\n-$x = $_GET['a'];\n+$x = htmlspecialchars($_GET['a']);\n echo $x;\n";
    assert!(h::check_proposal_guards(far, "vuln.php", 2).is_err());
    // not a diff at all
    assert!(h::check_proposal_guards("just prose", "vuln.php", 2).is_err());
}

#[test]
fn code_fix_verdicts_from_counts() {
    let report_with = |n: u64| {
        let findings: Vec<Value> = (0..n)
            .map(|_| json!({"rule": "r1", "file": "vuln.php", "line": 2}))
            .collect();
        json!({"tools": {"opengrep": {"status": "findings", "findings": findings}}})
    };
    let mk = |status: &str| h::FixAction {
        kind: "code".into(),
        file: "vuln.php".into(),
        line: 2,
        tool: "opengrep".into(),
        vuln_id: "r1".into(),
        package: "vuln.php".into(),
        ecosystem: String::new(),
        from_version: String::new(),
        to_version: None,
        status: status.into(),
        detail: String::new(),
    };
    // gone -> pattern_resolved
    let mut a = vec![mk("applied")];
    h::apply_code_verdicts(&mut a, &report_with(1), &report_with(0));
    assert_eq!(a[0].status, "pattern_resolved");
    // still there -> still_present
    let mut a = vec![mk("applied")];
    h::apply_code_verdicts(&mut a, &report_with(1), &report_with(1));
    assert_eq!(a[0].status, "still_present");
    // growth anywhere -> regressed
    let mut a = vec![mk("applied")];
    h::apply_code_verdicts(&mut a, &report_with(1), &report_with(2));
    assert_eq!(a[0].status, "regressed");
}

#[test]
fn code_fix_run_end_to_end_marks_unverified_without_scanner() {
    let target = temp_dir("codefix-target");
    std::fs::write(
        target.join("vuln.php"),
        "<?php\n$html = '<pre>Hello ' . $_GET['name'] . '</pre>';\necho $html;\n",
    )
    .unwrap();
    let report_path = target.join("report.json");
    std::fs::write(
        &report_path,
        json!({"profile": "sast", "tools": {"opengrep": {"status": "findings", "findings": [
            {"rule": "secute.php.security.xss.tainted-output", "file": "vuln.php", "line": 2, "severity": "high", "message": "tainted output"}
        ]}}})
        .to_string(),
    )
    .unwrap();
    let props = temp_dir("codefix-proposals");
    std::fs::write(props.join("fix.diff"), GOOD_DIFF).unwrap();
    std::fs::write(
        props.join("proposals.json"),
        json!({"proposals": [
            {"rule": "secute.php.security.xss.tainted-output", "file": "vuln.php", "line": 2, "diff": "fix.diff"}
        ]})
        .to_string(),
    )
    .unwrap();
    let out = temp_dir("codefix-out");
    let outcome = h::run_fix_code(&target, &report_path, &out, &props);
    assert_eq!(outcome.exit_code, 0);
    let doc = &outcome.report;
    assert_eq!(doc["mode"], "code");
    let action = &doc["actions"][0];
    assert_eq!(action["kind"], "code");
    assert_eq!(
        action["status"], "applied_unverified",
        "without a re-scan, pattern_resolved must not be claimed"
    );
    let patched = std::fs::read_to_string(out.join("patched/vuln.php")).unwrap();
    assert!(patched.contains("htmlspecialchars"), "{patched}");
    let original = std::fs::read_to_string(target.join("vuln.php")).unwrap();
    assert!(!original.contains("htmlspecialchars"), "original untouched");
    let patch = std::fs::read_to_string(out.join("patch.diff")).unwrap();
    assert!(patch.contains("htmlspecialchars"), "{patch}");
}

// ---------------------------------------------------------------------------
// Triage mode: deterministic usage search, verdict combination,
// and the end-to-end flow (docs/plan-triage.md).
// ---------------------------------------------------------------------------

#[test]
fn triage_import_names_cover_renames_and_plain_packages() {
    assert_eq!(h::import_names_for("PyPI", "PyYAML"), vec!["yaml"]);
    assert_eq!(h::import_names_for("python", "scikit-learn"), vec!["sklearn"]);
    assert_eq!(h::import_names_for("PyPI", "Pillow"), vec!["PIL"]);
    assert_eq!(h::import_names_for("PyPI", "jinja2"), vec!["jinja2"]);
    assert_eq!(h::import_names_for("npm", "lodash"), vec!["lodash"]);
    assert!(h::import_names_for("maven", "log4j").is_empty());
}

#[test]
fn triage_usage_search_finds_imports_and_skips_vendored_code() {
    let target = temp_dir("triage-target");
    std::fs::write(
        target.join("app.py"),
        "from jinja2 import Template\nimport os\n",
    )
    .unwrap();
    std::fs::create_dir_all(target.join("lib")).unwrap();
    std::fs::write(target.join("lib/util.py"), "import yaml\n").unwrap();
    std::fs::create_dir_all(target.join("node_modules/dep")).unwrap();
    std::fs::write(target.join("node_modules/dep/x.py"), "import jinja2\n").unwrap();
    std::fs::write(target.join("requirements.txt"), "pyyaml==5.3.1\n").unwrap();

    let (ev, searched) = h::search_package_usage(&target, "PyPI", "jinja2");
    assert_eq!(searched, 2, "only first-party .py files are searched");
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].file, "app.py");
    assert_eq!(ev[0].line, 1);

    let (ev, _) = h::search_package_usage(&target, "PyPI", "pyyaml");
    assert_eq!(ev.len(), 1, "PyYAML is found under its import name yaml");
    assert_eq!(ev[0].file, "lib/util.py");

    let (ev, _) = h::search_package_usage(&target, "PyPI", "requests");
    assert!(ev.is_empty());

    std::fs::create_dir_all(target.join("web")).unwrap();
    std::fs::write(
        target.join("web/app.ts"),
        "import merge from 'lodash/merge';\n",
    )
    .unwrap();
    let (ev, _) = h::search_package_usage(&target, "npm", "lodash");
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].file, "web/app.ts");
}

#[test]
fn triage_llm_verdict_rebuttal_wins_on_disagreement() {
    assert_eq!(h::triage_llm_verdict("reachable", None), "llm_reachable");
    assert_eq!(h::triage_llm_verdict("uncertain", None), "llm_uncertain");
    assert_eq!(
        h::triage_llm_verdict("not_reachable", None),
        "llm_not_reachable"
    );
    assert_eq!(
        h::triage_llm_verdict("not_reachable", Some("not_reachable")),
        "llm_not_reachable"
    );
    assert_eq!(
        h::triage_llm_verdict("not_reachable", Some("reachable")),
        "llm_reachable"
    );
    assert_eq!(
        h::triage_llm_verdict("not_reachable", Some("uncertain")),
        "llm_uncertain"
    );
}

#[test]
fn triage_run_orders_findings_and_leaves_the_report_untouched() {
    let target = temp_dir("triage-run-target");
    std::fs::write(target.join("app.py"), "from jinja2 import Template\n").unwrap();
    let report_path = target.join("report.json");
    let report_text = json!({"profile": "sbom", "tools": {
        "grype": {"status": "findings", "findings": [
            {"id": "CVE-2019-10906", "package": "jinja2", "version": "2.10", "ecosystem": "python", "severity": "high"},
            {"id": "CVE-2020-1747", "package": "pyyaml", "version": "5.3.1", "ecosystem": "python", "severity": "critical"}
        ]},
        "opengrep": {"status": "findings", "findings": [
            {"rule": "some.rule", "file": "app.py", "line": 1, "severity": "low"}
        ]}
    }})
    .to_string();
    std::fs::write(&report_path, &report_text).unwrap();
    let out = temp_dir("triage-run-out");
    let outcome = h::run_triage(&target, &report_path, &out, false, 20);
    assert_eq!(outcome.exit_code, 0);
    let doc = &outcome.report;
    assert_eq!(doc["kind"], "secute-triage-report");
    assert_eq!(doc["summary"]["used_directly"], 1);
    assert_eq!(doc["summary"]["no_direct_use_found"], 1);
    assert_eq!(doc["summary"]["not_applicable"], 1);
    assert_eq!(doc["summary"]["llm"], "not_requested");
    let entries = doc["entries"].as_array().unwrap();
    assert_eq!(entries[0]["package"], "jinja2", "direct use outranks severity");
    assert_eq!(entries[0]["verdict"], "used_directly");
    assert_eq!(entries[0]["evidence"][0]["file"], "app.py");
    let pyyaml = entries
        .iter()
        .find(|e| e["package"] == "pyyaml")
        .expect("pyyaml entry");
    assert_eq!(pyyaml["verdict"], "no_direct_use_found");
    assert_eq!(
        pyyaml["priority"].as_u64().unwrap(),
        3,
        "not_applicable (rank 4) sorts before no_direct_use_found (rank 5)"
    );
    assert!(out.join("triage-report.json").exists());
    let after = std::fs::read_to_string(&report_path).unwrap();
    assert_eq!(after, report_text, "the source report is never modified");
}
