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
        ],
        "repo",
    );
    assert_eq!(r["status"], "complete");
    assert_eq!(status(&r, "gitleaks"), "passed");
    assert_eq!(status(&r, "osv-scanner"), "passed");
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
fn unexpected_exit_code_is_error_even_with_parseable_output() {
    let r = scenario(
        "badexit",
        &[
            ("gitleaks.exit", "0".into()),
            ("osv.exit", "127".into()),
            ("osv.json", json!({"results": []}).to_string()),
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
    assert!(!h::build_scan_script("repo").contains("trivy"));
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
