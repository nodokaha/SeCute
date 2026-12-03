"""Harness tests: per-check statuses, report integrity, provenance.

These feed the harness fabricated tool outputs (exit-code files and
JSON) instead of running real containers, and assert that a failed or
incomplete check is never normalized into a clean result.
"""
import hashlib
import json
import os
import subprocess

import seccheck


def scenario(tmp_path, files, profile, timed_out=False):
    out = str(tmp_path)
    for name, content in files.items():
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            f.write(content)
    return seccheck.normalize(out, "/target", profile, 0, "",
                              timed_out=timed_out)


def test_clean_run_is_complete(tmp_path):
    r = scenario(tmp_path, {
        "gitleaks.exit": "0",
        "osv.exit": "0",
        "osv.json": json.dumps({"results": []}),
    }, "repo")
    assert r["status"] == "complete"
    assert r["tools"]["gitleaks"]["status"] == "passed"
    assert r["tools"]["osv-scanner"]["status"] == "passed"
    assert r["summary"]["total_findings"] == 0


def test_findings_and_failure_make_partial_and_never_leak_secrets(tmp_path):
    r = scenario(tmp_path, {
        "gitleaks.exit": "1",
        "gitleaks.json": json.dumps([{
            "RuleID": "generic-api-key", "Description": "d",
            "File": "a.py", "StartLine": 3,
            "Secret": "MUST-NOT-LEAK",
        }]),
        "osv.exit": "1",  # osv produced no output at all: an error
    }, "repo")
    assert r["status"] == "partial"
    assert r["tools"]["gitleaks"]["status"] == "findings"
    assert "MUST-NOT-LEAK" not in json.dumps(r)
    assert r["tools"]["osv-scanner"]["status"] == "error"


def test_broken_json_is_invalid_not_zero_findings(tmp_path):
    r = scenario(tmp_path, {
        "gitleaks.exit": "0",
        "osv.exit": "0",
        "osv.json": "{not json",
    }, "repo")
    assert r["tools"]["osv-scanner"]["status"] == "invalid"
    assert r["status"] == "partial"


def test_container_timeout_marks_tools_timeout(tmp_path):
    r = scenario(tmp_path, {}, "repo", timed_out=True)
    assert r["status"] == "failed"
    assert all(t["status"] == "timeout" for t in r["tools"].values())


def test_unexpected_exit_code_is_error_even_with_parseable_output(tmp_path):
    r = scenario(tmp_path, {
        "gitleaks.exit": "0",
        "osv.exit": "127",
        "osv.json": json.dumps({"results": []}),
    }, "repo")
    assert r["tools"]["osv-scanner"]["status"] == "error"


def _sbom_files():
    sbom = {"bomFormat": "CycloneDX",
            "components": [{"name": "a"}, {"name": "b"}]}
    grype = {"matches": [{
        "vulnerability": {
            "id": "GHSA-x", "description": "d", "severity": "High",
            "cvss": [{"metrics": {"baseScore": 7.5}}],
            "fix": {"versions": ["2.0"]},
        },
        "artifact": {"name": "pkg", "version": "1.0", "type": "python"},
        "relatedVulnerabilities": [
            {"id": "CVE-2026-0001", "description": "cve d"}],
    }]}
    return sbom, grype


def test_sbom_run_complete_and_cve_preferred(tmp_path):
    sbom, grype = _sbom_files()
    r = scenario(tmp_path, {
        "syft.exit": "0", "sbom.cdx.json": json.dumps(sbom),
        "grype.exit": "0", "grype.json": json.dumps(grype),
    }, "sbom")
    assert r["status"] == "complete"
    assert r["tools"]["syft"]["artifacts"] == 2
    finding = r["tools"]["grype"]["findings"][0]
    assert r["tools"]["grype"]["status"] == "findings"
    assert finding["id"] == "CVE-2026-0001"
    assert finding["status"] == "fix_available"


def test_sbom_syft_failure_is_a_knock_on_error_for_grype(tmp_path):
    r = scenario(tmp_path, {"syft.exit": "2", "grype.exit": "1"}, "sbom")
    assert r["tools"]["syft"]["status"] == "error"
    assert r["tools"]["grype"]["status"] == "error"
    assert "syft" in r["tools"]["grype"]["detail"]
    assert r["status"] == "failed"


# --- provenance --------------------------------------------------------

def test_scan_script_records_tool_versions(tmp_path):
    script = seccheck.build_scan_script("sbom")
    assert "syft version" in script and "grype version" in script
    assert "versions.txt" in script
    assert "grype-db.json" in script
    repo_script = seccheck.build_scan_script("repo")
    assert "gitleaks version" in repo_script
    assert "grype-db.json" not in repo_script


def test_tool_versions_parsed_from_banners(tmp_path):
    with open(tmp_path / "versions.txt", "w", encoding="utf-8") as f:
        f.write("== syft\nApplication:   syft\nVersion:       1.57.1\n")
        f.write("== grype\nApplication:   grype\nVersion:       0.121.3\n"
                "Supported DB Schema: 6\n")
    v = seccheck.read_tool_versions(str(tmp_path), "sbom")
    assert v["syft"]["version"] == "1.57.1"
    assert v["grype"]["version"] == "0.121.3"
    assert "Supported DB Schema" in v["grype"]["raw"]
    assert seccheck.read_tool_versions("/nonexistent", "sbom") == {}


def test_grype_db_info_parsed(tmp_path):
    with open(tmp_path / "grype-db.json", "w", encoding="utf-8") as f:
        json.dump({"built": "2026-11-10T00:00:00Z", "schemaVersion": 6}, f)
    assert seccheck.read_grype_db_info(str(tmp_path)) == {
        "built": "2026-11-10T00:00:00Z", "schema_version": 6}


def test_raw_output_hashes_match_content(tmp_path):
    payload = json.dumps({"results": []})
    with open(tmp_path / "osv.json", "w", encoding="utf-8") as f:
        f.write(payload)
    hashes = seccheck.raw_output_hashes(str(tmp_path), "repo")
    assert hashes["osv.json"]["sha256"] == \
        hashlib.sha256(payload.encode()).hexdigest()
    assert hashes["osv.json"]["bytes"] == len(payload)
    assert "gitleaks.json" not in hashes  # missing output is skipped


def _git(cwd, *args):
    subprocess.run(["git", "-C", cwd, *args], check=True,
                   capture_output=True, text=True)


def test_target_git_info(tmp_path):
    repo = str(tmp_path)
    subprocess.run(["git", "init", "-q", repo], check=True)
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    with open(os.path.join(repo, "a.txt"), "w") as f:
        f.write("x")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    info = seccheck.target_git_info(repo)
    assert info["commit"] == head
    assert info["dirty"] is False
    with open(os.path.join(repo, "b.txt"), "w") as f:
        f.write("y")
    assert seccheck.target_git_info(repo)["dirty"] is True


def test_target_git_info_for_non_repo(tmp_path):
    assert seccheck.target_git_info(str(tmp_path)) is None


def test_normalize_carries_schema_version_and_provenance(tmp_path):
    prov = {"harness_version": seccheck.HARNESS_VERSION,
            "tools": {"syft": {"version": "1.57.1", "raw": "..."}}}
    files = {"gitleaks.exit": "0", "osv.exit": "0",
             "osv.json": json.dumps({"results": []})}
    out = str(tmp_path)
    for name, content in files.items():
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            f.write(content)
    r = seccheck.normalize(out, "/target", "repo", 0, "",
                           provenance=prov)
    assert r["schema_version"] == seccheck.REPORT_SCHEMA_VERSION
    assert r["provenance"]["tools"]["syft"]["version"] == "1.57.1"
    r2 = seccheck.normalize(out, "/target", "repo", 0, "")
    assert "provenance" not in r2


def _opengrep_output(results, errors=None, scanned=None):
    return json.dumps({
        "version": "2.1.0",
        "results": results,
        "errors": errors or [],
        "paths": {"scanned": ["/target/src/app.py"]
                  if scanned is None else scanned},
    })


def _opengrep_result(rule, severity, line=3):
    return {
        "check_id": rule,
        "path": "/target/src/app.py",
        "start": {"line": line, "col": 1},
        "end": {"line": line, "col": 10},
        "extra": {
            "message": "m",
            "severity": severity,
            "metadata": {"category": "security", "cwe": "CWE-95"},
        },
    }


def test_sast_run_normalizes_opengrep_findings(tmp_path):
    r = scenario(tmp_path, {
        "opengrep.exit": "0",
        "opengrep.json": _opengrep_output([
            _opengrep_result("python.lang.security.audit.eval-detected",
                             "ERROR"),
            _opengrep_result("python.lang.security.audit.x", "WARNING", 9),
            _opengrep_result("python.lang.correctness.y", "INFO", 12),
        ]),
    }, "sast")
    assert r["status"] == "complete"
    tool = r["tools"]["opengrep"]
    assert tool["status"] == "findings"
    assert [f["severity"] for f in tool["findings"]] == [
        "high", "medium", "low"]
    first = tool["findings"][0]
    assert first["rule"] == "python.lang.security.audit.eval-detected"
    assert first["file"] == "src/app.py"  # /target/ prefix stripped
    assert first["line"] == 3
    assert first["cwe"] == "CWE-95"
    assert r["summary"]["total_findings"] == 3


def test_sast_clean_run_passes(tmp_path):
    r = scenario(tmp_path, {
        "opengrep.exit": "0",
        "opengrep.json": _opengrep_output([]),
    }, "sast")
    assert r["tools"]["opengrep"]["status"] == "passed"
    assert r["status"] == "complete"


def test_sast_errors_without_findings_is_error_not_passed(tmp_path):
    r = scenario(tmp_path, {
        "opengrep.exit": "0",
        "opengrep.json": _opengrep_output(
            [], errors=[{"code": 7, "level": "error",
                         "message": "rule parse failed"}]),
    }, "sast")
    tool = r["tools"]["opengrep"]
    assert tool["status"] == "error"
    assert "error(s)" in tool["detail"]
    assert r["status"] == "failed"


def test_sast_scan_script_uses_baked_rules_offline(tmp_path):
    script = seccheck.build_scan_script("sast")
    assert "opengrep scan" in script
    assert "--config python" in script
    assert "--disable-version-check" in script
    assert "RULES_VERSION" in script  # rules provenance is recorded
    assert "opengrep" not in seccheck.build_scan_script("repo")


def test_sast_scan_script_includes_secute_supplemental_rules():
    script = seccheck.build_scan_script("sast")
    assert "--config secute" in script
    # The supplemental rules' hash is recorded as provenance.
    assert "secute-rules.sha256" in script
    assert "--config secute" in seccheck.build_scan_script("full")


def test_secute_rules_provenance_is_read(tmp_path):
    digest = "a" * 64
    (tmp_path / "secute-rules.sha256").write_text(
        f"{digest}  /opt/opengrep-rules/secute/secute.yaml\n")
    assert seccheck.read_secute_rules_info(str(tmp_path)) == {
        "sha256": digest}
    assert seccheck.read_secute_rules_info(str(tmp_path / "nope")) is None


def test_secute_rules_file_ships_both_rules():
    rules_path = os.path.join(os.path.dirname(__file__), "..",
                              "harness", "rules", "secute.yaml")
    with open(rules_path, encoding="utf-8") as f:
        text = f.read()
    assert "php.security.xss.tainted-output" in text
    assert "php.security.redirect.tainted-header" in text


def _trivy_output(results=None):
    out = {"SchemaVersion": 2, "ArtifactType": "filesystem"}
    if results is not None:
        out["Results"] = results
    return json.dumps(out)


def _trivy_result(misconfigs, target="main.tf"):
    return {"Target": target, "Class": "config", "Type": "terraform",
            "Misconfigurations": misconfigs}


def _misconfig(rule, severity, line=17):
    return {"ID": rule, "Title": "t", "Description": "d",
            "Resolution": "fix it", "Severity": severity,
            "Status": "FAIL", "CauseMetadata": {"StartLine": line}}


def test_iac_run_normalizes_trivy_findings(tmp_path):
    r = scenario(tmp_path, {
        "trivy-config.exit": "0",
        "trivy-config.json": _trivy_output([
            _trivy_result([
                _misconfig("AVD-AWS-0107", "HIGH"),
                _misconfig("AVD-AWS-9999", "CRITICAL", 3),
            ]),
            _trivy_result([], target="Dockerfile"),
        ]),
    }, "iac")
    assert r["status"] == "complete"
    tool = r["tools"]["trivy-config"]
    assert tool["status"] == "findings"
    assert tool["artifacts"] == 2
    assert [f["severity"] for f in tool["findings"]] == [
        "high", "critical"]
    first = tool["findings"][0]
    assert first["rule"] == "AVD-AWS-0107"
    assert first["file"] == "main.tf"
    assert first["line"] == 17
    assert first["resolution"] == "fix it"
    assert first["config_type"] == "terraform"


def test_iac_target_without_config_files_is_not_applicable(tmp_path):
    r = scenario(tmp_path, {
        "trivy-config.exit": "0",
        "trivy-config.json": _trivy_output(None),  # no Results key at all
    }, "iac")
    tool = r["tools"]["trivy-config"]
    assert tool["status"] == "not_applicable"
    assert tool["artifacts"] == 0
    assert "no IaC/config files" in tool["detail"]
    assert r["status"] == "complete"  # N/A does not break completeness


def test_sast_target_without_matching_files_is_not_applicable(tmp_path):
    r = scenario(tmp_path, {
        "opengrep.exit": "0",
        "opengrep.json": _opengrep_output([], scanned=[]),
    }, "sast")
    tool = r["tools"]["opengrep"]
    assert tool["status"] == "not_applicable"
    assert tool["artifacts"] == 0
    assert r["status"] == "complete"


def test_sbom_empty_target_is_not_applicable_for_both_tools(tmp_path):
    r = scenario(tmp_path, {
        "syft.exit": "0",
        "sbom.cdx.json": json.dumps({"components": []}),
        "grype.exit": "0",
        "grype.json": json.dumps({"matches": []}),
    }, "sbom")
    assert r["tools"]["syft"]["status"] == "not_applicable"
    assert r["tools"]["grype"]["status"] == "not_applicable"
    assert "syft" in r["tools"]["grype"]["detail"]
    assert r["status"] == "complete"


def test_full_profile_is_the_union_and_builds_all_tools():
    union = {"gitleaks", "osv-scanner", "syft", "grype",
             "opengrep", "trivy-config"}
    assert set(seccheck.PROFILES["full"]) == union
    script = seccheck.build_scan_script("full")
    for marker in ("gitleaks", "osv-scanner", "syft", "grype",
                   "opengrep scan", "trivy config"):
        assert marker in script


def test_iac_scan_script_uses_baked_checks_offline():
    script = seccheck.build_scan_script("iac")
    assert "trivy config" in script
    assert "--skip-check-update" in script
    assert "--cache-dir /opt/trivy-cache" in script
    assert "trivy-checks.json" in script  # bundle provenance is recorded
    assert "trivy" not in seccheck.build_scan_script("repo")


def test_run_container_uses_portable_docker_flags(monkeypatch, tmp_path):
    """The production docker invocation must not name a seccomp
    profile explicitly: some Docker versions reject
    "seccomp=default" outright, which silently produced empty scans
    in CI (2026-12-02). The daemon default applies when unnamed."""
    captured = {}

    class FakeProc:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_docker(*args, **kw):
        captured["args"] = args
        return FakeProc()

    monkeypatch.setattr(seccheck, "docker", fake_docker)
    exit_code, log, timed_out = seccheck.run_container(
        str(tmp_path), str(tmp_path), "repo", "none", 60)
    assert exit_code == 0 and not timed_out
    joined = " ".join(captured["args"])
    assert "seccomp" not in joined
    assert "no-new-privileges" in joined
    assert "--cap-drop" in joined


def test_gitleaks_scans_the_working_tree_not_git_history():
    """gitleaks "detect" silently returns an empty report outside a
    git repository (and the sandbox target is a mount point, where
    git discovery stops). The scan must use "dir" mode so a plain
    directory target is actually scanned."""
    script = seccheck.build_scan_script("repo")
    assert "gitleaks dir /target" in script
    assert "gitleaks detect" not in script
