//! Phase 1 execution-history tests (docs/plan-agent-telemetry.md):
//! recording, cross-session search, purge, and the store's
//! safety boundaries (gitignore, permissions, symlink refusal,
//! no finding bodies stored).

use secute_harness::history;
use serde_json::json;
use std::path::PathBuf;

fn temp_project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "secute-history-test-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn report(tool_status: &str, detail: &str) -> serde_json::Value {
    json!({
        "schema_version": 2,
        "status": "partial",
        "summary": {"total_findings": 3, "tools_ok": 1, "tools_failed": 1},
        "tools": {
            "gitleaks": {"status": "findings", "findings": [{}, {}, {}]},
            "osv-scanner": {"status": tool_status, "findings": [], "detail": detail}
        },
        "coverage": {
            "cargo": {"status": "partial", "reason": "no lockfile",
                      "unresolved": [{"name": "regex"}]}
        }
    })
}

#[test]
fn records_and_searches_across_sessions() {
    let project = temp_project("search");
    let target = project.join("target");
    std::fs::create_dir_all(&target).unwrap();
    let report_path = project.join("report.json");
    std::fs::write(&report_path, "{}").unwrap();

    // The same tool failing the same way in two runs is the
    // motivating query: both must be findable afterwards.
    for _ in 0..2 {
        history::record_report(
            &project,
            "run",
            Some("repo"),
            &target,
            &report("error", "osv db missing"),
            &report_path,
        )
        .unwrap();
    }

    let sessions = history::sessions(&project, 10).unwrap();
    assert_eq!(sessions.len(), 2);
    assert!(sessions.iter().all(|s| s.command == "run"));
    assert!(sessions.iter().all(|s| s.findings == Some(3)));

    let errors = history::actions(&project, None, Some("error"), 10).unwrap();
    assert_eq!(errors.len(), 2);
    assert!(errors.iter().all(|e| e.tool.as_deref() == Some("osv-scanner")));

    let searched = history::actions(&project, Some("osv db"), None, 10).unwrap();
    assert_eq!(searched.len(), 2);

    let timeline = history::timeline(&project, &sessions[0].session_id[..12]).unwrap();
    let kinds: Vec<&str> = timeline.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds.first(), Some(&"session.started"));
    assert_eq!(kinds.last(), Some(&"session.ended"));
    assert!(kinds.contains(&"coverage"));

    // Finding bodies are never stored: detail carries counts only.
    let gitleaks = history::actions(&project, Some("gitleaks"), None, 10).unwrap();
    assert!(gitleaks
        .iter()
        .all(|e| e.detail.as_deref().unwrap_or("").contains("findings=3")));
}

#[test]
fn purge_by_session_and_date() {
    let project = temp_project("purge");
    let target = project.join("target");
    std::fs::create_dir_all(&target).unwrap();
    let report_path = project.join("report.json");
    std::fs::write(&report_path, "{}").unwrap();
    let id = history::record_report(
        &project,
        "run",
        Some("repo"),
        &target,
        &report("passed", ""),
        &report_path,
    )
    .unwrap();

    assert_eq!(history::purge(&project, Some("2000-01-01"), None).unwrap(), 0);
    assert_eq!(history::purge(&project, None, Some(&id[..12])).unwrap(), 1);
    assert_eq!(history::sessions(&project, 10).unwrap().len(), 0);
}

#[test]
fn store_boundaries() {
    let project = temp_project("bounds");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    let db = history::init(&project).unwrap();
    assert!(db.exists());

    let gitignore = std::fs::read_to_string(project.join(".gitignore")).unwrap();
    assert!(gitignore.lines().any(|l| l.trim() == ".secute/"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let lines = history::doctor(&project).unwrap();
    assert!(lines.iter().any(|l| l.contains("integrity: ok")));
    assert!(lines.iter().any(|l| l.contains("not proof")));
}

#[cfg(unix)]
#[test]
fn refuses_symlinked_store() {
    let project = temp_project("symlink");
    let elsewhere = temp_project("symlink-target");
    std::os::unix::fs::symlink(&elsewhere, project.join(".secute")).unwrap();
    assert!(history::init(&project).is_err());
    assert!(!elsewhere.join("events.sqlite").exists());
}
