//! Ports of tests/test_tower.py: the authorization gate above all.

use secute_tower as tower;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};

fn temp_base(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "secute-tower-test-{}-{}",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn seed(base: &Path, engagements: Value) {
    let assets = json!([{
        "id": "web1", "name": "svc", "type": "url",
        "target": "http://127.0.0.1:9/", "owner": "me",
        "registered_at": "2026-12-02T00:00:00+00:00"
    }]);
    tower::save_json(&base.join("assets.json"), &assets).unwrap();
    tower::save_json(&base.join("engagements.json"), &engagements).unwrap();
}

fn eng() -> Value {
    json!({
        "id": "eng-001", "asset": "web1", "techniques": ["blackbox"],
        "from": "2026-12-01", "to": "2026-12-31",
        "authorized_by": "me", "note": "", "created_at": ""
    })
}

#[test]
fn engagement_window_and_technique() {
    let base = temp_base("window");
    seed(&base, json!([eng()]));
    assert!(tower::active_engagement(&base, "web1", "blackbox", Some("2026-12-02")).is_some());
    assert!(tower::active_engagement(&base, "web1", "sast", Some("2026-12-02")).is_none());
    assert!(tower::active_engagement(&base, "web1", "blackbox", Some("2027-01-05")).is_none());
    assert!(tower::active_engagement(&base, "other", "blackbox", Some("2026-12-02")).is_none());
}

#[test]
fn check_web_refused_without_engagement() {
    let base = temp_base("refused");
    seed(&base, json!([]));
    let rc = tower::cmd_check_web(&base, "web1");
    assert_eq!(rc, 2);
    assert!(!base.join("findings.json").exists());
}

/// One-shot HTTP stub: serves a bare 200 with a flag-less cookie,
/// like the Python test's _Stub handler.
fn serve_once() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=1; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp.as_bytes());
            }
        }
    });
    port
}

#[test]
fn check_web_observes_posture() {
    let port = serve_once();
    let asset = tower::Asset {
        id: "web1".into(),
        name: "svc".into(),
        kind: "url".into(),
        target: format!("http://127.0.0.1:{port}/"),
        owner: "me".into(),
        registered_at: String::new(),
    };
    let (findings, posture) = tower::check_web(&asset);
    let checks: Vec<&str> = findings.iter().map(|f| f.check.as_str()).collect();
    assert!(checks.contains(&"tls_valid"), "plain HTTP is a finding");
    assert!(checks.contains(&"csp"), "no CSP header served");
    assert!(checks.contains(&"cookie_flags"), "cookie lacks the flags");
    assert_eq!(posture.get("reachable").map(String::as_str), Some("pass"));
    let sev = |c: &str| {
        findings
            .iter()
            .find(|f| f.check == c)
            .map(|f| f.severity.as_str())
    };
    assert_eq!(sev("tls_valid"), Some("high"));
}

#[test]
fn session_start_refused_without_engagement() {
    let base = temp_base("ses-refused");
    seed(&base, json!([]));
    let rc = tower::cmd_session_start(&base, "web1", "blackbox");
    assert_eq!(rc, 2);
    assert!(!base.join("sessions.json").exists());
}

#[test]
fn session_lifecycle_requires_evidence_for_solved() {
    let base = temp_base("ses-life");
    seed(&base, json!([eng()]));
    assert_eq!(tower::cmd_session_start(&base, "web1", "blackbox"), 0);
    let sessions = tower::load_list(&base.join("sessions.json"));
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["status"], "in_progress");
    assert_eq!(sessions[0]["engagement"], "eng-001");
    // solved without evidence is refused and the session stays open
    assert_eq!(
        tower::cmd_session_finish(&base, "ses-001", "solved", "did it", ""),
        2
    );
    let sessions = tower::load_list(&base.join("sessions.json"));
    assert_eq!(sessions[0]["status"], "in_progress");
    // solved with evidence closes the session
    assert_eq!(
        tower::cmd_session_finish(&base, "ses-001", "solved", "did it", "flag{test}"),
        0
    );
    let sessions = tower::load_list(&base.join("sessions.json"));
    assert_eq!(sessions[0]["status"], "solved");
    assert_eq!(sessions[0]["evidence"], "flag{test}");
    assert!(!sessions[0]["finished_at"].as_str().unwrap().is_empty());
    // a finished session cannot be finished again
    assert_eq!(
        tower::cmd_session_finish(&base, "ses-001", "partial", "", ""),
        1
    );
}

#[test]
fn session_finish_rejects_unknown_status_and_session() {
    let base = temp_base("ses-invalid");
    seed(&base, json!([eng()]));
    assert_eq!(tower::cmd_session_start(&base, "web1", "blackbox"), 0);
    assert_eq!(tower::cmd_session_finish(&base, "ses-001", "done", "", ""), 2);
    assert_eq!(tower::cmd_session_finish(&base, "ses-999", "partial", "", ""), 1);
}

#[test]
fn import_report_normalizes_harness_findings() {
    let base = temp_base("import");
    seed(&base, json!([]));
    let report = json!({"tools": {"opengrep": {"findings": [
        {"rule": "python.lang.security.audit.eval-detected",
         "severity": "high", "message": "eval used",
         "file": "app.py"}]}}});
    let path = base.join("report.json");
    std::fs::write(&path, report.to_string()).unwrap();
    assert_eq!(tower::import_report(&base, "web1", &path), 0);
    let ledger = tower::load_list(&base.join("findings.json"));
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0]["source"], "harness:opengrep");
    assert_eq!(ledger[0]["severity"], "high");
    // importing the same report again adds nothing new
    assert_eq!(tower::import_report(&base, "web1", &path), 0);
    assert_eq!(tower::load_list(&base.join("findings.json")).len(), 1);
}
