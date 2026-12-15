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

// ----------------------------------------------------------------
// Phase 2: agent ingest, redaction boundaries, Codex hooks.

#[test]
fn redacts_secret_looking_values() {
    // Secret-shaped fixtures are assembled at runtime so this
    // file itself carries no credential-looking literals.
    let pw = format!("hunter{}secret", 2);
    let sk = format!("{}-live-1234567890abcdef", "sk");
    let bearer = format!("abcdef{}ABCDEF", "0123456789");
    let gh = format!("{}_0123456789abcdefghij0123456789abcd", "ghp");
    let akia = format!("{}IOSFODNN7EXAMPLE", "AKIA");
    let cases = [
        (format!("run with password={pw} now"), pw.clone()),
        (format!("api_key: \"{sk}\""), sk.clone()),
        (format!("Authorization: Bearer {bearer}"), bearer.clone()),
        (format!("token {gh} end"), gh[..14].to_string()),
        (format!("key {akia} here"), akia.clone()),
        (
            format!("curl https://user:{pw}@example.invalid/x"),
            pw.clone(),
        ),
        (
            "Authorization: Basic dXNlcjpTWU5USEJBU0lD".to_string(),
            "dXNlcjpTWU5USEJBU0lD".to_string(),
        ),
        (format!("tool --password {pw} --verbose"), pw.clone()),
        (format!("tool --api-key {sk}"), sk.clone()),
    ];
    for (input, secret) in cases {
        let out = history::redact(&input);
        assert!(!out.contains(&secret), "secret leaked: {input} -> {out}");
        assert!(out.contains("[redacted sha256:"), "no marker: {out}");
    }
    // Ordinary text, paths and our own session ids stay readable.
    let plain = "scanned examples/positive-control session 0123456789abcdef0123456789abcdef ok https://example.invalid/a?b=c";
    assert_eq!(history::redact(plain), plain);
    let key_block = "-----BEGIN PRIVATE KEY-----\nMIIBsecretmaterial\n-----END PRIVATE KEY-----";
    assert!(!history::redact(key_block).contains("secretmaterial"));
}

#[test]
fn generic_ingest_stores_prompt_metadata_only() {
    let project = temp_project("ingest-generic");
    let payload = json!({
        "session_id": "agent-session-1",
        "agent": "generic",
        "kind": "prompt.submitted",
        "prompt": "please scan with password=hunter2secret"
    });
    let event = history::normalize_generic(&payload, false).unwrap();
    history::ingest(&project, &event).unwrap();
    let rows = history::timeline(&project, "agent-session-1").unwrap();
    assert_eq!(rows.len(), 1);
    let detail = rows[0].detail.clone().unwrap();
    assert!(detail.starts_with("prompt_len="), "{detail}");
    assert!(!detail.contains("hunter2secret"));

    // Opt-in raw recording is the only way the body lands.
    let event = history::normalize_generic(&payload, true).unwrap();
    history::ingest(&project, &event).unwrap();
    let rows = history::timeline(&project, "agent-session-1").unwrap();
    assert!(rows[1].detail.clone().unwrap().contains("please scan"));
}

#[test]
fn codex_hook_session_is_recorded_and_searchable() {
    let project = temp_project("ingest-codex");
    let payloads = [
        json!({"hook_event_name": "SessionStart", "session_id": "cx-1",
               "source": "startup", "cwd": "/work"}),
        json!({"hook_event_name": "UserPromptSubmit", "session_id": "cx-1",
               "prompt": format!("fix the finding, token=abc{}secret", 123)}),
        json!({"hook_event_name": "PreToolUse", "session_id": "cx-1",
               "tool_name": "Bash",
               "tool_input": {"command": "seccheck run --target . # password=hunter2secret"}}),
        json!({"hook_event_name": "PostToolUse", "session_id": "cx-1",
               "tool_name": "Bash",
               "tool_response": {"exit_code": 1, "stdout": "scanner failed"}}),
        json!({"hook_event_name": "SessionEnd", "session_id": "cx-1"}),
    ];
    for p in &payloads {
        let event = history::normalize_codex(p, false).unwrap();
        history::ingest(&project, &event).unwrap();
    }
    let rows = history::timeline(&project, "cx-1").unwrap();
    let kinds: Vec<&str> = rows.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(
        kinds,
        ["session.started", "prompt.submitted", "action.started",
         "action.result", "session.ended"]
    );
    let all_detail: String = rows
        .iter()
        .filter_map(|r| r.detail.clone())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(!all_detail.contains("hunter2secret"), "{all_detail}");
    assert!(!all_detail.contains("abc123secret"), "{all_detail}");
    // The failed agent action is searchable next to scanner actions.
    let found = history::actions(&project, Some("Bash"), Some("error"), 10).unwrap();
    assert_eq!(found.len(), 1);
    let sessions = history::sessions(&project, 10).unwrap();
    assert_eq!(sessions[0].command, "agent");
    assert_eq!(sessions[0].profile.as_deref(), Some("codex"));
}

#[test]
fn codex_hooks_merge_without_clobbering() {
    let project = temp_project("hooks-codex");
    let codex_dir = project.join(".codex");
    std::fs::create_dir_all(&codex_dir).unwrap();
    std::fs::write(
        codex_dir.join("hooks.json"),
        r#"{"hooks": {"PreToolUse": [{"matcher": "Read",
            "hooks": [{"type": "command", "command": "user-command"}]}]}}"#,
    )
    .unwrap();
    let binary = PathBuf::from("/opt/secute/seccheck");
    let path = history::hooks_codex(&project, &binary).unwrap();
    // Idempotent: a second run adds nothing.
    history::hooks_codex(&project, &binary).unwrap();
    let root: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let pre = root["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre.len(), 2, "user entry preserved, ours added once");
    assert_eq!(pre[0]["hooks"][0]["command"], "user-command");
    for event in history::CODEX_HOOK_EVENTS {
        let entries = root["hooks"][event].as_array().unwrap();
        assert!(entries.iter().any(|e| {
            e["hooks"][0]["command"]
                .as_str()
                .map(|c| c.contains("ingest --format codex"))
                .unwrap_or(false)
        }), "missing ingest hook for {event}");
    }
}

// ----------------------------------------------------------------
// Phase 3: scope freeze and aggregate report.

#[test]
fn scope_freezes_sessions_against_later_ones() {
    let project = temp_project("scope");
    let target = project.join("target");
    std::fs::create_dir_all(&target).unwrap();
    let report_path = project.join("report.json");
    std::fs::write(&report_path, "{}").unwrap();
    history::record_report(
        &project, "run", Some("full"), &target,
        &report("error", "db download failed"), &report_path,
    )
    .unwrap();
    let scope = history::scope_create(&project, "review-1", &[]).unwrap();
    assert_eq!(scope.sessions, 1);
    assert_eq!(scope.manifest_sha256.len(), 64);

    // A later session (the reviewer's own) stays outside.
    history::record_report(
        &project, "run", Some("full"), &target,
        &report("error", "db download failed"), &report_path,
    )
    .unwrap();
    let scoped = history::report(&project, Some("review-1")).unwrap().join("\n");
    assert!(scoped.contains("osv-scanner: total=1 error_rate=100%"), "{scoped}");
    let all = history::report(&project, None).unwrap().join("\n");
    assert!(all.contains("osv-scanner: total=2 error_rate=100%"), "{all}");
    // The repeated identical failure surfaces only in the full view.
    assert!(all.contains("x2 osv-scanner [error]"), "{all}");
    assert!(scoped.contains("repeated failures"), "{scoped}");

    let scopes = history::scope_list(&project).unwrap();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].name, "review-1");
    assert!(history::report(&project, Some("nope")).is_err());
}

#[test]
fn report_surfaces_coverage_gaps_and_repeated_agent_calls() {
    let project = temp_project("report");
    let target = project.join("target");
    std::fs::create_dir_all(&target).unwrap();
    let report_path = project.join("report.json");
    std::fs::write(&report_path, "{}").unwrap();
    for _ in 0..2 {
        history::record_report(
            &project, "run", Some("full"), &target,
            &report("passed", ""), &report_path,
        )
        .unwrap();
    }
    for i in 0..3 {
        let payload = json!({
            "session_id": format!("agent-{i}"),
            "kind": "action.started",
            "tool": "Bash",
            "detail": "{\"command\":\"seccheck run --target .\"}"
        });
        let event = history::normalize_generic(&payload, false).unwrap();
        history::ingest(&project, &event).unwrap();
    }
    let text = history::report(&project, None).unwrap().join("\n");
    assert!(text.contains("x2 cargo [partial]"), "{text}");
    assert!(text.contains("no lockfile"), "{text}");
    assert!(text.contains("x3 in 3 session(s) Bash"), "{text}");
    assert!(text.contains("absence is not proof"), "{text}");
}

#[test]
fn scope_watermark_excludes_later_events_in_same_session() {
    let project = temp_project("scope-watermark");
    let ingest = |detail: &str| {
        let payload = json!({
            "session_id": "agent-live",
            "kind": "action.result",
            "tool": "Bash",
            "status": "error",
            "detail": detail
        });
        let event = history::normalize_generic(&payload, false).unwrap();
        history::ingest(&project, &event).unwrap();
    };
    ingest("boom");
    history::scope_create(&project, "review-1", &[]).unwrap();
    // The same (still running) session records more afterwards;
    // the frozen scope must not absorb it.
    ingest("boom");
    let scoped = history::report(&project, Some("review-1")).unwrap().join("\n");
    assert!(scoped.contains("Bash: total=1"), "{scoped}");
    let all = history::report(&project, None).unwrap().join("\n");
    assert!(all.contains("Bash: total=2"), "{all}");
    // A frozen scope is never redefined under the same name.
    assert!(history::scope_create(&project, "review-1", &[]).is_err());
}
