//! RoE canonical/candidate separation, scope and time-window
//! gate, and evidence pack constraints.

use secute_tower::evidence;
use secute_tower::roe::{self, Roe, TimeWindow};
use secute_tower as tower;
use serde_json::json;
use std::path::PathBuf;

fn temp_base(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "secute-roe-test-{}-{}",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn window(start: &str, end: &str) -> TimeWindow {
    TimeWindow {
        start: start.into(),
        end: end.into(),
    }
}

fn sample_roe() -> Roe {
    Roe {
        schema_version: 1,
        asset: "web1".into(),
        in_scope: vec!["https://example.test/app".into()],
        out_scope: vec!["https://example.test/app/admin".into()],
        techniques: vec!["blackbox".into()],
        authorized_windows: vec![window("2026-12-21T00:00:00Z", "2026-12-22T00:00:00Z")],
        blackout_windows: vec![window("2026-12-21T12:00:00Z", "2026-12-21T13:00:00Z")],
        authorized_by: "owner".into(),
        note: String::new(),
        adopted_by: String::new(),
        adopted_at: String::new(),
    }
}

#[test]
fn compile_rejects_empty_scope_and_overlap() {
    let mut roe = sample_roe();
    roe.in_scope.clear();
    let errors = roe::compile(roe).unwrap_err();
    assert!(errors.iter().any(|e| e.contains("in_scope is empty")));

    let mut roe = sample_roe();
    roe.out_scope = vec!["https://example.test/app".into()];
    let errors = roe::compile(roe).unwrap_err();
    assert!(errors.iter().any(|e| e.contains("scope overlap")));

    let mut roe = sample_roe();
    roe.authorized_windows.clear();
    let errors = roe::compile(roe).unwrap_err();
    assert!(errors.iter().any(|e| e.contains("authorized_windows")));

    let mut roe = sample_roe();
    roe.blackout_windows = vec![window("2026-12-21T13:00:00+09:00", "2026-12-21T14:00:00Z")];
    let errors = roe::compile(roe).unwrap_err();
    assert!(errors.iter().any(|e| e.contains("not UTC ISO-8601")));
}

#[test]
fn check_scope_technique_and_windows_with_resume() {
    let compiled = roe::compile(sample_roe()).unwrap();
    let at = |s: &str| roe::parse_iso_utc(s).unwrap();

    let ok = compiled.check(
        "web1",
        "https://example.test/app/page",
        "blackbox",
        at("2026-12-21T10:00:00Z"),
    );
    assert!(ok.allowed, "{ok:?}");

    let excluded = compiled.check(
        "web1",
        "https://example.test/app/admin/users",
        "blackbox",
        at("2026-12-21T10:00:00Z"),
    );
    assert_eq!(excluded.reasons, ["target_excluded"]);

    let outside = compiled.check(
        "web1",
        "https://other.test/",
        "sast",
        at("2026-12-21T10:00:00Z"),
    );
    assert!(outside.reasons.contains(&"target_out_of_scope".to_string()));
    assert!(outside
        .reasons
        .contains(&"technique_not_authorized".to_string()));

    // Blackout: refused, with the resume time at blackout end.
    let blackout = compiled.check(
        "web1",
        "https://example.test/app/page",
        "blackbox",
        at("2026-12-21T12:30:00Z"),
    );
    assert_eq!(blackout.reasons, ["blackout_window"]);
    assert_eq!(blackout.resume_at.as_deref(), Some("2026-12-21T13:00:00Z"));

    // Before the authorized window: resume at its start.
    let early = compiled.check(
        "web1",
        "https://example.test/app/page",
        "blackbox",
        at("2026-12-20T10:00:00Z"),
    );
    assert_eq!(early.reasons, ["outside_authorized_window"]);
    assert_eq!(early.resume_at.as_deref(), Some("2026-12-21T00:00:00Z"));

    // After the last window: refused, no resume to promise.
    let late = compiled.check(
        "web1",
        "https://example.test/app/page",
        "blackbox",
        at("2026-12-23T10:00:00Z"),
    );
    assert!(!late.allowed);
    assert_eq!(late.resume_at, None);
}

#[test]
fn candidate_never_touches_canonical_and_adopt_guards_replace() {
    let base = temp_base("adopt");
    let proposal = base.join("proposal.json");
    tower::save_json(&proposal, &serde_json::to_value(sample_roe()).unwrap()).unwrap();

    assert_eq!(roe::cmd_roe_propose(&base, &proposal), 0);
    assert!(base.join(roe::CANDIDATE).exists());
    assert!(!base.join(roe::CANONICAL).exists(), "propose must not create canonical");

    assert_eq!(roe::cmd_roe_adopt(&base, "owner", false), 0);
    assert!(base.join(roe::CANONICAL).exists());
    assert!(!base.join(roe::CANDIDATE).exists());

    // A second adoption without --replace is refused, canonical kept.
    let before = std::fs::read_to_string(base.join(roe::CANONICAL)).unwrap();
    tower::save_json(&proposal, &serde_json::to_value(sample_roe()).unwrap()).unwrap();
    assert_eq!(roe::cmd_roe_propose(&base, &proposal), 0);
    assert_eq!(roe::cmd_roe_adopt(&base, "owner", false), 2);
    assert_eq!(
        std::fs::read_to_string(base.join(roe::CANONICAL)).unwrap(),
        before
    );
    assert_eq!(roe::cmd_roe_adopt(&base, "owner", true), 0);
}

#[test]
fn execution_gate_refuses_in_blackout_and_records_event() {
    let base = temp_base("gate");
    let assets = json!([{
        "id": "web1", "name": "svc", "type": "url",
        "target": "https://example.test/app", "owner": "owner",
        "registered_at": "2026-12-02T00:00:00+00:00"
    }]);
    tower::save_json(&base.join("assets.json"), &assets).unwrap();
    let engagements = json!([{
        "id": "eng-001", "asset": "web1", "techniques": ["blackbox"],
        "from": "2020-01-01", "to": "2100-01-01",
        "authorized_by": "owner", "note": "", "created_at": ""
    }]);
    tower::save_json(&base.join("engagements.json"), &engagements).unwrap();

    // No canonical RoE: engagement gate alone, as before.
    assert!(tower::require_engagement(&base, "web1", "blackbox").is_some());

    // Canonical RoE with a blackout covering now: execution stops,
    // and the refusal is on record instead of silently passing.
    let mut roe = sample_roe();
    roe.authorized_windows = vec![window("2020-01-01T00:00:00Z", "2100-01-01T00:00:00Z")];
    roe.blackout_windows = vec![window("2020-01-01T00:00:00Z", "2100-01-01T00:00:00Z")];
    tower::save_json(
        &base.join(roe::CANONICAL),
        &serde_json::to_value(&roe).unwrap(),
    )
    .unwrap();
    assert!(tower::require_engagement(&base, "web1", "blackbox").is_none());
    let events = tower::load_list(&base.join(roe::GATE_EVENTS));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["allowed"], json!(false));
    assert_eq!(events[0]["reasons"], json!(["blackout_window"]));

    // Removing the blackout lets the same work through, also recorded.
    roe.blackout_windows.clear();
    tower::save_json(
        &base.join(roe::CANONICAL),
        &serde_json::to_value(&roe).unwrap(),
    )
    .unwrap();
    assert!(tower::require_engagement(&base, "web1", "blackbox").is_some());
    let events = tower::load_list(&base.join(roe::GATE_EVENTS));
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["allowed"], json!(true));
}

#[test]
fn evidence_pack_contains_index_and_checksums() {
    let base = temp_base("pack");
    let a = base.join("report.json");
    let b = base.join("notes.txt");
    std::fs::write(&a, b"{\"status\":\"partial\"}").unwrap();
    std::fs::write(&b, b"observed, not inferred").unwrap();
    let out = base.join("pack.zip");

    assert_eq!(
        evidence::cmd_evidence_pack(&out, &[a.clone(), b.clone()], 100, 1_000_000, false),
        0
    );
    let bytes = std::fs::read(&out).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    for needle in ["report.json", "notes.txt", "INDEX.md", "SHA256SUMS"] {
        assert!(text.contains(needle), "pack missing {needle}");
    }
    assert!(text.contains("nothing in this pack has been redacted"));
    assert!(text.contains("observed, not inferred"));
    // SHA256SUMS carries a 64-hex digest line per selected file.
    assert!(text.contains("  report.json"));
    assert!(text.contains("  INDEX.md"));

    // Overwrite needs --force.
    assert_eq!(
        evidence::cmd_evidence_pack(&out, &[a.clone()], 100, 1_000_000, false),
        2
    );
    assert_eq!(
        evidence::cmd_evidence_pack(&out, &[a], 100, 1_000_000, true),
        0
    );
}

#[test]
fn evidence_pack_refuses_unselected_and_oversized() {
    let base = temp_base("pack-limits");
    let a = base.join("a.txt");
    std::fs::write(&a, b"1234567890").unwrap();

    // Empty selection, count limit, size limit.
    assert!(evidence::collect(&[], 100, 1000).is_err());
    assert!(evidence::collect(&[a.clone(), a.clone()], 1, 1000).is_err());
    assert!(evidence::collect(&[a.clone()], 100, 5).is_err());
    // Duplicate archive names.
    let sub = base.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let a2 = sub.join("a.txt");
    std::fs::write(&a2, b"x").unwrap();
    assert!(evidence::collect(&[a.clone(), a2], 100, 1000).is_err());
    // Reserved index names and directories.
    let index = base.join("INDEX.md");
    std::fs::write(&index, b"x").unwrap();
    assert!(evidence::collect(&[index], 100, 1000).is_err());
    assert!(evidence::collect(&[sub], 100, 1000).is_err());
    // Symlinks are refused, not followed.
    #[cfg(unix)]
    {
        let link = base.join("link.txt");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        assert!(evidence::collect(&[link], 100, 1000).is_err());
    }
}

#[test]
fn unknown_keys_are_rejected() {
    let mut v = serde_json::to_value(sample_roe()).unwrap();
    v["blackout_window"] = json!([]);
    assert!(serde_json::from_value::<Roe>(v).is_err());
    let w = json!({"start": "a", "end": "b", "tz": "JST"});
    assert!(serde_json::from_value::<TimeWindow>(w).is_err());
}

#[test]
fn alternate_spellings_do_not_bypass_scope() {
    let compiled = roe::compile(sample_roe()).unwrap();
    let at = roe::parse_iso_utc("2026-12-21T01:00:00Z").unwrap();
    let allowed = |t: &str| compiled.check("web1", t, "blackbox", at).allowed;
    for t in [
        "https://example.test/app/admin?a=1",
        "https://example.test/app/%61dmin",
        "https://example.test/app/x/../admin",
        "https://example.test/app//admin",
        "https://example.test:443/app/admin",
        "https://example.test./app/admin",
    ] {
        assert!(!allowed(t), "{t}");
    }
    assert!(allowed("https://example.test:443/app/page"));
}

#[test]
fn per_url_gate_and_broken_event_log_fail_closed() {
    let base = temp_base("gate-log");
    let mut roe = sample_roe();
    roe.authorized_windows = vec![window("2000-01-01T00:00:00Z", "2999-01-01T00:00:00Z")];
    roe.blackout_windows.clear();
    std::fs::write(base.join(roe::CANONICAL), serde_json::to_string(&roe).unwrap()).unwrap();
    let gate = |u: &str| roe::gate_target(&base, "web1", u, "blackbox");
    assert!(gate("https://example.test/app").is_ok());
    assert!(gate("https://example.test/.well-known/security.txt").is_err());
    assert!(gate("http://example.test/app").is_err());

    let log = base.join(roe::GATE_EVENTS);
    std::fs::write(&log, "{broken").unwrap();
    assert!(gate("https://example.test/app").is_err());
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "{broken");
}
