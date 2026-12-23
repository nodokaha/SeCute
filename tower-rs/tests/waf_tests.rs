//! check-waf: engagement/RoE gating and result recording, using
//! a fake wafw00f executable. No real tool and no network: the
//! fake only prints canned JSON and records its arguments in a
//! marker file, so a refused run can be shown never to have
//! invoked it.

use secute_tower as tower;
use secute_tower::roe::{Roe, TimeWindow};
use secute_tower::waf;
use serde_json::json;
use std::path::{Path, PathBuf};

fn temp_base(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("secute-waf-test-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_store(base: &Path, techniques: &[&str]) {
    let assets = json!([{
        "id": "web1", "name": "svc", "type": "url",
        "target": "https://example.test/app", "owner": "owner",
        "registered_at": "2026-12-02T00:00:00+00:00"
    }]);
    tower::save_json(&base.join("assets.json"), &assets).unwrap();
    if !techniques.is_empty() {
        let engagements = json!([{
            "id": "eng-001", "asset": "web1", "techniques": techniques,
            "from": "2020-01-01", "to": "2100-01-01",
            "authorized_by": "owner", "note": "", "created_at": ""
        }]);
        tower::save_json(&base.join("engagements.json"), &engagements).unwrap();
    }
}

/// A fake wafw00f: appends its arguments to `marker`, answers
/// --version, and otherwise runs `body` (a shell snippet).
fn fake_wafw00f(base: &Path, body: &str) -> (PathBuf, PathBuf) {
    let marker = base.join("invoked.log");
    let bin = base.join("fake-wafw00f");
    let script = format!(
        "#!/bin/sh\necho \"$@\" >> '{}'\n\
         if [ \"$1\" = \"--version\" ]; then echo 'wafw00f v2.4.2-fake'; exit 0; fi\n\
         {body}\n",
        marker.display()
    );
    std::fs::write(&bin, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    (bin, marker)
}

const DETECTED: &str = r#"cat <<'JSON'
[{"url": "https://example.test/app", "detected": true, "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc.", "trigger_url": "https://example.test/app/?probe=attack-like"}]
JSON"#;

const NOT_DETECTED: &str = r#"cat <<'JSON'
[{"url": "https://example.test/app", "detected": false, "firewall": "None", "manufacturer": "None", "trigger_url": "https://example.test/app"}]
JSON"#;

#[test]
fn no_engagement_refuses_without_invoking_tool() {
    let base = temp_base("no-engagement");
    write_store(&base, &[]);
    let (bin, marker) = fake_wafw00f(&base, DETECTED);

    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 2);
    assert!(!marker.exists(), "tool must not run without an engagement");
    assert!(!base.join(waf::RECORD).exists());
}

#[test]
fn blackbox_authorization_does_not_cover_waf_fingerprint() {
    let base = temp_base("blackbox-only");
    write_store(&base, &["blackbox"]);
    let (bin, marker) = fake_wafw00f(&base, DETECTED);

    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 2);
    assert!(
        !marker.exists(),
        "blackbox must not cover attack-looking probes"
    );
    assert!(!base.join(waf::RECORD).exists());
}

#[test]
fn authorized_run_records_detection() {
    let base = temp_base("detected");
    write_store(&base, &["waf-fingerprint"]);
    let (bin, marker) = fake_wafw00f(&base, DETECTED);

    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 0);

    let invoked = std::fs::read_to_string(&marker).unwrap();
    assert!(
        invoked.contains("--noredirect"),
        "redirects must not be followed: {invoked}"
    );
    assert!(invoked.contains("-f json -o -"), "{invoked}");
    assert!(invoked.contains("https://example.test/app"), "{invoked}");

    let record = tower::load_map(&base.join(waf::RECORD));
    let entry = &record["web1"];
    assert_eq!(entry["detected"], json!(true));
    assert_eq!(entry["result"], json!("detected"));
    assert_eq!(entry["firewalls"][0]["firewall"], json!("Cloudflare"));
    assert_eq!(
        entry["firewalls"][0]["manufacturer"],
        json!("Cloudflare Inc.")
    );
    assert_eq!(
        entry["firewalls"][0]["trigger_url"],
        json!("https://example.test/app/?probe=attack-like")
    );
    assert_eq!(entry["tool"]["name"], json!("wafw00f"));
    // The unpinned tool version that ran is on record.
    assert!(entry["tool"]["version"]
        .as_str()
        .is_some_and(|v| v.starts_with("2.4.2")));
    assert!(entry["at"].as_str().is_some_and(|s| !s.is_empty()));
    // A detection is not a finding and not a posture verdict.
    assert!(!base.join("findings.json").exists());
    assert!(!base.join("posture.json").exists());
}

#[test]
fn not_detected_is_recorded_as_not_detected_not_absent() {
    let base = temp_base("not-detected");
    write_store(&base, &["waf-fingerprint"]);
    let (bin, _marker) = fake_wafw00f(&base, NOT_DETECTED);

    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 0);

    let record = tower::load_map(&base.join(waf::RECORD));
    let entry = &record["web1"];
    assert_eq!(entry["detected"], json!(false));
    assert_eq!(entry["result"], json!("not_detected"));
    assert_eq!(entry["firewalls"], json!([]));
    let note = entry["note"].as_str().unwrap();
    assert!(note.contains("does not prove"), "{note}");
}

#[test]
fn tool_failures_are_uninspected_and_keep_prior_record() {
    let base = temp_base("failures");
    write_store(&base, &["waf-fingerprint"]);
    // A prior record that failures must not overwrite.
    let prior = json!({"web1": {"result": "detected", "sentinel": true}});
    tower::save_json(&base.join(waf::RECORD), &prior).unwrap();
    let prior_text = std::fs::read_to_string(base.join(waf::RECORD)).unwrap();
    let unchanged = |base: &Path| {
        assert_eq!(
            std::fs::read_to_string(base.join(waf::RECORD)).unwrap(),
            prior_text,
            "a failed check must not overwrite the record"
        );
    };

    // Missing executable.
    let missing = base.join("no-such-wafw00f");
    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&missing), 60), 1);
    unchanged(&base);

    // Non-zero exit (e.g. an old wafw00f without -f support).
    let (bin, _) = fake_wafw00f(&base, "echo 'no such option: -f' >&2; exit 2");
    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 1);
    unchanged(&base);

    // Unparsable output.
    let (bin, _) = fake_wafw00f(&base, "echo 'not json at all'");
    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 1);
    unchanged(&base);

    // Contradictory output (detected with no name).
    let (bin, _) = fake_wafw00f(
        &base,
        r#"echo '[{"url": "https://example.test/app", "detected": true, "firewall": "None"}]'"#,
    );
    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 1);
    unchanged(&base);

    // Timeout: the tool is killed, the check is not a result.
    let (bin, _) = fake_wafw00f(&base, "sleep 5");
    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 1), 1);
    unchanged(&base);
}

fn write_roe(base: &Path, techniques: &[&str], in_scope: &str, blackout: bool) {
    let window = |start: &str, end: &str| TimeWindow {
        start: start.into(),
        end: end.into(),
    };
    let roe = Roe {
        schema_version: 1,
        asset: "web1".into(),
        in_scope: vec![in_scope.into()],
        out_scope: vec![],
        techniques: techniques.iter().map(|t| t.to_string()).collect(),
        authorized_windows: vec![window("2020-01-01T00:00:00Z", "2100-01-01T00:00:00Z")],
        blackout_windows: if blackout {
            vec![window("2020-01-01T00:00:00Z", "2100-01-01T00:00:00Z")]
        } else {
            vec![]
        },
        authorized_by: "owner".into(),
        note: String::new(),
        adopted_by: String::new(),
        adopted_at: String::new(),
    };
    tower::save_json(
        &base.join(tower::roe::CANONICAL),
        &serde_json::to_value(&roe).unwrap(),
    )
    .unwrap();
}

#[test]
fn roe_gate_refuses_out_of_window_scope_and_technique() {
    // Blackout window covering now.
    let base = temp_base("roe-blackout");
    write_store(&base, &["waf-fingerprint"]);
    write_roe(
        &base,
        &["waf-fingerprint"],
        "https://example.test/app",
        true,
    );
    let (bin, marker) = fake_wafw00f(&base, DETECTED);
    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 2);
    assert!(!marker.exists(), "RoE refusal must precede any request");
    let events = tower::load_list(&base.join(tower::roe::GATE_EVENTS));
    assert_eq!(events[0]["allowed"], json!(false));
    assert_eq!(events[0]["technique"], json!("waf-fingerprint"));

    // Asset URL outside the RoE scope.
    let base = temp_base("roe-scope");
    write_store(&base, &["waf-fingerprint"]);
    write_roe(&base, &["waf-fingerprint"], "https://other.test/app", false);
    let (bin, marker) = fake_wafw00f(&base, DETECTED);
    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 2);
    assert!(!marker.exists());

    // RoE authorizes blackbox only: the engagement alone is not
    // enough once a canonical RoE exists.
    let base = temp_base("roe-technique");
    write_store(&base, &["waf-fingerprint"]);
    write_roe(&base, &["blackbox"], "https://example.test/app", false);
    let (bin, marker) = fake_wafw00f(&base, DETECTED);
    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 2);
    assert!(!marker.exists());

    // RoE that does cover it: the same run proceeds.
    let base = temp_base("roe-ok");
    write_store(&base, &["waf-fingerprint"]);
    write_roe(
        &base,
        &["waf-fingerprint"],
        "https://example.test/app",
        false,
    );
    let (bin, marker) = fake_wafw00f(&base, DETECTED);
    assert_eq!(waf::cmd_check_waf(&base, "web1", Some(&bin), 60), 0);
    assert!(marker.exists());
}

#[test]
fn repo_asset_and_unknown_asset_are_errors() {
    let base = temp_base("asset-kind");
    let assets = json!([{
        "id": "repo1", "name": "svc", "type": "repo",
        "target": "/srv/repo", "owner": "owner",
        "registered_at": "2026-12-02T00:00:00+00:00"
    }]);
    tower::save_json(&base.join("assets.json"), &assets).unwrap();
    let (bin, marker) = fake_wafw00f(&base, DETECTED);

    assert_eq!(waf::cmd_check_waf(&base, "repo1", Some(&bin), 60), 1);
    assert_eq!(waf::cmd_check_waf(&base, "nope", Some(&bin), 60), 1);
    assert!(!marker.exists());
}
