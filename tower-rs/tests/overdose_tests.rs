//! overdose: bundle/shell gating, Docker isolation arguments, and
//! manifest recording, using a fake docker executable. No real
//! Docker, no image, and no network: the fake logs its arguments,
//! answers `image inspect`, creates the declared output files in
//! the mounted directory, and otherwise runs a caller snippet.

use secute_tower as tower;
use secute_tower::overdose::{self, Options, ShellOptions};
use secute_tower::roe::{Roe, TimeWindow};
use serde_json::json;
use std::path::{Path, PathBuf};

fn temp_base(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "secute-overdose-test-{}-{}",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_store(base: &Path, target: &str, techniques: &[&str]) {
    let assets = json!([{
        "id": "web1", "name": "svc", "type": "url",
        "target": target, "owner": "owner",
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

fn write_roe(base: &Path, techniques: &[&str], blackout: bool) {
    let window = |start: &str, end: &str| TimeWindow {
        start: start.into(),
        end: end.into(),
    };
    let roe = Roe {
        schema_version: 1,
        asset: "web1".into(),
        in_scope: vec!["https://example.test/".into()],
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

/// A fake docker. `behavior` is a shell snippet run for `run`
/// invocations before the default success path; it can match on
/// "$*" (the full argument list) to fail or sleep for one tool.
fn fake_docker(base: &Path, behavior: &str) -> (PathBuf, PathBuf) {
    let marker = base.join("docker.log");
    let bin = base.join("fake-docker");
    let script = format!(
        r#"#!/bin/sh
echo "$@" >> '{marker}'
if [ "$1" = "image" ]; then
  case "$*" in
    *missing*) echo 'no such image' >&2; exit 1 ;;
  esac
  echo 'sha256:fakeimageid'
  exit 0
fi
if [ "$1" = "rm" ]; then exit 0; fi
{behavior}
# Default: create the declared output file in the mounted /out.
outdir=""
prev=""
for a in "$@"; do
  case "$a" in
    *:/out:rw) outdir=$(echo "$a" | sed 's|:/out:rw$||') ;;
  esac
done
if [ -n "$outdir" ]; then
  case "$*" in
    *whatweb*) echo '{{}}' > "$outdir/whatweb.json" ;;
    *wafw00f*) echo '[]' > "$outdir/wafw00f.json" ;;
    *sslscan*) echo '<xml/>' > "$outdir/sslscan.xml" ;;
    *nmap*) echo '<xml/>' > "$outdir/nmap.xml" ;;
    *nikto*) echo '{{}}' > "$outdir/nikto.json" ;;
    *nuclei*) echo '{{}}' > "$outdir/nuclei.jsonl" ;;
    *ffuf*) echo '{{}}' > "$outdir/ffuf.json" ;;
  esac
fi
case "$*" in
  *"/opt/nuclei-templates"*)
    case "$*" in
      *notemplates*) : ;;
      *) echo '/opt/nuclei-templates/http/example.yaml' ;;
    esac
    ;;
  *"/bin/bash"*) echo 'fake shell started' ;;
  *) echo 'fake tool output' ;;
esac
exit 0
"#,
        marker = marker.display(),
        behavior = behavior
    );
    std::fs::write(&bin, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    (bin, marker)
}

fn bundle_opts(base: &Path, docker: &Path, level: u8) -> Options {
    Options {
        level,
        execute: true,
        out: Some(base.join("out")),
        docker_bin: docker.to_path_buf(),
        ..Default::default()
    }
}

fn manifest(base: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(base.join("out/manifest.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn dry_run_prints_plan_without_touching_docker() {
    let base = temp_base("dry-run");
    write_store(&base, "https://example.test/", &[]);
    let (docker, marker) = fake_docker(&base, "");
    let opts = Options {
        level: 1,
        execute: false,
        docker_bin: docker,
        ..Default::default()
    };
    assert_eq!(overdose::cmd_overdose(&base, "web1", &opts), 0);
    assert!(!marker.exists(), "plan-only must not invoke docker");
}

#[test]
fn gates_refuse_without_docker() {
    // No engagement at all.
    let base = temp_base("gate-none");
    write_store(&base, "https://example.test/", &[]);
    let (docker, marker) = fake_docker(&base, "");
    assert_eq!(
        overdose::cmd_overdose(&base, "web1", &bundle_opts(&base, &docker, 1)),
        2
    );
    assert!(!marker.exists());

    // od-recon does not cover level 2.
    let base = temp_base("gate-recon-only");
    write_store(&base, "https://example.test/", &["od-recon"]);
    let (docker, marker) = fake_docker(&base, "");
    assert_eq!(
        overdose::cmd_overdose(&base, "web1", &bundle_opts(&base, &docker, 2)),
        2
    );
    assert!(!marker.exists(), "od-recon must not cover od-active");

    // RoE blackout window covering now.
    let base = temp_base("gate-roe-blackout");
    write_store(&base, "https://example.test/", &["od-recon"]);
    write_roe(&base, &["od-recon"], true);
    let (docker, marker) = fake_docker(&base, "");
    assert_eq!(
        overdose::cmd_overdose(&base, "web1", &bundle_opts(&base, &docker, 1)),
        2
    );
    assert!(!marker.exists(), "RoE refusal must precede docker");
    let events = tower::load_list(&base.join(tower::roe::GATE_EVENTS));
    assert_eq!(events[0]["allowed"], json!(false));
    assert_eq!(events[0]["technique"], json!("od-recon"));
}

#[test]
fn level2_refuses_asset_below_root() {
    let base = temp_base("level2-path");
    write_store(&base, "https://example.test/app", &["od-active"]);
    let (docker, marker) = fake_docker(&base, "");
    assert_eq!(
        overdose::cmd_overdose(&base, "web1", &bundle_opts(&base, &docker, 2)),
        2
    );
    assert!(!marker.exists());
    // Level 1 against the same asset is fine (it stays on the URL
    // and its single host:port).
    write_store(&base, "https://example.test/app", &["od-recon"]);
    assert_eq!(
        overdose::cmd_overdose(&base, "web1", &bundle_opts(&base, &docker, 1)),
        0
    );
}

#[test]
fn level1_execution_is_isolated_and_recorded() {
    let base = temp_base("level1-ok");
    write_store(&base, "https://example.test:8443/", &["od-recon"]);
    let (docker, marker) = fake_docker(&base, "");
    assert_eq!(
        overdose::cmd_overdose(&base, "web1", &bundle_opts(&base, &docker, 1)),
        0
    );

    let log = std::fs::read_to_string(&marker).unwrap();
    for flag in [
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--pids-limit 256",
        "--network bridge",
    ] {
        assert!(log.contains(flag), "missing {flag}: {log}");
    }
    assert!(!log.contains("--privileged"), "{log}");
    assert!(!log.contains("--network host"), "{log}");
    assert!(!log.contains("docker.sock"), "{log}");
    // nmap is pinned to the asset's single port, connect scan,
    // no NSE, no range.
    assert!(log.contains("-Pn -sT -sV"), "{log}");
    assert!(log.contains("-p 8443"), "{log}");
    assert!(!log.contains("--script"), "{log}");
    // Redirects are not followed by the fingerprinting tools.
    assert!(log.contains("--follow-redirect=never"), "{log}");
    assert!(log.contains("--noredirect"), "{log}");

    let m = manifest(&base);
    assert_eq!(m["kind"], json!("overdose-bundle"));
    assert_eq!(m["level"], json!(1));
    assert_eq!(m["technique"], json!("od-recon"));
    assert_eq!(m["image_id"], json!("sha256:fakeimageid"));
    assert_eq!(m["gate"]["allowed"], json!(true));
    let tools = m["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);
    assert!(tools.iter().all(|t| t["status"] == json!("ok")), "{m}");
    assert!(base.join("out/nmap.xml").exists());
    assert!(base.join("out/whatweb.stdout.log").exists());
    // Raw output only: nothing is imported into findings.
    assert!(!base.join("findings.json").exists());
}

#[test]
fn partial_failure_and_timeout_are_recorded() {
    let base = temp_base("partial");
    write_store(&base, "https://example.test/", &["od-active"]);
    // nikto fails, nuclei hangs past the 1s test timeout, ffuf ok.
    let behavior = r#"
case "$*" in
  *" nikto "*) echo 'nikto blew up' >&2; exit 3 ;;
  *" nuclei "*) sleep 5 ;;
esac
"#;
    let (docker, _marker) = fake_docker(&base, behavior);
    let mut opts = bundle_opts(&base, &docker, 2);
    opts.tool_timeout_secs = Some(1);
    assert_eq!(overdose::cmd_overdose(&base, "web1", &opts), 1);

    let m = manifest(&base);
    let tools = m["tools"].as_array().unwrap();
    let status = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"] == json!(name))
            .map(|t| t["status"].as_str().unwrap().to_string())
            .unwrap()
    };
    assert_eq!(status("nikto"), "failed");
    assert_eq!(status("nuclei"), "timeout");
    assert_eq!(status("ffuf"), "ok");
    // The ffuf run still happened after the failures, with its
    // fixed rate/thread/timeout limits and no recursion.
    let log = std::fs::read_to_string(base.join("docker.log")).unwrap();
    assert!(log.contains("-rate 20 -t 5 -timeout 5"), "{log}");
    assert!(!log.contains("-recursion"), "{log}");
    assert!(log.contains("-disable-update-check"), "{log}");
    assert!(log.contains("-no-interactsh"), "{log}");
    assert!(log.contains("-exclude-tags intrusive,dos,fuzz"), "{log}");
}

#[test]
fn missing_image_is_uninspected_not_success() {
    let base = temp_base("missing-image");
    write_store(&base, "https://example.test/", &["od-recon"]);
    let (docker, _marker) = fake_docker(&base, "");
    let mut opts = bundle_opts(&base, &docker, 1);
    opts.image = "secute-overdose:missing".into();
    assert_eq!(overdose::cmd_overdose(&base, "web1", &opts), 1);
    let m = manifest(&base);
    assert!(m["tools"]
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["status"] == json!("not_ready")));
}

#[test]
fn nuclei_without_templates_is_not_ready() {
    let base = temp_base("no-templates");
    write_store(&base, "https://example.test/", &["od-active"]);
    let (docker, _marker) = fake_docker(&base, "");
    let mut opts = bundle_opts(&base, &docker, 2);
    // The fake docker reports no templates for this image name.
    opts.image = "secute-overdose:notemplates".into();
    assert_eq!(overdose::cmd_overdose(&base, "web1", &opts), 1);
    let m = manifest(&base);
    let nuclei = m["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == json!("nuclei"))
        .unwrap()
        .clone();
    assert_eq!(nuclei["status"], json!("not_ready"));
    assert!(nuclei["reason"]
        .as_str()
        .unwrap()
        .contains("not downloaded"));
}

#[test]
fn shell_needs_od_shell_and_confirmation() {
    // od-recon/od-active do not cover the shell.
    let base = temp_base("shell-gate");
    write_store(&base, "https://example.test/", &["od-recon", "od-active"]);
    let (docker, marker) = fake_docker(&base, "");
    let opts = ShellOptions {
        yes: true,
        out: Some(base.join("out")),
        docker_bin: docker.clone(),
        ..Default::default()
    };
    let mut confirm = || Some("web1".to_string());
    assert_eq!(
        overdose::cmd_overdose_shell(&base, "web1", &opts, true, &mut confirm),
        2
    );
    assert!(!marker.exists(), "shell must not start without od-shell");

    // Authorized, but no tty and no --yes: refused.
    let base = temp_base("shell-no-tty");
    write_store(&base, "https://example.test/", &["od-shell"]);
    let (docker, marker) = fake_docker(&base, "");
    let opts = ShellOptions {
        yes: false,
        out: Some(base.join("out")),
        docker_bin: docker,
        ..Default::default()
    };
    let mut confirm = || Some("web1".to_string());
    assert_eq!(
        overdose::cmd_overdose_shell(&base, "web1", &opts, false, &mut confirm),
        2
    );
    assert!(!marker.exists());

    // Authorized, tty, but the typed id does not match: refused.
    let base = temp_base("shell-bad-confirm");
    write_store(&base, "https://example.test/", &["od-shell"]);
    let (docker, marker) = fake_docker(&base, "");
    let opts = ShellOptions {
        yes: false,
        out: Some(base.join("out")),
        docker_bin: docker,
        ..Default::default()
    };
    let mut confirm = || Some("something-else".to_string());
    assert_eq!(
        overdose::cmd_overdose_shell(&base, "web1", &opts, true, &mut confirm),
        2
    );
    assert!(!marker.exists());
}

#[test]
fn shell_runs_isolated_and_records_session() {
    let base = temp_base("shell-ok");
    write_store(&base, "https://example.test/", &["od-shell"]);
    write_roe(&base, &["od-shell"], false);
    let (docker, marker) = fake_docker(&base, "");
    let opts = ShellOptions {
        yes: true,
        out: Some(base.join("out")),
        docker_bin: docker,
        ..Default::default()
    };
    let mut confirm = || None;
    assert_eq!(
        overdose::cmd_overdose_shell(&base, "web1", &opts, false, &mut confirm),
        0
    );

    let log = std::fs::read_to_string(&marker).unwrap();
    assert!(log.contains("run --rm -it"), "{log}");
    for flag in [
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--network bridge",
        "--workdir /out",
        "SECUTE_TARGET=https://example.test/",
        "/bin/bash -l",
    ] {
        assert!(log.contains(flag), "missing {flag}: {log}");
    }
    assert!(!log.contains("--privileged"), "{log}");
    assert!(!log.contains("--network host"), "{log}");
    assert!(!log.contains("docker.sock"), "{log}");
    // No proxy state is handed to the container.
    assert!(!log.contains("HTTP_PROXY"), "{log}");
    assert!(!log.contains("http_proxy"), "{log}");

    let m = manifest(&base);
    assert_eq!(m["kind"], json!("overdose-shell"));
    assert_eq!(m["technique"], json!("od-shell"));
    assert_eq!(m["status"], json!("completed"));
    assert_eq!(m["exit_code"], json!(0));
    assert_eq!(m["gate"]["roe_checked"], json!(true));
    assert!(m["started_at"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(m["finished_at"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(m["note"]
        .as_str()
        .unwrap()
        .contains("not recorded by default"));
}
