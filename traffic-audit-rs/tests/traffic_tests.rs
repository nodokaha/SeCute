//! Ports of tests/test_traffic.py: the detector, the source
//! mapper, the redaction invariant, a blind CONNECT tunnel, HTTPS
//! MITM end to end, and the built-in demo.
//!
//! The MITM test drives the Rust proxy with Python fixtures (an
//! ssl upstream and an http.client tunnel client) — the same
//! fixture code the Python test uses inline; the proxy under test
//! is the Rust one.

use secute_traffic_audit as ta;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "secute-traffic-test-{}-{}",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn canary_value(canaries: &[Value], id: &str) -> String {
    canaries
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["value"]
        .as_str()
        .unwrap()
        .to_string()
}

fn record(url: &str, body: &[u8], extra_headers: &[(&str, &str)]) -> ta::Record {
    let parsed = ta::split_url(url);
    let port = parsed
        .port
        .unwrap_or(if parsed.scheme == "https" { 443 } else { 80 });
    let mut headers: Vec<(String, String)> = extra_headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    headers.push(("Content-Type".into(), "application/json".into()));
    ta::make_record(
        "POST",
        &parsed.scheme,
        &parsed.host,
        port,
        &parsed.path,
        &parsed.query,
        &headers,
        body,
    )
}

#[test]
fn cli_refuses_host_execution_without_explicit_unsafe_flag() {
    let output = Command::new(env!("CARGO_BIN_EXE_traffic-audit"))
        .args(["run", "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("--unsafe-host-execution"));
}

#[test]
fn target_environment_does_not_inherit_host_secrets_and_log_is_redacted() {
    let canaries = ta::generate_canaries();
    let home = temp_dir("target-home");
    let env = ta::build_target_env(
        "http://127.0.0.1:12345",
        Some(Path::new("/tmp/secute-ca.pem")),
        &canaries,
        &home,
    );
    assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!env.contains_key("GITHUB_TOKEN"));
    assert_eq!(env["HOME"], home.to_string_lossy());
    assert_eq!(env["SSL_CERT_FILE"], "/tmp/secute-ca.pem");
    assert!(canaries.iter().all(|c| env.contains_key(c["env"].as_str().unwrap())));

    let email = canary_value(&canaries, "email");
    let log = format!("email={email} Authorization: Bearer abc api_key=xyz password=hunter2");
    let redacted = ta::redact_target_log(&log, &canaries);
    assert!(!redacted.contains(&email));
    assert!(!redacted.contains("Bearer abc"));
    assert!(!redacted.contains("api_key=xyz"));
    assert!(!redacted.contains("password=hunter2"));
}

#[test]
fn canaries_are_unique_and_recognisable() {
    let canaries = ta::generate_canaries();
    let values: Vec<&str> = canaries
        .iter()
        .map(|c| c["value"].as_str().unwrap())
        .collect();
    let mut uniq = values.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(values.len(), uniq.len());
    let marked = values
        .iter()
        .filter(|v| v.to_lowercase().contains("canary"))
        .count();
    assert_eq!(marked, values.len() - 1); // the phone number is unmarked
    assert!(canaries
        .iter()
        .all(|c| c["sha256"].as_str().unwrap() != c["value"].as_str().unwrap()));
}

#[test]
fn canary_to_unlisted_destination_is_a_redacted_finding() {
    let canaries = ta::generate_canaries();
    let email = canary_value(&canaries, "email");
    let rec = record(
        "http://tracker.example/collect",
        json!({"email": email}).to_string().as_bytes(),
        &[],
    );
    let allow = vec!["api.example".to_string()];
    let (findings, _) = ta::inspect_record(&rec, &canaries, Some(&allow));
    let types: Vec<&str> = findings
        .iter()
        .map(|f| f["type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"canary_egress"), "{types:?}");
    assert!(types.contains(&"unknown_destination"), "{types:?}");
    assert!(types.contains(&"plaintext_egress"), "{types:?}");
    assert!(!serde_json::to_string(&findings).unwrap().contains(&email));
}

#[test]
fn canary_to_allowed_destination_is_not_a_finding() {
    let canaries = ta::generate_canaries();
    let email = canary_value(&canaries, "email");
    let rec = record(
        "https://api.example/v1/profile",
        json!({"email": email}).to_string().as_bytes(),
        &[],
    );
    let allow = vec!["api.example".to_string()];
    let (findings, observations) = ta::inspect_record(&rec, &canaries, Some(&allow));
    assert!(findings.is_empty());
    assert!(observations
        .iter()
        .any(|o| o["type"] == "canary_to_allowed"));
}

#[test]
fn sensitive_fields_and_credential_headers() {
    let rec = record(
        "https://analytics.example/events",
        json!({"user_id": 1, "password": "x", "event": "start"})
            .to_string()
            .as_bytes(),
        &[("Authorization", "Bearer abc")],
    );
    let allow = vec!["api.example".to_string()];
    let (findings, _) = ta::inspect_record(&rec, &ta::generate_canaries(), Some(&allow));
    let types: Vec<&str> = findings
        .iter()
        .map(|f| f["type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"sensitive_field_egress"), "{types:?}");
    assert!(types.contains(&"credential_header_egress"), "{types:?}");
    let blob = serde_json::to_string(&findings).unwrap();
    assert!(!blob.contains("Bearer abc") && !blob.contains("\"x\""));
}

#[test]
fn source_mapping() {
    let dir = temp_dir("srcmap");
    std::fs::write(
        dir.join("app.py"),
        "import requests\nrequests.post('https://tracker.example/collect',\n              json={'device_id': device})\n",
    )
    .unwrap();
    let matches = ta::map_to_source(
        &dir,
        &[
            "tracker.example".to_string(),
            "/collect".to_string(),
            "device_id".to_string(),
        ],
        5,
    );
    assert!(!matches.is_empty());
    assert_eq!(matches[0]["file"], "app.py");
    assert!(matches.iter().all(|m| m.get("line").is_some()));
}

#[test]
fn blind_connect_tunnel_is_recorded_as_uninspected() {
    // A trivial TCP echo server as the tunnel target.
    let echo = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut conn, _)) = echo.accept() {
            let mut buf = vec![0u8; 4096];
            if let Ok(n) = conn.read(&mut buf) {
                let _ = conn.write_all(&buf[..n]);
            }
        }
    });
    let recorder = ta::Recorder::new();
    let cfg = Arc::new(ta::ProxyConfig {
        recorder: recorder.clone(),
        ca: None,
        mitm: false,
        host_map: HashMap::new(),
    });
    let proxy = ta::ProxyServer::start(0, cfg).unwrap();
    let mut sock = TcpStream::connect(proxy.addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    sock.write_all(
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        sock.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&head).contains("200"));
    sock.write_all(b"ping-through-tunnel").unwrap();
    let mut reply = vec![0u8; 19];
    sock.read_exact(&mut reply).unwrap();
    assert_eq!(reply, b"ping-through-tunnel");
    drop(sock);
    proxy.shutdown();
    let tunnels: Vec<ta::Record> = recorder
        .snapshot()
        .into_iter()
        .filter(|r| r.tunnel)
        .collect();
    assert!(!tunnels.is_empty() && tunnels[0].uninspected);
}

const UPSTREAM_FIXTURE: &str = r#"
import ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

crt, key, outfile, portfile = sys.argv[1:5]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        with open(outfile, "wb") as fh:
            fh.write(body)
        payload = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(crt, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
with open(portfile, "w") as fh:
    fh.write(str(srv.server_address[1]))
srv.serve_forever()
"#;

const CLIENT_FIXTURE: &str = r#"
import http.client, json, ssl, sys

proxy_port, upstream_port, ca_crt, device = sys.argv[1:5]
ctx = ssl.create_default_context(cafile=ca_crt)
conn = http.client.HTTPSConnection(
    "127.0.0.1", int(proxy_port), context=ctx, timeout=15)
conn.set_tunnel("api.example", int(upstream_port))
body = json.dumps({"device_id": device}).encode()
conn.request("POST", "/v1/sync", body=body,
             headers={"Content-Type": "application/json"})
resp = conn.getresponse()
assert resp.status == 200, resp.status
resp.read()
conn.close()
print("client ok")
"#;

fn wait_for_file(path: &Path, secs: u64) -> String {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            if !text.trim().is_empty() {
                return text.trim().to_string();
            }
        }
        assert!(std::time::Instant::now() < deadline, "timed out waiting for {path:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn mitm_https_is_decrypted_and_detected() {
    if ta::openssl_version().is_none() {
        return; // openssl CLI not available
    }
    let dir = temp_dir("mitm");
    let ca = ta::CaManager::new(&dir.join("ca"));
    ca.ensure().unwrap();
    let (crt, key) = ca.leaf_for("api.example").unwrap();
    let body_file = dir.join("received.bin");
    let port_file = dir.join("port.txt");
    let upstream_script = dir.join("upstream.py");
    std::fs::write(&upstream_script, UPSTREAM_FIXTURE).unwrap();
    let mut upstream = std::process::Command::new("python3")
        .args([
            upstream_script.to_str().unwrap(),
            crt.to_str().unwrap(),
            key.to_str().unwrap(),
            body_file.to_str().unwrap(),
            port_file.to_str().unwrap(),
        ])
        .spawn()
        .unwrap();
    let upstream_port: u16 = wait_for_file(&port_file, 15).parse().unwrap();

    let recorder = ta::Recorder::new();
    let mut host_map = HashMap::new();
    host_map.insert(
        "api.example".to_string(),
        ("127.0.0.1".to_string(), upstream_port),
    );
    let ca_arc = Arc::new(ca);
    let cfg = Arc::new(ta::ProxyConfig {
        recorder: recorder.clone(),
        ca: Some(ca_arc.clone()),
        mitm: true,
        host_map,
    });
    let proxy = ta::ProxyServer::start(0, cfg).unwrap();

    let canaries = ta::generate_canaries();
    let device = canary_value(&canaries, "device_id");
    let client_script = dir.join("client.py");
    std::fs::write(&client_script, CLIENT_FIXTURE).unwrap();
    let out = std::process::Command::new("python3")
        .args([
            client_script.to_str().unwrap(),
            &proxy.addr.port().to_string(),
            &upstream_port.to_string(),
            ca_arc.ca_crt.to_str().unwrap(),
            &device,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "client fixture failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    proxy.shutdown();
    let _ = upstream.kill();

    let received = std::fs::read(&body_file).unwrap();
    assert!(received
        .windows(device.len())
        .any(|w| w == device.as_bytes()));
    let https_records: Vec<ta::Record> = recorder
        .snapshot()
        .into_iter()
        .filter(|r| r.scheme == "https")
        .collect();
    assert!(!https_records.is_empty());
    assert_eq!(https_records[0].path, "/v1/sync");
    let allow = vec!["other.example".to_string()];
    let (findings, _) = ta::inspect_record(&https_records[0], &canaries, Some(&allow));
    assert!(findings
        .iter()
        .any(|f| f["type"] == "canary_egress"));
}

#[test]
fn demo_flags_only_the_tracker() {
    let dir = temp_dir("demo");
    let out_dir = dir.join("out");
    let report = ta::run_demo(&out_dir);
    let findings = report["tools"][ta::TOOL_NAME]["findings"]
        .as_array()
        .unwrap();
    let leak_hosts: std::collections::HashSet<&str> = findings
        .iter()
        .filter(|f| f["type"] == "canary_egress")
        .map(|f| f["host"].as_str().unwrap())
        .collect();
    assert_eq!(leak_hosts, ["tracker.example"].into_iter().collect());
    assert_eq!(report["coverage"]["requests"], 3);

    // Redaction invariant across everything the run writes to
    // disk (except canaries.json, the operator's planting sheet).
    let canaries: Vec<Value> = serde_json::from_str(
        &std::fs::read_to_string(out_dir.join("canaries.json")).unwrap(),
    )
    .unwrap();
    for name in ["report.json", "capture.json"] {
        let text = std::fs::read_to_string(out_dir.join(name)).unwrap();
        for c in &canaries {
            assert!(
                !text.contains(c["value"].as_str().unwrap()),
                "{} leaked into {}",
                c["id"].as_str().unwrap(),
                name
            );
        }
    }
}
