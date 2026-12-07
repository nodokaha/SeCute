//! Bin profile (docs/plan-binary-analysis.md): bundle contract,
//! selector, analysis intake, citation verification, and the
//! run_bin report. Everything runs on fabricated bundles and a
//! fabricated ELF header — no container, no LLM (except one stub
//! HTTP server for the reader), and the target is never executed.

use secute_harness as h;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "secute-bin-test-{}-{}",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Minimal x86-64 ELF header: enough for the harness's own gate
/// (magic, 64-bit class, machine 0x3e). Not a runnable program.
fn fake_elf(dir: &std::path::Path) -> PathBuf {
    let mut hdr = vec![0u8; 64];
    hdr[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    hdr[4] = 2; // 64-bit
    hdr[5] = 1; // little-endian
    hdr[6] = 1; // version
    hdr[16] = 2; // ET_EXEC
    hdr[18] = 0x3e; // x86-64
    let path = dir.join("target.bin");
    std::fs::write(&path, &hdr).unwrap();
    path
}

fn canned_bundle() -> String {
    json!({
        "kind": "secute-analysis-bundle",
        "schema_version": 1,
        "engine": {"name": "ghidra", "version": "12.1.4"},
        "binary": {"name": "bin-control", "format": "ELF", "arch": "x86:LE:64:default"},
        "entry": "0x4011a8",
        "functions": [
            {
                "address": "0x401126", "name": "copy_input", "size": 45,
                "decompile": "void copy_input(char *input){ char buf[32]; strcpy(buf, input); puts(buf); }",
                "calls": [{"name": "strcpy", "address": "0x401030"}, {"name": "puts", "address": "0x401040"}],
                "strings": [],
                "imports": ["strcpy", "puts"]
            },
            {
                "address": "0x401153", "name": "checksum", "size": 43,
                "decompile": "uint checksum(uchar *p, long n){ uint s = 0; for (long i = 0; i < n; i++) s = s * 31 + p[i]; return s; }",
                "calls": [], "strings": [], "imports": []
            },
            {
                "address": "0x40117e", "name": "check_login", "size": 42,
                "decompile": "int check_login(char *pw){ return strcmp(pw, \"hardcoded-password: Tempest-7429\") == 0; }",
                "calls": [{"name": "strcmp", "address": "0x401050"}],
                "strings": [{"address": "0x402008", "value": "hardcoded-password: Tempest-7429"}],
                "imports": ["strcmp"]
            },
            {
                "address": "0x4011a8", "name": "main", "size": 60,
                "decompile": "int main(int argc, char **argv){ copy_input(argv[1]); return 0; }",
                "calls": [
                    {"name": "copy_input", "address": "0x401126"},
                    {"name": "checksum", "address": "0x401153"},
                    {"name": "check_login", "address": "0x40117e"}
                ],
                "strings": [{"address": "0x402030", "value": "usage: bin-control <name>"}],
                "imports": []
            }
        ],
        "strings": [
            {"address": "0x402008", "value": "hardcoded-password: Tempest-7429"},
            {"address": "0x402030", "value": "usage: bin-control <name>"}
        ],
        "imports": [
            {"name": "strcpy", "address": "0x401030"},
            {"name": "puts", "address": "0x401040"},
            {"name": "strcmp", "address": "0x401050"}
        ]
    })
    .to_string()
}

fn good_analyses() -> String {
    json!({
        "analyses": [
            {
                "address": "0x401126",
                "suggested_name": "copy_input_unbounded",
                "summary": "Copies its argument into a 32-byte stack buffer with strcpy.",
                "claims": [
                    {"kind": "suspicion", "text": "strcpy into a fixed 32-byte buffer; longer input overflows it.",
                     "cwe": "CWE-121",
                     "evidence": [{"type": "call", "value": "strcpy"}, {"type": "address", "value": "0x401126"}]}
                ]
            },
            {
                "address": "0x40117e",
                "summary": "Compares the supplied password against a built-in string.",
                "claims": [
                    {"kind": "suspicion", "text": "The expected password is a hardcoded string in the binary.",
                     "cwe": "CWE-798",
                     "evidence": [{"type": "string", "value": "hardcoded-password: Tempest-7429"}]},
                    {"kind": "behavior", "text": "Comparison is done with strcmp.",
                     "evidence": [{"type": "call", "value": "strcmp"}]}
                ]
            },
            {
                "address": "0x401153",
                "summary": "Computes a simple polynomial rolling checksum over a byte buffer.",
                "claims": [
                    {"kind": "behavior", "text": "The function at this address is the checksum routine.",
                     "evidence": [{"type": "address", "value": "0x401153"}]}
                ]
            }
        ]
    })
    .to_string()
}

fn run_with(tag: &str, bundle: Option<String>, analyses: Option<String>) -> (Value, PathBuf) {
    let dir = temp_dir(tag);
    let target = fake_elf(&dir);
    let bundle_path = bundle.map(|text| {
        let p = dir.join("bundle.json");
        std::fs::write(&p, text).unwrap();
        p
    });
    let analyses_dir = analyses.map(|text| {
        let d = dir.join("analyses");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("analyses.json"), text).unwrap();
        d
    });
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let opts = h::BinOptions {
        bundle: bundle_path,
        analyses: analyses_dir,
        queue_limit: 50,
        timeout: 60,
    };
    let outcome = h::run_bin(&target, &out_dir, &opts, None);
    (outcome.report, out_dir)
}

fn function_status(report: &Value, address: &str) -> String {
    report["binary_analysis"]["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["address"].as_str() == Some(address))
        .map(|f| f["status"].as_str().unwrap_or("").to_string())
        .unwrap_or_else(|| "missing".into())
}

#[test]
fn address_normalization() {
    assert_eq!(h::normalize_address("0x401126"), Some(0x401126));
    assert_eq!(h::normalize_address("401126"), Some(0x401126));
    assert_eq!(h::normalize_address("00401126"), Some(0x401126));
    assert_eq!(h::normalize_address(" 0X401126 "), Some(0x401126));
    assert_eq!(h::normalize_address("main"), None);
    assert_eq!(h::normalize_address(""), None);
    assert_eq!(h::normalize_address("0x"), None);
}

#[test]
fn bundle_contract() {
    let b = h::parse_bundle(&canned_bundle()).unwrap();
    assert_eq!(b.functions.len(), 4);
    assert_eq!(b.functions[0].name, "copy_input");
    assert_eq!(b.entry, Some(0x4011a8));
    // Wrong kind, missing functions, bad address: all rejected.
    assert!(h::parse_bundle("{\"kind\": \"other\", \"functions\": []}").is_err());
    assert!(h::parse_bundle("{\"kind\": \"secute-analysis-bundle\"}").is_err());
    assert!(h::parse_bundle(
        "{\"kind\": \"secute-analysis-bundle\", \"functions\": [{\"address\": \"zz\", \"name\": \"f\"}]}"
    )
    .is_err());
    assert!(h::parse_bundle("not json").is_err());
}

#[test]
fn selector_ranks_danger_first_and_caps() {
    let b = h::parse_bundle(&canned_bundle()).unwrap();
    let queue = h::select_queue(&b, 50);
    let order: Vec<String> = queue
        .iter()
        .map(|&i| h::format_address(b.functions[i].address))
        .collect();
    // strcpy (10) > main entry (5) > password string (3) > checksum (0)
    assert_eq!(
        order,
        vec!["0x401126", "0x4011a8", "0x40117e", "0x401153"]
    );
    let capped = h::select_queue(&b, 2);
    assert_eq!(capped.len(), 2);
    assert_eq!(b.functions[capped[0]].name, "copy_input");
}

#[test]
fn analysis_contract() {
    let doc: Value = serde_json::from_str(&good_analyses()).unwrap();
    let rec = h::validate_analysis(&doc["analyses"][0]).unwrap();
    assert_eq!(rec.address, 0x401126);
    assert_eq!(rec.claims.len(), 1);
    // Bad kind, missing summary, bad evidence type: all invalid.
    let bad_kind = json!({"address": "0x401126", "summary": "x",
        "claims": [{"kind": "fact", "text": "t", "evidence": []}]});
    assert!(h::validate_analysis(&bad_kind).is_err());
    let no_summary = json!({"address": "0x401126", "claims": []});
    assert!(h::validate_analysis(&no_summary).is_err());
    let bad_ev = json!({"address": "0x401126", "summary": "x",
        "claims": [{"kind": "behavior", "text": "t",
                     "evidence": [{"type": "guess", "value": "v"}]}]});
    assert!(h::validate_analysis(&bad_ev).is_err());
}

#[test]
fn good_analyses_are_cited_and_run_is_partial() {
    let (report, out_dir) = run_with(
        "good",
        Some(canned_bundle()),
        Some(good_analyses()),
    );
    assert_eq!(function_status(&report, "0x401126"), "cited");
    assert_eq!(function_status(&report, "0x40117e"), "cited");
    assert_eq!(function_status(&report, "0x401153"), "cited");
    // main was queued but nobody read it: the run must not look complete.
    assert_eq!(function_status(&report, "0x4011a8"), "no_analysis");
    assert_eq!(report["status"].as_str().unwrap(), "partial");
    assert_eq!(
        report["coverage"]["binary"]["status"].as_str().unwrap(),
        "partial"
    );
    assert_eq!(report["coverage"]["binary"]["cited"].as_u64().unwrap(), 3);
    assert_eq!(
        report["binary_analysis"]["summary"]["cited"].as_u64().unwrap(),
        3
    );
    assert!(out_dir.join("report.json").exists());
}

#[test]
fn wrong_citation_is_drifted() {
    let mut doc: Value = serde_json::from_str(&good_analyses()).unwrap();
    doc["analyses"][0]["claims"][0]["evidence"][1]["value"] =
        Value::String("0x409999".into());
    let (report, _) = run_with(
        "drifted",
        Some(canned_bundle()),
        Some(doc.to_string()),
    );
    assert_eq!(function_status(&report, "0x401126"), "citation_drifted");
    // The other functions are unaffected.
    assert_eq!(function_status(&report, "0x401153"), "cited");
}

#[test]
fn claim_without_citation_is_uncited() {
    let analyses = json!({
        "analyses": [
            {"address": "0x401153", "summary": "A checksum, trust me.",
             "claims": [{"kind": "behavior", "text": "It checksums.", "evidence": []}]}
        ]
    });
    let (report, _) = run_with(
        "uncited",
        Some(canned_bundle()),
        Some(analyses.to_string()),
    );
    assert_eq!(function_status(&report, "0x401153"), "uncited");
}

#[test]
fn malformed_record_is_analysis_invalid() {
    let analyses = json!({
        "analyses": [
            {"address": "0x401153", "claims": "not-an-array"}
        ]
    });
    let (report, _) = run_with(
        "invalid",
        Some(canned_bundle()),
        Some(analyses.to_string()),
    );
    assert_eq!(function_status(&report, "0x401153"), "analysis_invalid");
}

#[test]
fn no_ai_source_is_not_configured() {
    let (report, _) = run_with("noconfig", Some(canned_bundle()), None);
    assert_eq!(function_status(&report, "0x401126"), "not_configured");
    assert_eq!(
        report["binary_analysis"]["ai_source"]["kind"].as_str().unwrap(),
        "none"
    );
    assert_eq!(report["status"].as_str().unwrap(), "partial");
}

#[test]
fn fully_cited_single_function_is_complete() {
    let bundle = json!({
        "kind": "secute-analysis-bundle", "schema_version": 1,
        "engine": {"name": "ghidra", "version": "12.1.4"},
        "functions": [
            {"address": "0x401126", "name": "copy_input",
             "decompile": "void copy_input(char *i){ char b[32]; strcpy(b, i); }",
             "calls": [{"name": "strcpy", "address": "0x401030"}],
             "strings": [], "imports": ["strcpy"]}
        ],
        "strings": [], "imports": [{"name": "strcpy", "address": "0x401030"}]
    });
    let analyses = json!({
        "analyses": [
            {"address": "0x401126", "summary": "strcpy into a stack buffer.",
             "claims": [{"kind": "suspicion", "text": "Unbounded copy.", "cwe": "CWE-121",
                         "evidence": [{"type": "call", "value": "strcpy"}]}]}
        ]
    });
    let dir = temp_dir("complete");
    let target = fake_elf(&dir);
    let bundle_path = dir.join("bundle.json");
    std::fs::write(&bundle_path, bundle.to_string()).unwrap();
    let adir = dir.join("analyses");
    std::fs::create_dir_all(&adir).unwrap();
    std::fs::write(adir.join("analyses.json"), analyses.to_string()).unwrap();
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let outcome = h::run_bin(
        &target,
        &out_dir,
        &h::BinOptions {
            bundle: Some(bundle_path),
            analyses: Some(adir),
            queue_limit: 50,
            timeout: 60,
        },
        None,
    );
    assert_eq!(outcome.report["status"].as_str().unwrap(), "complete");
    assert_eq!(
        outcome.report["coverage"]["binary"]["status"].as_str().unwrap(),
        "scanned"
    );
    assert_eq!(outcome.exit_code, 0);
}

#[test]
fn queue_limit_leaves_functions_not_covered() {
    let dir = temp_dir("qlimit");
    let target = fake_elf(&dir);
    let bundle_path = dir.join("bundle.json");
    std::fs::write(&bundle_path, canned_bundle()).unwrap();
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let outcome = h::run_bin(
        &target,
        &out_dir,
        &h::BinOptions {
            bundle: Some(bundle_path),
            analyses: None,
            queue_limit: 2,
            timeout: 60,
        },
        None,
    );
    assert_eq!(
        outcome.report["coverage"]["binary"]["not_covered"].as_u64().unwrap(),
        2
    );
    assert_eq!(
        outcome.report["binary_analysis"]["summary"]["not_covered"]
            .as_u64()
            .unwrap(),
        2
    );
}

#[test]
fn non_elf_target_fails_honestly() {
    let dir = temp_dir("nonelf");
    let target = dir.join("script.sh");
    std::fs::write(&target, "#!/bin/sh\necho hi\n").unwrap();
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let outcome = h::run_bin(
        &target,
        &out_dir,
        &h::BinOptions {
            bundle: None,
            analyses: None,
            queue_limit: 50,
            timeout: 60,
        },
        None,
    );
    assert_eq!(outcome.report["status"].as_str().unwrap(), "failed");
    assert_eq!(
        outcome.report["binary_analysis"]["engine"]["status"]
            .as_str()
            .unwrap(),
        "invalid"
    );
    assert_eq!(outcome.exit_code, 1);
}

#[test]
fn bundle_for_a_different_binary_is_invalid() {
    let mut bundle: Value = serde_json::from_str(&canned_bundle()).unwrap();
    bundle["binary"]["sha256"] =
        Value::String("0".repeat(64));
    let (report, _) = run_with("shamismatch", Some(bundle.to_string()), None);
    assert_eq!(report["status"].as_str().unwrap(), "failed");
    assert_eq!(
        report["binary_analysis"]["engine"]["status"].as_str().unwrap(),
        "invalid"
    );
}

#[test]
fn rev_run_args_are_isolated() {
    let args = h::rev_run_args("/tgt/fw.bin", "/out", "secute-rev-x");
    let joined = args.join(" ");
    assert!(joined.contains("--network none"), "{joined}");
    assert!(joined.contains("--cap-drop ALL"), "{joined}");
    assert!(joined.contains("no-new-privileges"), "{joined}");
    assert!(joined.contains("/tgt/fw.bin:/target/input:ro"), "{joined}");
    assert!(joined.contains("/out:/out"), "{joined}");
    assert!(args.last().map(String::as_str) == Some(h::REV_IMAGE));
}

/// Serve one canned chat completion over HTTP and return the
/// base URL. The canned content is a valid record for the single
/// function of the LLM test bundle.
fn stub_llm() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        // Read headers, then the Content-Length body.
        let mut content_length = 0usize;
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if content_length == 0 {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
                    for line in head.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if buf.len() >= pos + 4 + content_length {
                        break;
                    }
                }
            } else if buf.len() >= content_length {
                break;
            }
        }
        let record = json!({
            "address": "0x401126",
            "summary": "strcpy into a stack buffer.",
            "claims": [{"kind": "suspicion", "text": "Unbounded copy.", "cwe": "CWE-121",
                        "evidence": [{"type": "call", "value": "strcpy"}]}]
        });
        let payload = json!({
            "choices": [{"message": {"content": record.to_string()}}]
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    });
    format!("http://127.0.0.1:{port}/v1")
}

#[test]
fn llm_reader_flows_through_the_same_verdicts() {
    let base_url = stub_llm();
    let bundle = json!({
        "kind": "secute-analysis-bundle", "schema_version": 1,
        "engine": {"name": "ghidra", "version": "12.1.4"},
        "functions": [
            {"address": "0x401126", "name": "copy_input",
             "decompile": "void copy_input(char *i){ char b[32]; strcpy(b, i); }",
             "calls": [{"name": "strcpy", "address": "0x401030"}],
             "strings": [], "imports": ["strcpy"]}
        ],
        "strings": [], "imports": [{"name": "strcpy", "address": "0x401030"}]
    });
    let dir = temp_dir("llm");
    let target = fake_elf(&dir);
    let bundle_path = dir.join("bundle.json");
    std::fs::write(&bundle_path, bundle.to_string()).unwrap();
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let cfg = h::LlmConfig {
        base_url,
        model: "stub-model".into(),
        api_key: Some(String::new()),
    };
    let outcome = h::run_bin(
        &target,
        &out_dir,
        &h::BinOptions {
            bundle: Some(bundle_path),
            analyses: None,
            queue_limit: 50,
            timeout: 60,
        },
        Some(&cfg),
    );
    assert_eq!(
        outcome.report["binary_analysis"]["ai_source"]["kind"]
            .as_str()
            .unwrap(),
        "llm"
    );
    assert_eq!(function_status(&outcome.report, "0x401126"), "cited");
    assert_eq!(outcome.report["status"].as_str().unwrap(), "complete");
}
