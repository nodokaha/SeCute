//! Ports of tests/test_newsroom.py: feed parsing and the
//! draft/approve/render lifecycle gate — a draft must never reach
//! the rendered site.

use secute_newsroom as nr;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

const RDF: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
xmlns="http://purl.org/rss/1.0/"
xmlns:dc="http://purl.org/dc/elements/1.1/">
<item rdf:about="https://example.jp/wr#1">
<title>Fresh alert</title><link>https://example.jp/wr#1</link>
<description>Fresh alert</description>
<dc:date>2026-12-02T09:00:00+09:00</dc:date></item>
<item rdf:about="https://example.jp/old">
<title>Old alert</title><link>https://example.jp/old</link>
<description>Old alert</description>
<dc:date>2026-11-20T09:00:00+09:00</dc:date></item>
</rdf:RDF>"#;

fn kev_json() -> String {
json!({"vulnerabilities": [
{"cveID": "CVE-2026-0001", "vulnerabilityName": "Thing bug",
"dateAdded": "2026-12-01", "shortDescription": "desc",
"requiredAction": "patch it"},
{"cveID": "CVE-2020-0002", "vulnerabilityName": "Ancient bug",
"dateAdded": "2020-01-01", "shortDescription": "old",
"requiredAction": "n/a"},
]})
.to_string()
}

const RESPONSE: &str = "<<<ARTICLE\n# テスト記事\n\n本文です。\n\n## 出典\n\n- https://example.jp/wr#1\nARTICLE>>>\n<<<POST\nテスト投稿です #セキュリティ\nPOST>>>";

fn now_epoch() -> i64 {
// 2026-12-02T03:00:00Z, the Python test's NOW.
nr::days_from_civil(2026, 12, 2) * 86_400 + 3 * 3600
}

fn temp_base(tag: &str) -> PathBuf {
let dir = std::env::temp_dir().join(format!(
"secute-newsroom-test-{}-{}",
std::process::id(),
tag
));
let _ = std::fs::remove_dir_all(&dir);
std::fs::create_dir_all(&dir).unwrap();
dir
}

#[test]
fn parse_jpcert_rdf_keeps_only_recent() {
let items = nr::parse_jpcert_rdf(RDF.as_bytes(), now_epoch() - 24 * 3600).unwrap();
let titles: Vec<&str> = items
.iter()
.map(|i| i["title"].as_str().unwrap())
.collect();
assert_eq!(titles, ["Fresh alert"]);
assert_eq!(items[0]["source"], "JPCERT/CC");
}

#[test]
fn parse_kev_keeps_only_recent() {
let items = nr::parse_kev(kev_json().as_bytes(), now_epoch() - 48 * 3600).unwrap();
assert_eq!(items.len(), 1);
assert!(items[0]["title"].as_str().unwrap().starts_with("CVE-2026-0001"));
assert_eq!(items[0]["action"], "patch it");
}

#[test]
fn extract_section_between_anchors() {
let page = "<a name=\"1\"></a><h3>First</h3><p>body one</p>\
<a name=\"2\"></a><h3>Second</h3><p>body two</p>";
let s1 = nr::extract_section(page, "1");
assert!(s1.contains("body one") &&!s1.contains("body two"), "{s1}");
assert_eq!(nr::extract_section(page, "9"), "");
}

#[test]
fn parse_response_and_weighted_len() {
let (article, post) = nr::parse_response(RESPONSE).unwrap();
assert!(article.starts_with("# テスト記事"));
assert!(post.starts_with("テスト投稿"));
assert_eq!(nr::weighted_len(&"あ".repeat(10)), 20);
assert_eq!(nr::weighted_len("abc"), 3);
}

#[test]
fn draft_never_renders_until_approved() {
let base = temp_base("lifecycle");
let items = vec![json!({"url": "https://example.jp/wr#1"})];
let (article_md, post_text) = nr::parse_response(RESPONSE).unwrap();
let (art_path, post_path) =
nr::write_article(&base, "2026-12-02", &article_md, &post_text, &items);
let meta = nr::read_article(&art_path);
assert_eq!(meta["status"], "draft");
assert_eq!(meta["title"], "テスト記事");
assert_eq!(meta["source"], json!(["https://example.jp/wr#1"]));
let post: Value =
serde_json::from_str(&std::fs::read_to_string(&post_path).unwrap()).unwrap();
assert_eq!(post["status"], "draft");
assert_eq!(post["overlong"], false);

assert_eq!(nr::cmd_render(&base), 0);
let site = base.join("site");
assert!(site.join("index.html").exists());
assert!(!site.join("2026-12-02-digest.html").exists());

assert_eq!(nr::cmd_approve(&base, "2026-12-02-digest.md"), 0);
assert_eq!(nr::cmd_render(&base), 0);
let page = site.join("2026-12-02-digest.html");
assert!(page.exists());
assert!(std::fs::read_to_string(&page)
.unwrap()
.contains("テスト記事"));
let post: Value =
serde_json::from_str(&std::fs::read_to_string(&post_path).unwrap()).unwrap();
assert_eq!(post["status"], "approved");
}

struct StubSeen {
path: String,
auth: Option<String>,
body: Value,
}

fn serve_llm_once() -> (u16, std::sync::Arc<Mutex<Option<StubSeen>>>) {
let listener = TcpListener::bind("127.0.0.1:0").unwrap();
let port = listener.local_addr().unwrap().port();
let seen = std::sync::Arc::new(Mutex::new(None));
let seen2 = seen.clone();
std::thread::spawn(move || {
if let Ok((mut stream, _)) = listener.accept() {
let mut raw = Vec::new();
let mut buf = [0u8; 8192];
let mut content_length = 0usize;
loop {
let n = stream.read(&mut buf).unwrap_or(0);
if n == 0 {
break;
}
raw.extend_from_slice(&buf[..n]);
let text = String::from_utf8_lossy(&raw).into_owned();
if let Some(idx) = text.find("\r\n\r\n") {
for line in text[..idx].lines() {
if line.to_lowercase().starts_with("content-length:") {
content_length = line[15..].trim().parse().unwrap_or(0);
}
}
if text.len() - (idx + 4) >= content_length {
let request_line = text.lines().next().unwrap_or("").to_string();
let path = request_line
.split_whitespace()
.nth(1)
.unwrap_or("")
.to_string();
let auth = text[..idx].lines().find_map(|l| {
let lower = l.to_lowercase();
lower
.starts_with("authorization:")
.then(|| l[14..].trim().to_string())
});
let body: Value = serde_json::from_str(&text[idx + 4..])
.unwrap_or(Value::Null);
*seen2.lock().unwrap() =
Some(StubSeen { path, auth, body});
break;
}
}
}
let payload = json!({"choices": [{"message": {"content": RESPONSE}}]})
.to_string();
let resp = format!(
"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
payload.len(),
payload
);
let _ = stream.write_all(resp.as_bytes());
}
});
(port, seen)
}

#[test]
fn draft_talks_to_any_openai_compatible_endpoint() {
let _guard = ENV_LOCK.lock().unwrap();
let (port, seen) = serve_llm_once();
let base_dir = temp_base("draft");
std::env::set_var(
"NEWSROOM_LLM_BASE_URL",
format!("http://127.0.0.1:{port}/v1"),
);
std::env::set_var("NEWSROOM_LLM_MODEL", "in-house-model");
std::env::set_var("NEWSROOM_LLM_API_KEY", "test-key");
let items_path = base_dir.join("items.json");
std::fs::write(
&items_path,
json!({"items": [{
"source": "JPCERT/CC", "title": "t", "url": "https://e.jp",
"published": "2026-12-02", "summary": "s"}]})
.to_string(),
)
.unwrap();
let out = base_dir.join("response.txt");
let rc = nr::cmd_draft(&base_dir, &items_path, 4, Some(&out));
assert_eq!(rc, 0);
assert_eq!(std::fs::read_to_string(&out).unwrap(), RESPONSE);
let seen = seen.lock().unwrap();
let seen = seen.as_ref().unwrap();
assert_eq!(seen.path, "/v1/chat/completions");
assert_eq!(seen.auth.as_deref(), Some("Bearer test-key"));
assert_eq!(seen.body["model"], "in-house-model");
let prompt_sent = seen.body["messages"][0]["content"].as_str().unwrap();
assert!(prompt_sent.contains("https://e.jp"));
std::env::remove_var("NEWSROOM_LLM_BASE_URL");
std::env::remove_var("NEWSROOM_LLM_MODEL");
std::env::remove_var("NEWSROOM_LLM_API_KEY");
}

#[test]
fn draft_refuses_without_endpoint_config() {
let _guard = ENV_LOCK.lock().unwrap();
std::env::remove_var("NEWSROOM_LLM_BASE_URL");
std::env::remove_var("NEWSROOM_LLM_MODEL");
let base_dir = temp_base("draftrefuse");
let rc = nr::cmd_draft(&base_dir, &base_dir.join("unused"), 4, None);
assert_eq!(rc, 1);
}
