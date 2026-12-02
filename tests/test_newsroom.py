"""Newsroom tests: feed parsing, the draft/approve/render gate.

No network and no LLM: feeds are fixtures, and the model response
is a canned string in the documented ARTICLE/POST block format.
The key property under test is the lifecycle gate — a draft must
never reach the rendered site.
"""
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "newsroom"))

import newsroom  # noqa: E402

NOW = datetime(2026, 12, 2, 3, 0, tzinfo=timezone.utc)

RDF = """<?xml version="1.0" encoding="utf-8"?>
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
</rdf:RDF>"""

KEV = {"vulnerabilities": [
    {"cveID": "CVE-2026-0001", "vulnerabilityName": "Thing bug",
     "dateAdded": "2026-12-01", "shortDescription": "desc",
     "requiredAction": "patch it"},
    {"cveID": "CVE-2020-0002", "vulnerabilityName": "Ancient bug",
     "dateAdded": "2020-01-01", "shortDescription": "old",
     "requiredAction": "n/a"},
]}

RESPONSE = """<<<ARTICLE
# テスト記事

本文です。

## 出典

- https://example.jp/wr#1
ARTICLE>>>
<<<POST
テスト投稿です #セキュリティ
POST>>>"""


def test_parse_jpcert_rdf_keeps_only_recent():
    items = newsroom.parse_jpcert_rdf(
        RDF.encode(), NOW - timedelta(hours=24))
    assert [i["title"] for i in items] == ["Fresh alert"]
    assert items[0]["source"] == "JPCERT/CC"


def test_parse_kev_keeps_only_recent():
    items = newsroom.parse_kev(json.dumps(KEV).encode(),
                               NOW - timedelta(hours=48))
    assert len(items) == 1
    assert items[0]["title"].startswith("CVE-2026-0001")
    assert items[0]["action"] == "patch it"


def test_extract_section_between_anchors():
    page = ('<a name="1"></a><h3>【1】First</h3><p>body one</p>'
            '<a name="2"></a><h3>【2】Second</h3><p>body two</p>')
    s1 = newsroom.extract_section(page, "1")
    assert "body one" in s1 and "body two" not in s1
    assert newsroom.extract_section(page, "9") == ""


def test_parse_response_and_weighted_len():
    article, post = newsroom.parse_response(RESPONSE)
    assert article.startswith("# テスト記事")
    assert post.startswith("テスト投稿")
    assert newsroom.weighted_len("あ" * 10) == 20
    assert newsroom.weighted_len("abc") == 3


def test_draft_never_renders_until_approved(tmp_path):
    base = str(tmp_path)
    items = [{"url": "https://example.jp/wr#1"}]
    article_md, post_text = newsroom.parse_response(RESPONSE)
    art_path, post_path = newsroom.write_article(
        base, "2026-12-02", article_md, post_text, items)
    meta = newsroom.read_article(art_path)
    assert meta["status"] == "draft"
    assert meta["title"] == "テスト記事"
    assert meta["source"] == ["https://example.jp/wr#1"]
    post = json.load(open(post_path))
    assert post["status"] == "draft" and post["overlong"] is False

    args = SimpleNamespace(base=base)
    assert newsroom.cmd_render(args) == 0
    site = os.path.join(base, "site")
    assert os.path.exists(os.path.join(site, "index.html"))
    assert not os.path.exists(
        os.path.join(site, "2026-12-02-digest.html"))

    assert newsroom.cmd_approve(
        SimpleNamespace(base=base,
                        article="2026-12-02-digest.md")) == 0
    assert newsroom.cmd_render(args) == 0
    page = os.path.join(site, "2026-12-02-digest.html")
    assert os.path.exists(page)
    assert "テスト記事" in open(page, encoding="utf-8").read()
    post = json.load(open(post_path))
    assert post["status"] == "approved"


import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, HTTPServer  # noqa: E402


class _StubLLM(BaseHTTPRequestHandler):
    seen = {}

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen = {"path": self.path,
                           "auth": self.headers.get("Authorization"),
                           "json": json.loads(body)}
        payload = json.dumps({"choices": [{"message": {
            "content": RESPONSE}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *a):
        pass


def test_draft_talks_to_any_openai_compatible_endpoint(
        tmp_path, monkeypatch):
    server = HTTPServer(("127.0.0.1", 0), _StubLLM)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}/v1"
        monkeypatch.setenv("NEWSROOM_LLM_BASE_URL", base)
        monkeypatch.setenv("NEWSROOM_LLM_MODEL", "in-house-model")
        monkeypatch.setenv("NEWSROOM_LLM_API_KEY", "test-key")
        items_path = tmp_path / "items.json"
        items_path.write_text(json.dumps({"items": [{
            "source": "JPCERT/CC", "title": "t", "url": "https://e.jp",
            "published": "2026-12-02", "summary": "s"}]}),
            encoding="utf-8")
        out = tmp_path / "response.txt"
        rc = newsroom.cmd_draft(SimpleNamespace(
            items=str(items_path), max_items=4, out=str(out),
            base=str(tmp_path)))
        assert rc == 0
        assert out.read_text(encoding="utf-8") == RESPONSE
        seen = _StubLLM.seen
        assert seen["path"] == "/v1/chat/completions"
        assert seen["auth"] == "Bearer test-key"
        assert seen["json"]["model"] == "in-house-model"
        prompt_sent = seen["json"]["messages"][0]["content"]
        assert "https://e.jp" in prompt_sent
    finally:
        server.shutdown()


def test_draft_refuses_without_endpoint_config(tmp_path, monkeypatch):
    monkeypatch.delenv("NEWSROOM_LLM_BASE_URL", raising=False)
    monkeypatch.delenv("NEWSROOM_LLM_MODEL", raising=False)
    rc = newsroom.cmd_draft(SimpleNamespace(
        items="unused", max_items=4, out=None, base=str(tmp_path)))
    assert rc == 1
