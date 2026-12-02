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
