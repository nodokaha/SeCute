#!/usr/bin/env python3
"""SeCute newsroom: turn public security news into published writing.

Pipeline: collect -> prompt -> (external LLM) -> save -> approve ->
render / post queue. See docs/plan-newsroom.md for the design.

The drafting step is deliberately split in two. `prompt` builds the
exact text to give a model; `save` files what the model returned.
This tool never holds API credentials: any OpenAI-compatible model,
a connector, or a human can produce the draft between the two steps.

Articles are born with status "draft". Only a human flipping them
to "approved" makes them eligible for rendering and posting.
Nothing here publishes or posts on its own.

Standard library only.
"""
import argparse
import html
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

JPCERT_RSS = "https://www.jpcert.or.jp/rss/jpcert.rdf"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
KEV_CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

USER_AGENT = "SeCute-newsroom (public security news collector)"


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


# ---------------------------------------------------------------- collect

def parse_jpcert_rdf(data, since):
    """RSS 1.0: items are siblings of channel, namespaced."""
    ns = {"rss": "http://purl.org/rss/1.0/",
          "dc": "http://purl.org/dc/elements/1.1/"}
    root = ET.fromstring(data)
    items = []
    for el in root.findall("rss:item", ns):
        date_s = el.findtext("dc:date", "", ns)
        try:
            when = datetime.fromisoformat(date_s.replace("Z", "+00:00"))
        except ValueError:
            continue
        if when < since:
            continue
        items.append({
            "source": "JPCERT/CC",
            "title": (el.findtext("rss:title", "", ns) or "").strip(),
            "url": (el.findtext("rss:link", "", ns) or "").strip(),
            "published": when.isoformat(),
            "summary": (el.findtext("rss:description", "", ns)
                        or "").strip(),
        })
    return items


def parse_kev(data, since):
    feed = json.loads(data)
    items = []
    for v in feed.get("vulnerabilities", []):
        try:
            added = datetime.fromisoformat(v.get("dateAdded", ""))
        except ValueError:
            continue
        if added.replace(tzinfo=timezone.utc) < since:
            continue
        items.append({
            "source": "CISA KEV",
            "title": (f"{v.get('cveID', '')}: {v.get('vulnerabilityName', '')}"
                      ).strip(),
            "url": KEV_CATALOG,
            "published": added.date().isoformat(),
            "summary": (v.get("shortDescription", "") or "").strip(),
            "action": (v.get("requiredAction", "") or "").strip(),
        })
    return items


def strip_tags(page):
    text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", page,
                  flags=re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def extract_section(page, anchor):
    """Weekly Report pages carry one <a name="N"> section per item."""
    m = re.search(rf'name="{re.escape(anchor)}"', page)
    if not m:
        return ""
    start = page.find(">", m.start())
    rest = page[start + 1:] if start != -1 else page[m.start():]
    nxt = re.search(r'<a name="\d+"', rest[10:])
    seg = rest[:nxt.start() + 10] if nxt else rest[:8000]
    return strip_tags(seg)[:900]


def enrich_jpcert(items):
    """The JPCERT RSS carries titles only. Fetch each linked page
    once and replace the summary with the item's actual section
    text, so the drafter has substance to work with. Failures keep
    the original summary."""
    pages = {}
    for it in items:
        if it["source"] != "JPCERT/CC" or "#" not in it["url"]:
            continue
        base, anchor = it["url"].split("#", 1)
        if base not in pages:
            if len(pages) >= 3:
                continue
            try:
                pages[base] = fetch(base).decode("utf-8", "replace")
            except Exception:
                pages[base] = None
        if pages.get(base):
            section = extract_section(pages[base], anchor)
            if len(section) > len(it["summary"]):
                it["summary"] = section
    return items


def cmd_collect(args):
    since = datetime.now(timezone.utc) - timedelta(hours=args.hours)
    items, errors = [], []
    for name, url, parser in (
            ("JPCERT/CC", JPCERT_RSS, parse_jpcert_rdf),
            ("CISA KEV", KEV_URL, parse_kev)):
        try:
            items.extend(parser(fetch(url), since))
        except Exception as exc:  # a dead feed must not kill the run
            errors.append({"feed": name, "error": str(exc)})
    items = enrich_jpcert(items)
    items.sort(key=lambda i: i["published"], reverse=True)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"collected_at": datetime.now(timezone.utc).isoformat(),
                   "items": items, "errors": errors}, f,
                  ensure_ascii=False, indent=2)
    print(f"collected {len(items)} item(s) -> {args.out}")
    for e in errors:
        print(f"warning: feed {e['feed']} failed: {e['error']}",
              file=sys.stderr)
    return 0


# ---------------------------------------------------------------- prompt

PROMPT_TEMPLATE = """\
あなたは一般向けセキュリティニュースの書き手です。以下の素材だけを
使って、今日のまとめ記事を Markdown で書いてください。

ルール:
- 素材に書かれた事実だけを使う。数字・製品名・バージョンは素材の
  表記をそのまま写す
- 推測や、素材にない背景説明を足さない
- 煽らない。恐怖ではなく「何をすればいいか」を伝える
- 構成: 見出し(#) → 導入2〜3文 → 項目ごとに小見出し(##)で
  「何が起きたか／誰に関係するか／何をすればいいか」→
  最後に「出典」として素材のURLを列挙
- 記事の最後に「（この記事はAIが下書きし、公開前に人間が確認しています）」
  と1行入れる

あわせて、X（旧Twitter）への投稿文も1つ作ってください。
- 140字程度まで。記事の要点と「詳しくは記事で」の一言、出典ではなく
  記事への言及として書く（URLは後から付けるので入れない）
- ハッシュタグは #セキュリティ を1つだけ

出力は必ず次の形式で:
<<<ARTICLE
（記事の Markdown 全文）
ARTICLE>>>
<<<POST
（投稿文）
POST>>>

素材:
{items}
"""


def build_prompt(items):
    blocks = []
    for i, it in enumerate(items, 1):
        block = (f"[{i}] {it['source']} / {it['published']}\n"
                 f"タイトル: {it['title']}\nURL: {it['url']}\n"
                 f"概要: {it['summary']}")
        if it.get("action"):
            block += f"\n求められる対応: {it['action']}"
        blocks.append(block)
    return PROMPT_TEMPLATE.format(items="\n\n".join(blocks))


def load_items(path, max_items):
    with open(path, encoding="utf-8") as f:
        return json.load(f)["items"][:max_items]


def cmd_prompt(args):
    items = load_items(args.items, args.max_items)
    if not items:
        print("no items collected; nothing to draft", file=sys.stderr)
        return 1
    text = build_prompt(items)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"prompt for {len(items)} item(s) -> {args.out}")
    else:
        print(text)
    return 0


# ---------------------------------------------------------------- draft
# Bring-your-own AI: any OpenAI-compatible chat completions endpoint
# works — a cloud API, a company-operated AI, or a self-hosted model
# (vLLM / llama.cpp / Ollama). Configured purely by environment:
#   NEWSROOM_LLM_BASE_URL  e.g. https://api.example.com/v1
#   NEWSROOM_LLM_MODEL     model name the endpoint serves
#   NEWSROOM_LLM_API_KEY   optional; many in-house endpoints need none
# The key is read from the environment at call time and never stored.

def chat_completion(base_url, model, api_key, prompt, timeout=300):
    url = base_url.rstrip("/") + "/chat/completions"
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        **({"Authorization": f"Bearer {api_key}"} if api_key else {}),
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.load(resp)
    return data["choices"][0]["message"]["content"]


def cmd_draft(args):
    base_url = os.environ.get("NEWSROOM_LLM_BASE_URL", "")
    model = os.environ.get("NEWSROOM_LLM_MODEL", "")
    if not base_url or not model:
        print("set NEWSROOM_LLM_BASE_URL and NEWSROOM_LLM_MODEL "
              "(any OpenAI-compatible endpoint, including your own)",
              file=sys.stderr)
        return 1
    items = load_items(args.items, args.max_items)
    if not items:
        print("no items collected; nothing to draft", file=sys.stderr)
        return 1
    content = chat_completion(base_url, model,
                              os.environ.get("NEWSROOM_LLM_API_KEY"),
                              build_prompt(items))
    out = args.out or os.path.join(args.base, "work", "response.txt")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"draft response from {model} -> {out}")
    return 0


# ---------------------------------------------------------------- save

def weighted_len(text):
    """X counts CJK characters as 2."""
    return sum(2 if ord(c) > 0x2E7F else 1 for c in text)


def parse_response(text):
    art = re.search(r"<<<ARTICLE\s*\n(.*?)\nARTICLE>>>", text, re.S)
    post = re.search(r"<<<POST\s*\n(.*?)\nPOST>>>", text, re.S)
    if not art or not post:
        raise ValueError("response is missing the ARTICLE/POST blocks")
    return art.group(1).strip(), post.group(1).strip()


def write_article(base, date_s, article_md, post_text, items):
    m = re.search(r"^#\s+(.+)$", article_md, re.M)
    title = m.group(1).strip() if m else "セキュリティニュース"
    slug = f"{date_s}-digest"
    art_dir = os.path.join(base, "articles")
    queue_dir = os.path.join(base, "queue")
    os.makedirs(art_dir, exist_ok=True)
    os.makedirs(queue_dir, exist_ok=True)
    sources = []
    for it in items:
        if it["url"] not in sources:
            sources.append(it["url"])
    front = ["---", f"title: {title}", f"date: {date_s}",
             "status: draft"]
    front += [f"source: {u}" for u in sources]
    front.append("---")
    art_path = os.path.join(art_dir, slug + ".md")
    with open(art_path, "w", encoding="utf-8") as f:
        f.write("\n".join(front) + "\n\n" + article_md + "\n")
    post_path = os.path.join(queue_dir, slug + ".post.json")
    with open(post_path, "w", encoding="utf-8") as f:
        json.dump({"article": slug + ".md", "status": "draft",
                   "text": post_text,
                   "weighted_length": weighted_len(post_text),
                   "overlong": weighted_len(post_text) > 280},
                  f, ensure_ascii=False, indent=2)
    return art_path, post_path


def cmd_save(args):
    with open(args.response, encoding="utf-8") as f:
        article_md, post_text = parse_response(f.read())
    with open(args.items, encoding="utf-8") as f:
        items = json.load(f)["items"][:args.max_items]
    date_s = datetime.now().astimezone().date().isoformat()
    art_path, post_path = write_article(args.base, date_s, article_md,
                                        post_text, items)
    print(f"article (draft) -> {art_path}")
    print(f"post    (draft) -> {post_path}")
    if json.load(open(post_path))["overlong"]:
        print("warning: post exceeds 280 weighted characters",
              file=sys.stderr)
    return 0


# ---------------------------------------------------------------- articles

def read_article(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    meta = {"source": []}
    body = text
    if text.startswith("---\n"):
        head, _, body = text[4:].partition("\n---\n")
        for line in head.splitlines():
            key, _, value = line.partition(": ")
            if key == "source":
                meta["source"].append(value)
            else:
                meta[key] = value
    meta["body"] = body.strip()
    meta["slug"] = os.path.splitext(os.path.basename(path))[0]
    return meta


def cmd_approve(args):
    path = os.path.join(args.base, "articles", args.article)
    meta = read_article(path)
    if meta.get("status") != "draft":
        print(f"article is {meta.get('status')}, not draft",
              file=sys.stderr)
        return 1
    with open(path, encoding="utf-8") as f:
        text = f.read()
    with open(path, "w", encoding="utf-8") as f:
        f.write(text.replace("status: draft", "status: approved", 1))
    post_path = os.path.join(
        args.base, "queue",
        os.path.splitext(args.article)[0] + ".post.json")
    if os.path.exists(post_path):
        post = json.load(open(post_path, encoding="utf-8"))
        post["status"] = "approved"
        with open(post_path, "w", encoding="utf-8") as f:
            json.dump(post, f, ensure_ascii=False, indent=2)
    print(f"approved: {args.article}")
    return 0


# ---------------------------------------------------------------- render

def md_to_html(md):
    out, in_list = [], False
    for raw in md.splitlines():
        line = raw.rstrip()
        if line.startswith("```"):
            continue
        if not line.strip():
            if in_list:
                out.append("</ul>")
                in_list = False
            continue
        esc = html.escape(line)
        esc = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)",
                     r'<a href="\2">\1</a>', esc)
        esc = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", esc)
        esc = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc)
        if line.startswith("### "):
            out.append(f"<h3>{esc[4:]}</h3>")
        elif line.startswith("## "):
            out.append(f"<h2>{esc[3:]}</h2>")
        elif line.startswith("# "):
            out.append(f"<h1>{esc[2:]}</h1>")
        elif line.startswith("- "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{esc[2:]}</li>")
        else:
            out.append(f"<p>{esc}</p>")
    if in_list:
        out.append("</ul>")
    return "\n".join(out)


PAGE = """<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<title>{title}</title></head><body>
{body}
</body></html>
"""


def cmd_render(args):
    art_dir = os.path.join(args.base, "articles")
    site_dir = os.path.join(args.base, "site")
    os.makedirs(site_dir, exist_ok=True)
    approved = []
    for name in sorted(os.listdir(art_dir)):
        if not name.endswith(".md"):
            continue
        meta = read_article(os.path.join(art_dir, name))
        if meta.get("status") != "approved":
            print(f"skip (status={meta.get('status')}): {name}")
            continue
        approved.append(meta)
        page = PAGE.format(title=html.escape(meta.get("title", "")),
                           body=md_to_html(meta["body"]))
        with open(os.path.join(site_dir, meta["slug"] + ".html"),
                  "w", encoding="utf-8") as f:
            f.write(page)
    items = "\n".join(
        f'<li><a href="{m["slug"]}.html">{html.escape(m.get("title", ""))}'
        f"</a>（{html.escape(m.get('date', ''))}）</li>"
        for m in reversed(approved))
    with open(os.path.join(site_dir, "index.html"), "w",
              encoding="utf-8") as f:
        f.write(PAGE.format(title="セキュリティニュース",
                            body=f"<h1>セキュリティニュース</h1>\n"
                                 f"<ul>\n{items}\n</ul>"))
    print(f"rendered {len(approved)} approved article(s) -> {site_dir}")
    return 0


# ---------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", default=os.path.dirname(
        os.path.abspath(__file__)),
        help="newsroom directory (default: this script's directory)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("collect")
    p.add_argument("--hours", type=int, default=24)
    p.add_argument("--out", default=None)
    p.set_defaults(fn=cmd_collect)

    p = sub.add_parser("prompt")
    p.add_argument("--items", required=True)
    p.add_argument("--max-items", type=int, default=4)
    p.add_argument("--out", default=None)
    p.set_defaults(fn=cmd_prompt)

    p = sub.add_parser("draft")
    p.add_argument("--items", required=True)
    p.add_argument("--max-items", type=int, default=4)
    p.add_argument("--out", default=None)
    p.set_defaults(fn=cmd_draft)

    p = sub.add_parser("save")
    p.add_argument("--response", required=True)
    p.add_argument("--items", required=True)
    p.add_argument("--max-items", type=int, default=4)
    p.set_defaults(fn=cmd_save)

    p = sub.add_parser("approve")
    p.add_argument("article", help="article file name, e.g. 2026-12-02-digest.md")
    p.set_defaults(fn=cmd_approve)

    p = sub.add_parser("render")
    p.set_defaults(fn=cmd_render)

    args = ap.parse_args(argv)
    if args.cmd == "collect" and args.out is None:
        args.out = os.path.join(args.base, "work", "items.json")
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
