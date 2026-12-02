# Newsroom

Turns public security news into published writing: collect from
public feeds, draft a general-audience explainer with an LLM,
render a static site, and queue a short post — with a human
approval gate between drafting and anything public.
Design: `docs/plan-newsroom.md`.

```bash
# 1. Collect the last 24h from JPCERT/CC and CISA KEV
python3 newsroom.py collect

# 2. Build the drafting prompt from the collected items
python3 newsroom.py prompt --items work/items.json --out work/prompt.txt

# 3. Give the prompt to any OpenAI-compatible model (or a human),
#    save the reply, and file it as a draft article + draft post
python3 newsroom.py save --response work/response.txt \
    --items work/items.json

# 4. A human reads the draft and approves it
python3 newsroom.py approve 2026-12-02-digest.md

# 5. Render the static site (approved articles only)
python3 newsroom.py render
```

## Rules of the road

- The tool holds no API credentials. The LLM step is split
  (`prompt` → external generation → `save`) so any model or
  connector can sit in the middle.
- Articles are born `status: draft`. `render` skips anything not
  approved, and post queue entries follow the same gate.
- Sources are public feeds only (JPCERT/CC RSS, CISA KEV).
  JPCERT items are enriched with the linked section text because
  the RSS itself carries titles only.
- The drafting prompt forbids facts beyond the collected items,
  requires a "what happened / who is affected / what to do"
  structure, source links, and an AI-draft disclosure line.
- Posting to X (or anywhere) is a separate, pluggable step that
  consumes only `approved` queue entries. It is not built into
  this tool, on purpose: the account connection and the final
  go-ahead belong to the operator.

## Layout

- `articles/` — Markdown articles with front matter
  (`title`, `date`, `status`, `source:` lines)
- `queue/` — one `<slug>.post.json` per article: text, weighted
  length (CJK counts 2, as on X), status
- `site/` — rendered HTML (`index.html` + one page per article)
- `work/` — collected items, prompts, raw responses
