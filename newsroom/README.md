# Newsroom

Turns public security news into published writing: collect from
public feeds, draft a general-audience explainer with an LLM,
render a static site, and queue a short post — with a human
approval gate between drafting and anything public.
Design: `docs/plan-newsroom.md`.

```bash
cargo build --release --manifest-path newsroom-rs/Cargo.toml

# 1. Collect the last 24h from JPCERT/CC and CISA KEV
./newsroom-rs/target/release/newsroom collect

# 2. Draft with the AI of your choice (see "Bring your own AI")
./newsroom-rs/target/release/newsroom draft --items work/items.json

#    ...or take the prompt to a model yourself, in two steps:
#    ./newsroom-rs/target/release/newsroom prompt --items work/items.json \
#        --out work/prompt.txt

# 3. File the response as a draft article + draft post
./newsroom-rs/target/release/newsroom save --response work/response.txt \
    --items work/items.json

# 4. A human reads the draft and approves it
./newsroom-rs/target/release/newsroom approve 2026-12-02-digest.md

# 5. Render the static site (approved articles only)
./newsroom-rs/target/release/newsroom render
```

## Bring your own AI

The drafting model is not fixed. `draft` talks to any
OpenAI-compatible chat completions endpoint, configured by
environment variables only:

```bash
export NEWSROOM_LLM_BASE_URL=https://api.example.com/v1
export NEWSROOM_LLM_MODEL=your-model-name
export NEWSROOM_LLM_API_KEY=...   # optional; in-house endpoints
                                  # often need no key
./newsroom-rs/target/release/newsroom draft --items work/items.json
```

That endpoint can be a cloud API, **your own company's AI**, or a
self-hosted model (vLLM, llama.cpp, Ollama, ...). Which one you
should use depends on the material:

- Public news (what `collect` gathers) is public already, so any
  endpoint is fine.
- Material from auditing your own products (harness reports,
  unreleased findings) is **not** public. Route that to an AI you
  operate yourself — that is exactly why the connection is
  pluggable instead of hard-wired to one vendor.

The two-step `prompt` → `save` flow remains available when the
model sits behind a connector or a human copy-pastes the prompt.
Either way, the tool itself never stores credentials.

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
