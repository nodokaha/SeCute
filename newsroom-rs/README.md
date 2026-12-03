# secute-newsroom

The newsroom, in Rust. This crate began as a port of the Python
`newsroom.py`; after output-parity verification it replaced the
Python implementation (2026-12-03), which is no longer in the
tree.

## Compatibility contract

- Same CLI: `newsroom [--base DIR] <collect|prompt|draft|save|
  approve|render>` with the same options, messages and exit codes.
- Same on-disk formats: items.json, article front matter,
  queue/*.post.json and the rendered site HTML are byte-compatible
  with the Python version.
- The approval gate is unchanged: articles are born `draft`, and
  only `approved` ones render or advance in the queue.

## Verification (2026-12-03)

- All 7 tests from `tests/test_newsroom.py` ported and passing,
  including the stub-LLM draft test (path, Authorization header,
  model and prompt body all observed by the stub).
- On the real 2026-12-02 materials: `prompt` output byte-identical;
  `save` and `approve`+`render` over the real collected items and
  LLM response produced file trees identical to Python's.
- Live `collect` against the real JPCERT/CC and CISA KEV feeds
  returned the same 15 items as Python, with identical enriched
  summaries.

## Build & test

```bash
cargo build --release   # binary: target/release/newsroom (~3.3 MB)
cargo test
```

This is the first port that needs real crates beyond serde_json:
`regex` and `quick-xml` cover what Python's standard library
provides natively (re, ElementTree). HTTP(S) is the SeCute house
style — raw TCP plus the openssl CLI — now with an explicit
watchdog: the subprocess is killed at the caller's timeout
(Python's urllib raises there; a bare s_client would wait on the
OS connect timeout for minutes). The same watchdog was applied to
tower-rs.

## Known divergences from the Python version

- Feed fetch does not honor HTTP(S)_PROXY environment variables
  (urllib does). Direct egress works in the environments tested;
  proxied-only networks would need a CONNECT path added.
- `html.unescape` covers numeric references and the common named
  entities (amp/lt/gt/quot/apos/nbsp), not the full HTML5 entity
  table.
- Feed error strings in items.json `errors` carry Rust-side error
  text instead of Python exception text.
- The default `--base` is probed relative to the executable
  (Python uses its own file's directory); tests and scripts pass
  `--base` explicitly either way.
