---
name: secute
description: Operate SeCute - run sandbox security checks, review the vulnerability tracker, and draft reports and casual articles from tracked items.
---

# SeCute operations

SeCute checks code in a disposable sandbox, tracks vulnerabilities
against a registered asset inventory, and turns the records into
reports and readable articles. This skill is the operating procedure.

## Tracker review

1. Refresh data: `POST /api/ingest` on the tracker (or
   `python -m app.ingest --source all`).
2. Read `GET /api/items?status=unconfirmed` and sort by triage.
3. For each new item, decide the triage: `action_needed`, `watch`,
   or `not_affected` (with the reason written into the item).
4. Never present stale data as new: check `fetched_at` /
   `published_at` before summarizing anything.

## Running a check (harness)

```bash
./harness-rs/target/release/seccheck run --target <path> --profile repo --out results/
```

- Default is `--network none`. Use `--network bridge` only when the
  dependency check needs live OSV data, and say so when reporting.
- Never pass production credentials, never mount a Docker socket,
  never run the target outside the sandbox.
- Read `report.json` from the newest results directory and summarize
  only what the tools actually found (tool, rule/id, file/package).

## Execution history

Every run / fix / triage is recorded in `.secute/events.sqlite`
in the operator's project directory. Before repeating a check,
query what already happened instead of guessing:

```bash
seccheck history sessions
seccheck history actions --status error
seccheck history actions --search <tool-or-reason>
seccheck history timeline <session-id>
```

A missing record is not proof an execution did not happen
(recording can be disabled with `--no-history`). Finding bodies
are not stored; read the referenced report.json for details.

Agent sessions land in the same store (`command=agent`): Codex
via `seccheck history hooks codex`, other harnesses via
`seccheck history ingest` (one JSON event on stdin). Before
proposing a fix, check `history actions --status error` for the
same failure in earlier sessions — yours or another agent's —
and say what was already tried. Prompt bodies are stored as
length+hash and secret-looking values are redacted by default;
do not pass `--record-raw` unless the operator asked for it.

For reviews and improvement loops, freeze the evidence first
with `seccheck history scope create <name>` so your own review
session does not mix into what you are judging, then read
`seccheck history report --scope <name>`: per-tool error rates,
recurring coverage gaps with reasons, repeated identical
failures, and agent tool calls repeated verbatim (candidates
for promotion into a deterministic tool). Cite the scope name
and manifest hash when a conclusion rests on the history.

## Drafting a report

- Use `templates/report.md`. Fill it from the tracker item fields
  (overview / scope / response) plus evidence links.
- Every claim needs a source: CVE id, advisory URL, or harness output.
  If something is unverified, write that it is unverified.
- A report is a formal record: exact dates, versions, and numbers.
  Do not round or paraphrase figures from the source data.

## Drafting a casual article

- Use `templates/article.md`. Same source data as the report, written
  as a readable explainer: one-sentence summary, what happens, who is
  affected, what to do, sources with a checked date.
- Casual tone, never casual accuracy: no exaggeration, no rumors.
- Articles are drafts for a human to review. Never publish directly.

## Tracker API quick reference

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/items?status=&triage=` | list tracked items |
| GET | `/api/items/{id}` | one item with vuln + asset detail |
| PATCH | `/api/items/{id}` | update status/triage/overview/scope/response |
| GET | `/api/assets` | list inventory |
| POST | `/api/assets` | register an asset |
| POST | `/api/ingest` | fetch KEV + OSV and match against inventory |
