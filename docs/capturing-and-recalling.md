# Capturing, Searching & Recalling

Memoria is designed around a simple loop: **capture effortlessly while context is fresh**, and **recall reliably months later even when you've forgotten the exact words or source**.

---

## What You Can Capture

Talk to your agent about anything worth keeping:

- **Conversations and decisions:** "We chose PostgreSQL over SQLite for the billing service because we need concurrent multi-writer transactions across three workers."
- **Articles and research takeaways:** Paste an excerpt or summarize a paper; your agent splits compound insights into linked atomic notes with source provenance.
- **Everyday observations and ideas:** Recommendations, troubleshooting fixes, book highlights, design ideas, meeting outcomes.
- **Bookmarks (bulk import):** Import Netscape HTML or Chrome JSON bookmark exports via `memoria import-bookmarks <path>` (every URL is SSRF-validated offline before staging).
- **Messages & email archives:** Import RFC 5322 `mbox` files or JSON message arrays via `memoria import-messages <path>`.
- **Large attachments & documents:** Store binary files or large documents up to 64 MiB as content-addressed SHA-256 blobs via `memoria blob-put <path>`, then reference the SHA-256 digest from your atomic notes.

> **Why atomic notes?** Each Memoria node holds a 16-byte header plus 1–240 UTF-8 bytes of payload (256 bytes total). Your agent automatically splits long notes into linked, atomic claims—which makes cross-referencing, partial supersession, and dependency tracking far more accurate than monolithic Markdown files.

---

## How Capture Works Under the Hood

When you ask your agent to remember something, it pipes structured JSON to `memoria capture`:

```bash
cat <<'EOF' | memoria capture
{
  "version": 2,
  "base": "<current-HEAD-sha>",
  "branch": "capture-postgres-vacuum",
  "sources": ["Postgres Internals Paper (2026)"],
  "times": ["2026-03-14"],
  "labels": ["postgres", "database", "monday-reports"],
  "nodes": [
    {
      "text": "Long-running analytics queries hold MVCC snapshots open, stalling Postgres autovacuum and slowing Monday morning writes.",
      "labels": ["postgres", "database", "monday-reports"],
      "importance": 3,
      "confidence": 3,
      "durability": 3
    }
  ]
}
EOF
```

- Memoria writes directly to Git via `git fast-import` onto `refs/heads/memoria/<branch>` without touching your working tree.
- Running `memoria sync` (or setting `auto_merge: true` / `auto_push: true`) reconciles pending branches into `main` and pushes to your private remote.

---

## Searching, Recalling & Connecting Knowledge

Memoria provides five complementary ways to retrieve knowledge—all completely offline:

### 1. Ranked Hybrid Search (`memoria rank`)
The default `local_hybrid` mode combines **BM25 lexical scoring** with **local character-trigram similarity**, plus optional time windows (`time_from`, `time_to`), label filters, and graph-hop expansion (`include_graph_hops`).

```bash
cat <<'EOF' | memoria rank
{
  "revision": "HEAD",
  "query": "why database writes slow down monday morning",
  "mode": "local_hybrid",
  "limit": 5,
  "include_graph_hops": 2
}
EOF
```

### 2. Structured Metadata Filtering (`memoria query`)
Filter across any of Memoria's **14 metadata dimensions** (`importance`, `priority`, `confidence`, `durability`, `sensitivity`, `node_kind`, `source_kind`, `knowledge_kind`, `temporal_kind`, `derivation_kind`, `maintenance_state`, etc.) using composable predicates (`equal`, `between`, `unknown`, `all`, `any`), plus backlinks (`"backlinks": true`) and cursor pagination (`limit` 1–256, `after`).

### 3. Graph & Label Traversal (`memoria lookup`)
Start from any label and walk up to **3 hops** across connected notes:

```bash
memoria lookup HEAD postgres 2
```

### 4. Exact-ID Retrieval (`memoria get`)
When your agent already has a note ID (for example, from a citation or dependency edge), `memoria get HEAD <id>` retrieves it directly—even inside a 50-million-record Glacier archive, inflating at most one compressed block.

### 5. Contextual Resurfacing (`memoria resurface` & `memoria resurface-context`)
Ask your agent what you should revisit right now:

> **You:** "Before my architecture review, resurface anything I saved about caching or read replicas that I haven't dismissed."
>
> **Your Agent:** Calls `memoria resurface-context` with a token budget (`max_tokens`, default `512`) and staleness threshold (`stale_after_secs`, default 90 days), returning the highest-signal active or due notes without overflowing context.

---

## The Months-Later Recall Journey

Here is what happens when you don't remember the original words, author, or date:

> **You:** "A while back I read something about how to keep small teams from drowning in meeting status updates—something about writing a short weekly narrative instead of live standups. Who was that from and what was the exact format?"
>
> **Your Agent:**
> 1. Runs `memoria rank` with `local_hybrid` + 2 graph hops around `weekly`, `narrative`, `standups`, `status updates`.
> 2. Runs `memoria evidence` to check whether you later revised or superseded your opinion on that format.
> 3. Answers with the exact note, the author/source recorded in `sources`, the date you captured it, and a follow-up note you added two months later noting that you kept a 10-minute blocker check alongside the written update.

---

## Disposable Search Acceleration (`memoria index`)

As your library grows, you can build disposable, revision-bound search indexes under `<git-common-dir>/memoria/index/<tree>/`:

```bash
memoria index HEAD
```

This writes 30-day time-partitioned `.json.gz` indexes and a SHA-256-verified compact binary inverted index (`rank.bin`). They never touch `note-data/` and can be deleted and rebuilt at any time from Git history.
