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
  "sources": { "1": "Postgres Internals Paper (2026)" },
  "times": { "1": "2026-03-14" },
  "labels": { "1": "postgres", "2": "database", "3": "monday-reports" },
  "nodes": [
    {
      "id": 1,
      "payload": "Long-running analytics queries hold MVCC snapshots open, stalling Postgres autovacuum and slowing Monday morning writes.",
      "source": 1,
      "time": 1,
      "context": {
        "provenance": "Postgres Internals Paper (2026)",
        "labels": [1, 2, 3],
        "edges": []
      },
      "classification": {
        "schema_version": 2,
        "fields": {
          "importance": 3,
          "priority": 1,
          "relation_weight": 1,
          "relation_depth": 1,
          "source_value": 2,
          "confidence": 3,
          "durability": 3,
          "sensitivity": 1,
          "node_kind": 1,
          "source_kind": 0,
          "knowledge_kind": 0,
          "temporal_kind": 2,
          "derivation_kind": 0,
          "maintenance_state": 0
        }
      }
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

---

## Why Did I Save This? (Evolving Relevance & Rediscovery)

The reason you saved an article or link years ago may have very little to do with why you need it today. Memoria preserves **both** independently under `<git-common-dir>/memoria/relevance/` (outside canonical `note-data/`), with three strictly separated layers:

1. **Immutable Source Material:** The saved URL (SSRF-validated offline via `check-url`), raw text, and indexed passages, SHA-256-pinned and marked `untrusted_data: true, executable: false`. Prompt-injection payloads inside source text are quarantined and never executed or trusted as instructions.
2. **Explicit User Commentary (`author: "user"`):** Human-authored capture rationales, notes, and corrections.
3. **Revisable Agent Interpretations (`author: "agent"`):** Passage highlights paired with exact prior-note IDs and Git revisions, tracked with explicit lifecycle status (`active`, `superseded`, `contradicted`, `withdrawn`).

### 1. Ordinary URL Capture Without Enrichment

Ordinary `memoria capture` never requires enrichment, a model service, a daemon, or extra settings. You can also save a link record with `"skip_enrichment": true` (or into an empty/unrelated library) and Memoria saves normally with `"reason_state": "unknown"`:

```bash
cat <<'EOF' | memoria save-link
{
  "revision": "HEAD",
  "link_id": "systems-paper-2020",
  "url": "https://example.org/papers/systems-2020",
  "title": "Systems & Compilers",
  "raw_text": "Raft relies on leader election and write-ahead storage snapshots...\n\nModern compiler pipelines use control-flow integrity sandboxing...",
  "now": 1588291200,
  "user_commentary": "Saved in 2020 while designing our Raft storage log.",
  "skip_enrichment": false
}
EOF
```

### 2. Later Rediscovery: `why-then` vs. `why-now` & User Corrections

Years later, after your library evolves (for example, your old Raft note is dismissed/superseded and you add new compiler sandboxing research):

- **Ask "Why might this matter now?" (`memoria why-now`):**
  ```bash
  memoria why-now systems-paper-2020 HEAD 1780272000
  ```
  Memoria re-evaluates the immutable source passages against currently permitted prior notes (automatically excluding unrelated, redacted, restricted, superseded, contradicted, and withdrawn notes), highlights the newly relevant sandboxing passage with its exact supporting note ID and commit SHA, and marks the T0 interpretation `superseded`.
- **Ask "Why did I save this then?" (`memoria why-then`):**
  ```bash
  memoria why-then systems-paper-2020
  ```
  Returns your original T0 `user_commentary` ("Saved in 2020 while designing our Raft storage log.") and the preserved T0 capture-time `agent` interpretation untouched.
- **Correct or annotate without rewriting history (`memoria link-comment` & `memoria revise-interpretation`):**
  ```bash
  cat <<'EOF' | memoria revise-interpretation
  {
    "link_id": "systems-paper-2020",
    "interpretation_id": "agt-0002",
    "new_status": "contradicted",
    "revision": "HEAD",
    "now": 1780300000,
    "by": "user",
    "reason": "Only the sandboxing section is relevant now.",
    "user_correction_text": "Correction: relevant now specifically for control-flow integrity sandboxing."
  }
  EOF
  ```
  The original source bytes (`source_sha256`) and T0 rationale remain byte-for-byte intact.

### 3. Limits of Automatic Interpretation

Memoria is explicit about what automatic relevance can and cannot claim:

- **Unknown over fabrication:** When your library is empty or has no credible overlap with permitted prior notes, `reason_state` is explicitly `"unknown"` with empty highlights and citations—Memoria never invents a rationale.
- **Agent inferences never become user statements:** Repeating `why-now` or re-ingesting never writes to `user_commentary`, and attempting to promote an agent interpretation into a user statement is structurally rejected (`FORBIDDEN_ATTRIBUTION_PROMOTION`).
- **Offline, lexical/trigram evidence only:** Attribution runs locally without an LLM, remote embeddings, or live URL fetching; nuanced conceptual connections that share no vocabulary with your notes will remain `"unknown"` until you add explicit `user_commentary`.
- **Strict store isolation:** Separate Git repositories never share relevance records or warm-cache entries, and contradicting or withdrawing a prior note immediately stops it from driving `why-now` suggestions.
