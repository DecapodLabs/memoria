# 5-Minute Getting Started

Use Memoria in everyday conversation—without memorizing schemas, Git commands, or folder layouts.

---

## Everyday Requests Your Agent Can Run Directly

| What You Say | Underlying Memoria Command | What Happens |
|---|---|---|
| *"Set up Memoria for me."* | `memoria setup` / `memoria init` | Verifies store, privacy, and capabilities; initializes local store or provisions private GitHub repo. |
| *"Remember this..."* | `memoria remember` | Splits text >240 UTF-8 bytes into linked atomic records, records provenance & time, deduplicates retries, syncs if configured. |
| *"What was that thing I saved?"* | `memoria recall <query>` | Searches offline across text, hybrid trigrams, and labels; returns grounded citations or abstains honestly. |
| *"Actually, that changed."* | `memoria revise` | Records the updated claim with an explicit `supersedes` edge while keeping full history and lineage. |
| *"Where did I see that? Why did I save it?"* | `memoria provenance <id-or-query>` | Returns recorded source, timestamp, and provenance with `inferred: false`—never inventing reasons that weren't saved. |
| *"Sync my library."* | `memoria sync` | Fetches, reconciles, drains pending branches, pushes fast-forward to your private remote (or opens a verified private PR on protected branches). |
| *"Recover my notes."* | `memoria recover-store` | Verifies canonical `note-data/` integrity in isolation and rebuilds disposable search indexes without rewriting Git history. |

---

## Minute 1: Verify or Initialize Your Store

```bash
memoria --version
memoria init ~/memoria
```

Or run `memoria setup` inside an existing private Memoria clone to verify privacy and note count.

---

## Minute 2: Save Your First Note

```bash
cat <<'EOF' | memoria --store ~/memoria remember
{
  "title": "Postgres Monday write stalls",
  "text": "Long-running analytics queries hold MVCC snapshots open, stalling autovacuum and slowing Monday morning writes.",
  "source": "Database postmortem notes",
  "labels": ["postgres", "database", "monday-reports"],
  "sync": true
}
EOF
```

Memoria automatically resolves `HEAD`, chunks longer text if needed, writes cleanly via `git fast-import`, drains the pending branch onto `main`, and returns `"durability_state": "local"` (or `"durable"` once pushed to a private remote).

---

## Minute 3: Recall It Offline

```bash
memoria --store ~/memoria recall database writes slow monday
```

Returns grounded matches with `node_id`, `revision`, `source`, `provenance`, `time`, and `evidence`.

---

## Minute 4: Revise When Facts Change

```bash
cat <<'EOF' | memoria --store ~/memoria revise
{
  "query": "Postgres Monday write stalls",
  "new_text": "Moved Monday analytics to a dedicated read replica with hot_standby_feedback disabled.",
  "reason": "Eliminated primary autovacuum stalls",
  "labels": ["postgres", "database"],
  "sync": true
}
EOF
```

The new note links to the original via `supersedes` so both the updated truth and the historical decision remain auditable.

---

## Minute 5: Check Provenance & Verify Recovery

```bash
memoria --store ~/memoria provenance 1
memoria --store ~/memoria recover-store
```

`provenance` reports only recorded source/provenance/time (`"inferred": false`), and `recover-store` verifies the canonical `note-data/` tree in isolation and refreshes disposable indexes.
