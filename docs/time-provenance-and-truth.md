# Time, Provenance & Dependencies

Real knowledge isn't static. What was true in January may be revised in April, contradicted in July, and depended on by three decisions you made in October.

Memoria treats **time**, **provenance**, **revision history**, and **dependencies** as first-class structure in your graph.

---

## Temporal Relationships

Every capture can record structured time anchors (`times`) and a `temporal_kind` dimension, while every Git commit anchors exact wall-clock history:

- **Time-bounded queries:** Pass `time_from` and `time_to` (Unix timestamps) to `memoria rank`, or filter by `time` ID in `memoria query`.
- **Staleness awareness:** `memoria evidence` and `memoria resurface-context` evaluate freshness against a configurable staleness window (default **90 days**), flagging aging assumptions before you act on them.
- **Deferred resurfacing:** `memoria resurface <rev> <label> <unix_seconds>` brings back deferred items when their target time arrives.

> **You:** "What did we believe about our mobile build pipeline last spring, and what changed since then?"
>
> **Your Agent:** Queries your graph with a spring time window, then runs `memoria evidence` to separate what is still `current` from what has since been superseded or disputed.

---

## Provenance: Knowing Where a Claim Came From

Every note can carry explicit provenance:
- **`sources`:** Named people, papers, books, URLs, conversations, or meetings.
- **`source_kind` (8 variants) & `source_value` (0–3):** Distinguish primary research or direct experience from secondhand rumors.
- **`derivation_kind` (4 variants) & `confidence` (0–3):** Separate raw observations from inferred conclusions.

When your agent answers a question six months later, it doesn't just give you a disembodied summary—it tells you *who said it*, *which paper it came from*, and *how confident you were when you saved it*.

---

## Truth Resolution & Contradictions (`memoria evidence` & `memoria contradictions`)

Plain note apps happily return two contradictory notes side by side without noticing. Memoria's graph encodes explicit truth edges:

- **`supersedes` / `corrects`:** A newer note replaces an older one.
- **`contradicts` / `disputes`:** Two claims conflict and need human judgment.

Running `memoria evidence <rev> "<query>" <unix_seconds> [limit]` resolves these chains deterministically (without calling an LLM) and partitions results into three clear buckets:
- **`current`** — Active, uncontradicted evidence.
- **`disputed`** — Claims with active `contradicts` or `disputes` edges.
- **`uncertain`** — Stale or low-confidence claims.

To audit your entire library for unresolved conflicts or near-duplicates:

```bash
memoria contradictions HEAD
memoria dedupe HEAD
```

---

## Dependency Tracking (`memoria scale-deps`)

Memoria's Glacier graph distinguishes three edge classes (`src/scale_store.rs`):

| Edge Class | Relations | Meaning |
|---|---|---|
| **Explicit Dependency** | `depends_on`, `derived_from`, `supported_by`, `verified_by` | Downstream decisions or claims rely on this note. |
| **Informational Citation** | `informed_by`, `cites` | Related background reference without hard dependency. |
| **Truth Relation** | `supersedes`, `contradicts` | Replaces or conflicts with an earlier claim. |

When an underlying assumption changes, your agent can trace **every downstream note that depended on it** using reverse-dependency traversal:

```bash
memoria scale-deps HEAD <node-id> 3 100
```

- Traverses up to 3 hops (configurable up to 6) directly through Glacier's `.adj` adjacency shards (`blocks_inflated: 0`).
- **Advisory by design:** `auto_invalidated` is always `false`—Memoria surfaces impacted decisions for you and your agent to review rather than silently mutating them.

> **You:** "Turns out vendor X dropped their free tier. What decisions in my library depended on vendor X being free?"
>
> **Your Agent:** Runs `memoria scale-deps` from the vendor X pricing note and lists the two side-project architectures and one client estimate that linked `depends_on` to it.

---

## Revision History (`memoria scale-history`, `snapshot`, `recover`)

Because every change is a Git commit, you have a complete, cryptographically verifiable revision history:

- **Trace a single note across time:**
  ```bash
  memoria scale-history <node-id> <rev1> <rev2> <rev3>
  ```
  Traces how a note evolved across pinned revisions—even spanning migrations from v2 flat layout to Glacier (`active` and `sealed_archive` tiers)—and automatically detects content reversions.
- **Named checkpoints:** Create a Git tag at any point with `memoria snapshot HEAD before-q4-reorg`.
- **Independent recovery verification:** Verify any revision's `note-data` tree OID in a fresh clone with `memoria recover <rev> <tree-oid>`.
