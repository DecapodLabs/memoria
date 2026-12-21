# Memoria

**Your second brain. Operated by your agents.**

Memoria is an open-source, Git-native personal knowledge graph built in Rust. You keep everything you learn—conversations, articles, decisions, observations, bookmarks, and research—in a private Git repository you own (`<github-org>/memoria`). Any AI agent you already use acts as your librarian: capturing what matters, connecting ideas over time, and hunting down answers months later even when you forget the exact words or where you read them.

---

## Does It Live in My Agent?

**No.** Your knowledge lives in **your own private Git repository** (`<github-org>/memoria`), stored as canonical files under `note-data/`—not inside any AI vendor's chat history, memory settings, or cloud database.

- **What survives a client switch:** Every committed note, timestamp, source URL, provenance record, label, relationship edge, and full Git revision history survives when you switch from Claude to Gemini to Codex, move to a new laptop, or use a local model years from now.
- **How to keep personal and shared stores separate:** Use **separate private Git repositories**—for example, `<github-org>/memoria` for your personal library and a distinct private team repository for shared project knowledge. Memoria refuses to push personal notes to the public `DecapodLabs/memoria` template and checks repository privacy before opening PRs.
- **Daemonless and independent:** Both Memoria and Decapod are daemonless tools invoked by agents. Memoria works completely independently—no background service, no cloud account, and no optional Decapod setup required for first run.

---

## First Task: Save an xkcd Comic & Recall It From Another Agent

Before installing anything locally, try the canonical two-agent handoff walkthrough ([DecapodLabs/memoria#130](https://github.com/DecapodLabs/memoria/issues/130)):

1. Click **Install Memoria** in the README, create your own repository from the template, and confirm **Private**.
2. Ask one agent (with web access and repo write permission) to save the latest xkcd comic to `<github-org>/memoria`.
3. Open a fresh conversation with a different agent (with repo read permission) and ask what the saved xkcd comic was about.

**[Follow the full xkcd quickstart walkthrough →](xkcd-quickstart/)**

### What Client Actions Require What Permissions?

| Client Action | Requires |
|---|---|
| Fetch a live webpage (such as xkcd) | **Web access** in the writing agent |
| Commit and push a note to `<github-org>/memoria` | **Repository write grant** (or local CLI execution + push access) |
| Run `memoria` commands locally (`capture`, `sync`, `evidence`, `rank`) | **Local shell execution** with the built `memoria` binary |
| Recall saved notes in a fresh conversation | **Repository read grant** (or a local clone of `<github-org>/memoria`) |

This two-agent handoff—including a changing homepage, duplicate prevention, pending PR visibility, unreadable bookmarks, wrong repositories, and revoked read access—is verified automatically offline by `tests/xkcd_quickstart_131.rs` ([DecapodLabs/memoria#131](https://github.com/DecapodLabs/memoria/issues/131)).

---

## Next Questions Memoria Answers (Today vs. Gaps)

### Why Did I Save This? ([DecapodLabs/memoria#132](https://github.com/DecapodLabs/memoria/issues/132))

- **Shipped today:** `memoria save-link`, `memoria why-then`, `memoria why-now`, `memoria link-comment`, `memoria revise-interpretation`, and `memoria inspect-link` explain why a saved link mattered at capture time and why it might matter now against your library's permitted prior research—highlighting specific passages and citing exact prior note IDs and Git revisions. Source material (immutable, SHA-256-verified, untrusted data), explicit human commentary (`user`), and revisable agent interpretations (`agent`, with `active`, `superseded`, `contradicted`, and `withdrawn` states) are strictly separated, and insufficient evidence explicitly records `reason_state: "unknown"` instead of fabricating a rationale. Ordinary `memoria capture` (or `save-link` with `skip_enrichment: true`) remains completely available with zero enrichment, model service, or daemon. Verified offline by `tests/evolving_relevance_132.rs`.
- **Honest limits & remaining gaps:** Automatic interpretation is strictly offline, deterministic, and bounded to permitted prior notes in the active repository—it does not fetch live URLs, invoke remote LLMs, or capture bookmarks automatically in the background without being asked (native OS share/background intake is tracked separately under [DecapodLabs/memoria#115–#117](https://github.com/DecapodLabs/memoria/issues/115) and [#120–#122](https://github.com/DecapodLabs/memoria/issues/120)). An inferred agent interpretation can never be promoted into a human user statement.

### Where Have I Seen This Before? ([DecapodLabs/memoria#133](https://github.com/DecapodLabs/memoria/issues/133))

- **Shipped today:** `memoria rank` and `memoria recover-research` recover related research from incomplete notes, chat transcripts, runtime logs, and non-compiling code fragments offline—handling typos, abbreviations, and renamed identifiers past 2,000 indexed records via bounded fuzzy vocabulary candidate selection over `rank.bin` (eliminating the legacy `n_docs <= 2000` cliff) with explicit `coverage` metadata (`complete` vs `bounded { scanned, total, budget, reason }`). Every cited match returns the permitted source, pinned Git revision, grounded reason, `functional_equivalence_inferred: false`, and explicit `match_kind` (`textual_resemblance`, `recorded_link`, or `inferred_association`), while allowing `no_credible_match` when nothing clears threshold. Denied/unauthorized stores and `denied_sources` are excluded before any Git read, index load, DF/IDF computation, or explanation. Verified offline across 2,000 vs 2,001 records and heterogeneous fragments by `tests/fuzzy_retrieval_133.rs`.
- **Honest limits & remaining gaps:** Offline fuzzy matching is strictly lexical/subword/synonym/graph-based with deterministic budgets—it never infers functional equivalence from similar text, requires no compiler or embedding service, and surfaces `bounded` coverage whenever a hard budget truncates scanning. Cross-repository federation across separate Git remotes is tracked separately ([DecapodLabs/memoria#123](https://github.com/DecapodLabs/memoria/issues/123)), and live shared-URL ingestion is tracked under [#120–#122](https://github.com/DecapodLabs/memoria/issues/120).

---

## Key Capabilities at a Glance

| What you want | How Memoria handles it |
|---|---|
| **Zero vendor lock-in** | Plain Git repository storing canonical data under `note-data/`. No cloud account, no daemon, no external database. |
| **Works offline** | Pure Rust binary (`serde` + `serde_json` only). Offline BM25 + local trigram-hybrid search runs locally in milliseconds. |
| **Knows what changed** | Tracks timestamps, sources, revision history, supersessions, contradictions, and reverse dependencies. |
| **Scales for a lifetime** | Built-in **Glacier** sharded storage engine (`memoria.scale.v1`) qualified up to 50 million records. |
| **Private by design** | Refuses to push to public `DecapodLabs/memoria`, checks repo privacy before opening PRs, and supports sensitivity-gated exports and redaction. |
| **Standalone first** | Core capture, search, sync, and Glacier work with zero optional integrations. Optional Decapod pairing is documented separately in [Independent Operation & Decapod](decapod-integration/). |

---

## Where to Go Next

- **Start right now (no local install required first):** [First Task: Save & Recall an xkcd Comic](xkcd-quickstart/).
- **Ready for local CLI setup?** Follow the [5-Minute Getting Started Guide](getting-started/) and [Installation & Setup](installation/).
- **Understand the architecture & philosophy:** Read [The Interchangeable Librarian](interchangeable-librarian/) and [Isolation, Privacy & Git Repos](isolation-and-privacy/).
- **Real-world workflows:** Browse [Practical Examples](examples/) and [Capturing, Searching & Recalling](capturing-and-recalling/).
- **Reference & troubleshooting:** Jump to the [CLI Reference](cli-reference/), [Architecture & Security](architecture-and-security/), or [Limitations & Troubleshooting](limitations-and-troubleshooting/).
- **Historical project context:** Memoria's original repository-native knowledge graph design grew out of [DecapodLabs/decapod#2619](https://github.com/DecapodLabs/decapod/issues/2619).
