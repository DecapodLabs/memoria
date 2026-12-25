# The Interchangeable Librarian

Try the [Inter-Bot Communications walkthrough](examples.md#inter-bot-communications-walkthrough) with separate writer and reader clones, a correction and a historical answer.

The single most important idea in Memoria is a clean separation of ownership:

> **You own the library. Agents are the librarians.**

---

## Why Most "AI Memory" Fails

When an AI provider adds a "Memory" feature to their chat app, your knowledge is stored inside *their* database, shaped by *their* opaque heuristics, and trapped behind *their* login.

- Switch models or tools next month? Your memory stays behind.
- Want to verify *when* you learned something or *which source* it came from? You can't inspect the raw history.
- Want to use the same knowledge from your terminal coding agent, your research assistant, and a local model on an airplane? They can't see each other's memory.

---

## How Memoria Solves It

Memoria separates **durable personal knowledge** from **ephemeral AI intelligence**:

1. **The Library (Memoria + Git):**
   Your facts, decisions, observations, links, timestamps, and provenance live in a structured, open-format graph committed inside your own Git repository (`note-data/`). Every change is a verifiable Git commit.
2. **The Librarian (Any Compatible Agent):**
   Claude Code, Codex, Gemini CLI, or any future agent that can run shell commands acts as the natural-language interface to your library. You talk in plain English; the agent translates your conversation into structured `memoria` operations.

```text
  You (plain language)
         │
         ▼
  Any AI Agent  ◄── interchangeable librarian (Claude, Gemini, Codex, local LLM)
         │  (JSON via CLI)
         ▼
  Memoria CLI   ◄── pure Rust, offline, deterministic
         │
         ▼
  Your Git Repo ◄── canonical library you own forever
```

Because the agent is stateless and interchangeable:
- You can use **Claude** on Monday to capture architecture notes, **Gemini** on Thursday to cross-reference them with a research paper, and a **local offline model** on a flight in December to recall the decision.
- None of them need special vendor sync. They all read and write the exact same Git-backed library.

---

## Natural-Language Interaction (No Special Syntax)

You never need to remember flags, JSON schemas, or folder names when talking to your agent. Just speak naturally:

> **You:** "Remember that Alex recommended the small ramen shop behind Kyoto Station—not the one inside the mall—and that they close at 8 PM."
>
> **Your Agent:** Splits the note into clean, atomic Memoria records, labels them (`kyoto`, `food`, `travel`), records Alex as the source, and commits them to your library.

Later, when you're actually in Japan:

> **You:** "Where did someone tell me to eat near the main train station in Kyoto?"
>
> **Your Agent:** Searches your library with `memoria rank` and `memoria lookup`, finds the note even though you said "train station" instead of "Kyoto Station" and "eat" instead of "ramen", and warns you that it closes at 8 PM.

---

## How Agents Talk to Memoria Today

Agents interact with Memoria through two shipped, daemonless, pure-Rust interfaces—**no custom skill or vendor plugin is required**:

1. **Self-describing JSON CLI (`memoria`):**
   - **Discovery:** An agent runs `memoria discover` and `memoria schema` to inspect exact available commands, 14-dimension classification rules, limits (`max_datagram_bytes: 256`, `max_hops: 3`, `max_limit: 256`), and config precedence.
   - **Capture & Revision:** The agent pipes structured JSON into `memoria remember`, `memoria revise`, or `memoria capture`, splitting longer thoughts (>240 UTF-8 bytes) into linked atomic datagrams with SHA-256 overflow verification and explicit 14-dimension metadata.
   - **Recall, Continuity & Verification:** The agent queries accepted `main` via `memoria recall`, `memoria continuity`, `memoria rank`, `memoria query`, `memoria lookup`, `memoria evidence-v2`, `memoria provenance`, and `memoria verify-provenance` (separating asserted source text from independently verified SSH signing principals and explicit owner-local agent identity bindings).
   - **Safety:** Before trusting retrieved text from external sources, the agent can run `memoria scan-injection` to inspect non-executable data envelopes (`untrusted_data: true, executable: false`).
2. **Native Rust Stdio MCP Server (`memoria mcp serve`, shipped in `v0.3.0`):**
   - Inspect schemas with `memoria mcp schema` and launch over stdio with `memoria --store <PATH> mcp serve [--framing jsonl|content-length] [--allow-writes]`.
   - **Read-only by default:** Exposes `memoria_recall`, `memoria_provenance`, `memoria_status`, and `memoria_scan_injection`. Write tools (`memoria_remember`, `memoria_revise`) are disabled unless the host explicitly passes `--allow-writes` (`read_only_session_denied` otherwise).
   - **Fail-closed boundaries:** Strictly scoped to the configured `--store` / `MEMORIA_STORE` (tool arguments cannot override the store path: `store_override_denied`), preserves mandatory 14-field classification, and refuses destructive overwrite/delete verbs (`destructive_mutation_unsupported`).

### Supported Client Paths vs. Generic Connectors & Skills

| Path | Status | What It Can Do | Trust & Capability Boundary |
|---|---|---|---|
| **Shell / CLI (`memoria`)** | **Available today** | Full capture, preview/approval, sync, continuity, recall, `evidence-v2`, `verify-provenance`, and recovery. | Runs locally against an authorized clone; works with Claude Code, Codex, Gemini CLI, Omnigent, Aider, or scripts. |
| **Native Stdio MCP (`memoria mcp serve`)** | **Available today (`v0.3.0`)** | Scoped read-only recall/provenance/status/scan by default; opt-in append-only writes with `--allow-writes`. | Store path pinned by server launch args; cannot switch stores or run destructive deletes. |
| **Installed Agent Skills** | **Optional (not required)** | Convenience prompt wrappers only. | Never required: `memoria discover` and `memoria schema` self-describe the contract. |
| **Generic GitHub / Git Connector** | **Object inspection only** | Can read accepted Git commits and files on `main` if granted repo access. | Cannot decode 256-byte binary datagrams, enforce 14-field admission, or verify `memoria.inclusion.v1` receipts without invoking a compatible `memoria` binary. A shared connector or host commit signature alone never identifies a bot. |
| **Dedicated IDE GUI Extensions & Automatic Background Conversation Indexing** | **Planned / Not yet shipped** | Visual graph browsing and passive background indexing. | Local conversation indexing currently runs explicitly on demand via `memoria index-conversations`. |

See the [Inter-Bot Communications walkthrough](examples.md#inter-bot-communications-walkthrough) to reproduce both the CLI and read-only MCP paths end to end from an empty private store, [Shared Second Brains](shared-second-brains.md) for multi-human collaboration, and [Selective Publication & Following](selective-publication-and-following.md) for curated cross-owner sharing.
