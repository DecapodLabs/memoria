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

---

## The Right to Leave: Switching Providers With Your Own Repository

**You should be able to change AI providers and keep what you've learned.** That principle applies equally to Decapod Labs itself ([decapodlabs.ai/#right-to-leave](https://decapodlabs.ai/#right-to-leave)): your Memoria store is an ordinary Git repository on your machine or your own Git remote, and every step below works **without Decapod, Darkmatter, or the original AI provider**.

### What Must Be Saved, Committed, and Permitted

A fresh clone only contains what reached that Git revision. Switching providers succeeds only for knowledge that satisfies three preconditions:

1. **Saved into Memoria:** The fact, decision, source citation, or open question was explicitly recorded via `memoria remember` / `memoria capture` (not left only in an AI vendor's private chat transcript).
2. **Committed to a reachable revision:** The resulting `note-data/` commit reached the branch or commit SHA you clone or push (`durability_state: "local"` on local `main`, or `"durable"` after pushing to your private remote). Uncommitted working-tree files never transfer to a fresh clone.
3. **Authorized for the second reader:** The second agent or human has read access to that repository/clone and revision.

**Out of the promise (honest limits):**
- Private chat transcripts, vendor-side "memory" caches, and unsaved observations do not appear in a fresh clone.
- Anything outside the second reader's repository permissions remains inaccessible.
- **Filtered exports and selective publication:** Publishing a curated subset to a separate repository (`publish-preview` / `publish-apply`, see [Selective Publication & Following](selective-publication-and-following.md)) creates an independent destination history with zero private commit ancestry, remapped IDs, and explicit `approval_digest` authorization; local Git commands cannot verify remote forge visibility (`forge_visibility_unobservable_locally: true`), and previously cloned or exported bytes cannot be recalled after the fact (`prior_copies_non_recallable: true`).
- **Hosted / cloud storage paths:** Optional hosted backends (such as `[repo].backend = "cloud"` or `"darkmatter"`) require active credentials and fail closed offline; they are never required for core local Git ownership or provider switching.

### Reproducible Provider-Switch Walkthrough (Standalone, Zero Decapod / Zero Darkmatter)

> **Single-case observed evidence:** The commands and outputs below were executed directly with standalone `memoria 0.5.5` (`crate_name: "memoria-ai"`, `decapod_required_for_core: false`, `schema_version: 2`) and `git 2.54.0` on a local repository with no Decapod binary, no Darkmatter account, and no network access. A single successful retrieval establishes only this exact case and revision—not universal recall across arbitrary queries or stores.

#### 1. Session 1: Save a Decision, Its Source, and an Open Question

```sh
mkdir -p /tmp/memoria-rtl-303
memoria init /tmp/memoria-rtl-303/store
git -C /tmp/memoria-rtl-303/store config user.name "Alex Reader"
git -C /tmp/memoria-rtl-303/store config user.email "alex@example.test"

memoria --store /tmp/memoria-rtl-303/store remember <<'JSON'
{
  "title": "Local task cache WAL decision",
  "text": "Decision: keep SQLite in WAL mode for the local task cache. Source: RFC-2026-04 section 3.2 (local durability benchmark, 2026-04-12). Open question: should checkpoint interval stay at 1000 pages or drop to 250 pages on battery power?",
  "source": "RFC-2026-04 section 3.2 (local durability benchmark, 2026-04-12)",
  "labels": ["sqlite", "wal", "cache-decision", "open-question"],
  "classification": {
    "schema_version": 2,
    "fields": {
      "importance": 3,
      "priority": 1,
      "relation_weight": 2,
      "relation_depth": 1,
      "source_value": 2,
      "confidence": 2,
      "durability": 3,
      "sensitivity": 1,
      "node_kind": 8,
      "source_kind": 2,
      "knowledge_kind": 0,
      "temporal_kind": 2,
      "derivation_kind": 0,
      "maintenance_state": 0
    }
  }
}
JSON

# Negative-control scratch file (never saved to Memoria or committed to Git)
printf 'Unsaved scratch: billing webhook retry schedule = exponential 5m\n' \
  > /tmp/memoria-rtl-303/store/unsaved-scratch.txt

git -C /tmp/memoria-rtl-303/store rev-parse HEAD
```

**Observed Session 1 result:**
- `memoria init` created local repository commit `0eb4dc7c6a414ab050fa84447d68dbae2bfbc7cf` (`decapod_dir_required: false`, `privacy: "local_only"`).
- `memoria remember` committed `74f7fa54e05b9cbbcf4172e6d678d3802139a64d` (`durability_state: "local"`, `node_ids: [1, 2]`, `overflow_len: 264`, `overflow_sha256: "f28fe14148bf840d783830a061a22e528727dc5907f0bd77637f8bfc74627a86"`).
- Session 1 ends; close the first AI provider and discard its chat transcript.

#### 2. Session 2: Inspect Directly With Plain Git (No AI Service, No Decapod)

Clone the repository into a clean directory with no original session, provider, or transcript:

```sh
git clone /tmp/memoria-rtl-303/store /tmp/memoria-rtl-303/fresh-clone
git -C /tmp/memoria-rtl-303/fresh-clone rev-parse HEAD
# Observed: 74f7fa54e05b9cbbcf4172e6d678d3802139a64d

# Inspect committed note-data files directly with plain Git and cat
git -C /tmp/memoria-rtl-303/fresh-clone ls-tree -r --name-only HEAD note-data/
# Observed:
# note-data/1
# note-data/2
# note-data/aux/1.json
# note-data/graph

cat /tmp/memoria-rtl-303/fresh-clone/note-data/graph
cat /tmp/memoria-rtl-303/fresh-clone/note-data/aux/1.json
```

**Observed plain-file inspection (without any AI service or `memoria` binary):**
- `note-data/graph` is plain JSON listing `"sources": {"1": "RFC-2026-04 section 3.2 (local durability benchmark, 2026-04-12)"}`, `"labels"`, `"nodes"`, and `"attachments"` pointing to `note-data/aux/1.json` with its SHA-256 digest.
- `note-data/aux/1.json` contains the verbatim `long_body` text (decision, source citation, and open question) and matching `body_sha256`.
- `unsaved-scratch.txt` does **not** exist in `/tmp/memoria-rtl-303/fresh-clone`.

#### 3. Session 2: Recover With a Fresh Authorized Agent (Different Provider)

From a brand-new session with a different provider authorized to read `/tmp/memoria-rtl-303/fresh-clone`:

```sh
memoria --store /tmp/memoria-rtl-303/fresh-clone recall "SQLite WAL checkpoint interval decision"
memoria --store /tmp/memoria-rtl-303/fresh-clone provenance 1
```

**Observed recovery result:**
- `recall` returned `"status": "ok"`, `"revision": "74f7fa54e05b9cbbcf4172e6d678d3802139a64d"`, `"overflow_verified": true`, `"llm_invoked": false`, and the verbatim saved text:
  `"Local task cache WAL decision: Decision: keep SQLite in WAL mode for the local task cache. Source: RFC-2026-04 section 3.2 (local durability benchmark, 2026-04-12). Open question: should checkpoint interval stay at 1000 pages or drop to 250 pages on battery power?"`
- `provenance 1` returned `"recorded_source": "RFC-2026-04 section 3.2 (local durability benchmark, 2026-04-12)"`, `"inferred": false`, `"current_applicability": "current"`, and a `memoria.inclusion.v1` evidence binding (`blob`, `tree`, `graph`, `record_sha256`).

#### 4. Negative Control: Recognizing Missing Context

Query for the topic that stayed only in the uncommitted local scratch file (never saved to Memoria):

```sh
memoria --store /tmp/memoria-rtl-303/fresh-clone recall "billing webhook retry schedule"
```

**Observed negative-control result:**
- Returned `"status": "abstained"`, `"abstention_reason": "no_matching_evidence_in_store"`, `"matches": []`, `"next_action": "not found on main"`.
- A fresh reader immediately sees that no committed record exists for that topic rather than silently guessing from stale chat context.

> Clean up when finished: `rm -rf /tmp/memoria-rtl-303`. For multi-agent write/read handoffs with revisions and historical commit pins, continue to the [Inter-Bot Communications walkthrough](examples.md#inter-bot-communications-walkthrough).
