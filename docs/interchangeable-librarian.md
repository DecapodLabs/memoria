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

Today, agents interact with Memoria through its **self-describing JSON CLI**:

1. **Discovery:** An agent runs `memoria discover` to inspect the exact available commands, limits (`max_datagram_bytes: 256`, `max_hops: 3`, `max_limit: 256`), and config rules.
2. **Capture:** The agent pipes structured JSON into `memoria capture`, splitting longer thoughts into linked atomic datagrams with 14-dimension metadata (importance, confidence, durability, sensitivity, temporal kind, provenance).
3. **Recall & Verification:** The agent queries your library via `memoria rank`, `memoria query`, `memoria lookup`, `memoria evidence`, and `memoria resurface-context` (which even fits results into a compact token budget).
4. **Safety:** Before trusting retrieved text from external sources, the agent can run `memoria scan-injection` to wrap untrusted content in non-executable data envelopes (`untrusted_data: true, executable: false`).

### What About MCP or IDE Extensions?

- **Available today:** Shell / CLI JSON interface (works immediately with any terminal-capable agent—Claude Code, Codex, Gemini CLI, Aider, custom scripts).
- **Planned / Not yet shipped:** A native Model Context Protocol (MCP) server, dedicated IDE extensions, and automatic background conversation indexing across local AI clients.

Because the CLI is completely self-contained and JSON-native, you don't need to wait for an MCP server or vendor plugin to use Memoria with your agents today.
