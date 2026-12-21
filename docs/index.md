# Memoria

**Your second brain. Operated by your agents.**

Memoria is an open-source, Git-native personal knowledge graph built in Rust. You keep everything you learn—conversations, articles, decisions, observations, bookmarks, and research—in a private Git repository you own. Any AI agent you already use acts as your librarian: capturing what matters, connecting ideas over time, and hunting down answers months later even when you forget the exact words or where you read them.

---

## Why Memoria Exists

Every week, you read something sharp, solve a subtle problem, or have a conversation with an AI assistant that clicks. Three months later, you remember *that* you knew the answer—not *where* you saw it or *what* it was called.

Today, that knowledge disappears into:
- **Siloed AI chat histories** locked to one vendor or model.
- **Unorganized note folders** you have to manually tag, file, and maintain.
- **Proprietary cloud tools** where someone else holds your personal history.

Memoria flips the model:

> **You own the library. Agents are the librarians.**
>
> Switch from Claude to Gemini to Codex to a local model next year. Your library stays in your private Git repository, intact, searchable offline, and with full history.

---

## What It Feels Like in Practice

You don't learn a query language or file notes into folders. You just talk to your agent in your Memoria directory:

> **You (in March):** "Just read a great paper on why Postgres vacuum stalls when a long-running analytics query holds a snapshot open. Remember that—it explains why our Monday morning reports slow down writes."
>
> **Your Agent:** Captures the insight, links it to your Postgres and Monday-reporting context, records today's timestamp and source, and commits it to your private Memoria graph.

Six months later, you've forgotten the words "vacuum" and "snapshot":

> **You (in September):** "Wait—what was that thing about why our database writes get sluggish at the start of the week?"
>
> **Your Agent:** Searches your Memoria graph by meaning, time, and graph connections, finds the March note, and answers with the exact explanation, date, and provenance—plus any newer notes that updated or superseded it.

---

## Start in 60 Seconds

1. **Create your private library** on GitHub using the one-click private template:
   [Create Private Memoria Repository →](https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me)
2. **Clone it locally and build once:**
   ```bash
   git clone git@github.com:<your-username>/memoria.git
   cd memoria
   cargo build --release --locked
   ```
3. **Open your favorite agent inside that folder** (Claude Code, Codex, Gemini CLI, or any terminal-capable agent) and tell it:
   ```text
   Use my github memoria repo for important knowledge you think I'll want to retain over time.
   ```

That's it. Talk normally. Your agent discovers Memoria's commands (`memoria discover`), captures what's worth keeping, and searches your graph when you ask.

---

## Key Capabilities at a Glance

| What you want | How Memoria handles it |
|---|---|
| **Zero vendor lock-in** | Plain Git repository storing canonical data under `note-data/`. No cloud account, no daemon, no external database. |
| **Works offline** | Pure Rust binary (`serde` + `serde_json` only). Offline BM25 + local trigram-hybrid search runs locally in milliseconds. |
| **Knows what changed** | Tracks timestamps, sources, revision history, supersessions, contradictions, and reverse dependencies. |
| **Scales for a lifetime** | Built-in **Glacier** sharded storage engine (`memoria.scale.v1`) qualified up to 50 million records. |
| **Private by design** | Refuses to push to public `DecapodLabs/memoria`, checks repo privacy before opening PRs, and supports sensitivity-gated exports and redaction. |
| **Standalone or with Decapod** | Core capture, search, sync, and Glacier work with zero Decapod dependency. Optional Decapod (`>= 0.196.4`) adds governed config and template upgrades. |

---

## Where to Go Next

- **Want to try it right now?** Follow the [5-Minute Getting Started Guide](getting-started/).
- **Checking install options?** See [Installation & Setup](installation/) for what is available today vs. planned (`Cargo`, `Homebrew`, `Nix`, prebuilt binaries).
- **Want to understand the philosophy?** Read [The Interchangeable Librarian](interchangeable-librarian/).
- **Want real-world stories?** Browse [Practical Examples](examples/) for researchers, engineers, and everyday users.
- **Building with Memoria or auditing it?** Jump to the [CLI Reference](cli-reference/) or [Architecture & Security](architecture-and-security/).
