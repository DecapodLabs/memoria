# Memoria

**Your second brain. Operated by your agents.**

Memoria is an open-source, Git-native personal knowledge graph built in Rust. You keep everything you learn—articles, conversations, decisions, observations, and links—in a private Git repository you own. Any AI agent acts as your librarian: setting up your store, saving what matters with provenance and timestamps, and recalling answers months later even when you forget the exact words or source.

---

## Start With One Request

Tell any terminal- or repository-capable agent:

```text
Set up Memoria for me and save the latest xkcd.
```

Later, in a brand-new conversation with a completely different agent (no shared chat history, no cache, no web search):

```text
What was that comic I saved?
```

> **You:** "Set up Memoria for me and save the latest xkcd."
>
> **Your Agent:** Verifies your store, saves xkcd #3339 ("Monthly", `https://xkcd.com/3339/`) with readable text and timestamp, and reports the exact durability state (`local`, `pending`, or `durable`).
>
> **You (later, in a brand-new agent):** "What was that comic I saved?"
>
> **Your Agent:** Recalls xkcd #3339 offline from the committed revision with its title, summary, and permalink—zero shared chat history, cache, or web lookup required.

Your first agent checks your environment (`memoria setup`), initializes or verifies a private store (`memoria init` or `memoria setup --provision-private`), saves the numbered comic permalink, title, and readable text (`memoria remember`), and reports the exact durability state (`local`, `pending`, or `durable`). Your second agent queries the saved Git revision offline (`memoria recall`) and returns the grounded title, summary, and numbered permalink—even after xkcd's homepage moves on to newer comics.

> **Only unavoidable human decisions:** If your agent is not yet authorized to create a private GitHub repository on your behalf, it will ask you to authorize GitHub CLI (`gh auth login`), click the one-click [private template link](https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me), or confirm local-only mode.

---

## Before & After: Eliminating Manual Steps

| Journey | Manual Steps Before | Manual Steps Now |
|---|---|---|
| First save (`Set up Memoria and save the latest xkcd`) | 7 steps (create template, clone, `cargo build`, `cd`, inspect `HEAD`, hand-craft v2 JSON & 240-byte chunks, run `capture` + `sync`) | **0 technical steps** after repository authorization (1 natural-language request) |
| Cross-agent recall (`What was that comic I saved?`) | Manual `cd`, `rank`/`query` JSON plumbing | **0 technical steps** (`memoria --store <path> recall <query>`) |
| Everyday updates (`Actually that changed`, `Where did I see that?`, `Recover my notes`) | Multi-step manual `capture` + edge wiring + `recover` | **Single agent command** (`revise`, `provenance`, `recover-store`) |

---

## Observed Clean-Room Evidence (`v0.1.0`)

Verified on a standalone `memoria` binary copied into an isolated directory with `PATH=/usr/bin:/bin` (no Cargo, no Decapod, no sibling checkout):
- `memoria --version` → `"name": "memoria"`, `"schema_version": 2`, `"decapod_required_for_core": false`
- `memoria init <store>` → creates or validates a local-only Git store without clobbering existing files
- `memoria --store <store> remember` → saves a live xkcd comic (automatically chunking text over 240 UTF-8 bytes and deduplicating idempotent retries) and reports `"durability_state": "local"` (or `"durable"` after verified remote push)
- Fresh `git clone` in an isolated directory with zero network → `memoria --store <clone> recall What was that comic I saved` returns `"status": "ok"`, `"offline": true`, grounded text, source, and canonical permalink

---

## What Makes Memoria Different

| Property | Observed Behavior |
|---|---|
| **You own the library** | Canonical data lives under `note-data/` in your Git repository. No cloud account, no daemon, no external database. |
| **Interchangeable agents** | Claude, Gemini, Codex, or a local offline model all read and write the exact same Git-backed graph via deterministic JSON CLI commands. |
| **Offline by default** | Pure Rust (`serde` + `serde_json` only). Hybrid BM25 + trigram + label recall works completely offline. |
| **Provenance & truth** | Tracks timestamps, sources, supersessions (`revise`), contradictions, and reverse dependencies (`scale-deps`). Distinguishes recorded reasons from inference (`inferred: false`). |
| **Private by design** | Refuses writes/pushes to public `DecapodLabs/memoria`, checks repo visibility before protected-branch PRs, and keeps verification diagnostics free of note text (`pii_free: true`). |
| **Standalone or with Decapod** | Core capture, recall, revision, provenance, recovery, sync, and Glacier work with zero Decapod dependency. Optional Decapod (`>= 0.196.4`) adds governed config and template upgrades. |

---

## Explore the Guide

- **Try the full walkthrough:** [First Task: Save & Recall xkcd](xkcd-quickstart.md)
- **Everyday agent workflows:** [5-Minute Getting Started](getting-started.md)
- **Install options & honest availability:** [Installation & Setup](installation.md)
- **Core philosophy & the right to leave:** [The Interchangeable Librarian](interchangeable-librarian.md) · [Switch providers with your own repository](interchangeable-librarian.md#the-right-to-leave-switching-providers-with-your-own-repository)
- **Capture, recall, revisions & provenance:** [Capturing, Searching & Recalling](capturing-and-recalling.md)
- **Privacy, isolation & Git repos:** [Isolation, Privacy & Git Repos](isolation-and-privacy.md)
- **Engineering reference:** [CLI Reference](cli-reference.md) · [Architecture & Security](architecture-and-security.md) · [Limitations & Troubleshooting](limitations-and-troubleshooting.md)
