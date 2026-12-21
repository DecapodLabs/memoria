# 5-Minute Getting Started

Go from zero to a working, private, agent-operated knowledge graph in five minutes.

> **New to Memoria? Start with the 2-minute first task before installing anything locally:**
> Follow [First Task: Save Your First xkcd Comic & Recall It From Another Agent](xkcd-quickstart/) to create your private `<github-org>/memoria` repository, save a comic with one agent, and recall it from a different agent in a fresh conversation.

---

## Prerequisites

- **Git** (any modern version with `git fast-import` and `git cat-file`)
- **Rust toolchain** (`cargo` / `rustc`, Rust 2021 edition) to build the `memoria` binary from source
- **Any terminal-capable AI agent** (Claude Code, Codex, Gemini CLI, etc.)—or run `memoria` commands directly yourself

*(Prebuilt standalone binaries, `cargo install memoria`, Homebrew, and Nix packages are planned in [DecapodLabs/memoria#128](https://github.com/DecapodLabs/memoria/issues/128); see [Installation & Setup](installation/) for the full matrix.)*

---

## Minute 1: Create Your Private Library

Click the template link below to create your own **private** GitHub repository from `DecapodLabs/memoria`:

[Create Private Memoria Repository →](https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me)

- Keep **Private** selected. Your personal notes, conversations, and research belong in a private repository—never a public fork.
- Want to keep everything strictly on your laptop with no GitHub account at all? Skip this step and see [Local-Only Directory Setup](installation/#local-only-directory-no-github-required).

---

## Minute 2: Clone and Build Once

Clone your new private repository and build the release binary:

```bash
git clone git@github.com:<your-username>/memoria.git
cd memoria
cargo build --release --locked
```

Verify that Memoria is ready:

```bash
./target/release/memoria discover
```

You'll see a JSON capability manifest listing every command, limit, and configuration rule. (You can also add `./target/release` to your `PATH` or copy `./target/release/memoria` to `~/.local/bin/memoria`.)

---

## Minute 3: Introduce Your Agent to Your Library

Open your preferred AI agent inside your `memoria` directory and paste this one-liner (or add it to your agent's personal instructions):

```text
Use my github memoria repo for important knowledge you think I'll want to retain over time.
```

Because Memoria exposes a self-describing `memoria discover` command and clean JSON stdin/stdout contracts, any terminal-capable agent can immediately learn how to capture, search, link, and sync your notes without a custom plugin or background server.

---

## Minute 4: Capture Something Real

Start talking to your agent naturally about something you just read, decided, or noticed:

> **You:** "I just talked to Sarah about our home solar quotes. SunGrid quoted $24k with a 25-year inverter warranty, while BrightRoof quoted $21k but only a 10-year inverter warranty. Sarah warned that replacing a string inverter around year 12 usually costs $3k–$4k. Save that so we don't forget when we revisit this in the fall."
>
> **Your Agent:** Runs `memoria capture` to store atomic, linked notes under labels like `home`, `solar`, and `quotes`, recording today's timestamp, Sarah as the source, and the cost/warranty tradeoff. Then runs `memoria sync` (if configured) to push to your private Git remote.

Under the hood, Memoria writes a Git commit directly via `git fast-import` onto a pending branch (`refs/heads/memoria/<branch>`) without dirtying your working tree, and `memoria sync` reconciles and fast-forwards your private `main` branch.

---

## Minute 5: Recall It Months Later—Without Remembering the Exact Words

Fast-forward six months. It's October. You don't remember the company names ("SunGrid", "BrightRoof") or the term "string inverter":

> **You:** "Hey, earlier this year someone warned us about a hidden cost in the cheaper roof panel bid. What was the catch?"
>
> **Your Agent:**
> 1. Runs `memoria rank` (local BM25 + trigram-hybrid search) and `memoria evidence` across your graph.
> 2. Follows connected labels and graph hops (`memoria lookup`) to gather the full quote comparison.
> 3. Replies: "In March, Sarah warned that the cheaper $21k BrightRoof solar quote only includes a 10-year inverter warranty, and replacing a string inverter around year 12 typically costs $3k–$4k—making it roughly the same total cost as SunGrid's $24k quote with a 25-year warranty."

No folder hunting. No remembering exact keywords. No digging through six months of chat logs.

---

## What's Next?

- Learn how the [Interchangeable Librarian](interchangeable-librarian/) lets you switch AI tools freely.
- Explore [Capturing, Searching & Recalling](capturing-and-recalling/) to see bookmarks, messages, resurfacing, and hybrid search in action.
- Set up [Sync, Backup, Recovery & Migration](sync-backup-and-migration/) across multiple devices.
