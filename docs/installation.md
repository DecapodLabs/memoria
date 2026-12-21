# Installation & Setup

Memoria is a single, self-contained Rust binary with zero external database dependencies (`serde` and `serde_json` only).

This page clearly separates **what is available today** from **distribution channels currently planned**.

---

## Availability Matrix

| Method | Status | How to Use |
|---|---|---|
| **Private GitHub Template** | **Available** | One-click private repo creation from `DecapodLabs/memoria`, then build locally with Cargo. |
| **Build from Source (Cargo)** | **Available** | `cargo build --release --locked` or `cargo run --locked -- <cmd>` inside your clone. |
| **Local-Only Directory** | **Available** | Initialize or clone locally with no Git remote; 100% offline. |
| **Prebuilt Standalone Binaries (GitHub Releases)** | **Planned** | Tracked in [DecapodLabs/memoria#128](https://github.com/DecapodLabs/memoria/issues/128). No release tags published yet. |
| **Crates.io (`cargo install memoria`)** | **Planned** | Tracked in [#128](https://github.com/DecapodLabs/memoria/issues/128). `Cargo.toml` currently sets `publish = false`. |
| **Homebrew (`brew install decapodlabs/tap/memoria`)** | **Planned** | Tracked in [#128](https://github.com/DecapodLabs/memoria/issues/128). Not yet in `DecapodLabs/homebrew-tap`. |
| **Nix Flake / Package** | **Planned** | Tracked in [#128](https://github.com/DecapodLabs/memoria/issues/128). No `flake.nix` in repository yet. |

---

## Option 1: Private GitHub Template (Recommended)

This is the fastest way to get a private, multi-device, Git-backed knowledge repository with built-in upstream upgrade support.

1. **Create your private repository:**
   [Create Private Memoria Repository →](https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me)
2. **Clone it locally:**
   ```bash
   git clone git@github.com:<your-username>/memoria.git
   cd memoria
   ```
3. **Build the release binary:**
   ```bash
   cargo build --release --locked
   ```
4. **Optionally put `memoria` on your `PATH`:**
   ```bash
   mkdir -p ~/.local/bin
   cp target/release/memoria ~/.local/bin/memoria
   ```
5. **Verify installation:**
   ```bash
   memoria discover
   ```

> **Privacy check:** Confirm your repository shows the **Private** badge on GitHub. Memoria also includes a built-in safety block in `src/config.rs` that refuses to push personal notes to the public `DecapodLabs/memoria` repository.

---

## Option 2: Local-Only Directory (No GitHub Required)

If you want a completely air-gapped or local-only knowledge graph—no GitHub account, no cloud remote—you can run Memoria in any local Git repository:

```bash
git clone https://github.com/DecapodLabs/memoria.git ~/my-memoria
cd ~/my-memoria
git remote remove origin
cargo build --release --locked
```

Removing `origin` guarantees nothing leaves your machine. All capture, search, ranking, resurfacing, evidence, archival, export, and Glacier commands work 100% offline. When `memoria sync` runs without a remote, it reconciles local `refs/heads/memoria/*` branches and cleanly reports `no_remote` / `local_only`.

---

## Option 3: Run Directly via Cargo

If you prefer not to copy the binary into `PATH`, every command works directly through Cargo:

```bash
cargo run --locked -- discover
cargo run --locked -- status HEAD
```

---

## Private GitHub Template vs. Local-Only Directory

| Aspect | Private GitHub Template | Local-Only Directory |
|---|---|---|
| **Multi-device sync** | Built in via `memoria sync` (Git push/fetch + protected-branch PR fallback) | Manual copy or your own local backup drive |
| **Off-machine backup** | Automatic whenever you sync to your private remote | Managed by your local backup tool (Time Machine, restic, etc.) |
| **Privacy boundary** | Private GitHub repository (protected by your GitHub account & SSH keys) | Strictly local filesystem; zero network traffic |
| **Upstream Memoria upgrades** | Supported via `memoria update-check` / `memoria update` or GitHub Action `memoria-update.yml` | Pull upstream manually when desired |
| **Works offline** | Yes—capture and search work offline; sync when back online | Always offline |

---

## Keeping Your Private Template Repo Up to Date

When Memoria releases engine improvements, your private template repository does **not** use Git submodules. Instead, Memoria provides safe, verified upgrades that guarantee your `note-data/`, `config.toml`, and `memoria.json` remain byte-for-byte untouched:

```bash
memoria update-check
memoria update --approve <upstream-commit-sha>
```

*(Governed template upgrades delegate verification to `decapod >= 0.196.4`; see [Sync, Backup, Recovery & Migration](sync-backup-and-migration/#upgrading-a-private-template-repository) and [Independent Operation & Decapod](decapod-integration/).)*
