# Installation & Setup

Memoria compiles to a single standalone Rust binary with zero external database dependencies (`serde` and `serde_json` only) and zero requirement for Decapod on core operations.

---

## Verified Availability Matrix

| Channel | Status | Observed Details |
|---|---|---|
| **Crates.io (`cargo install memoria-ai --locked`)** | **Available & Verified** | Published as crate `memoria-ai` (`v0.1.0`) on [crates.io](https://crates.io/crates/memoria-ai); installs executable `memoria`. Verified on a clean host under `PATH=<root>/bin:/usr/bin:/bin` with `init`, `remember`, `sync`, and offline `recall`. |
| **Private GitHub Template** | **Available & Verified** | One-click [private template](https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me) or `memoria setup --provision-private --name memoria` (verified live end-to-end with independent fresh-clone offline recall). |
| **Local-Only Store (`memoria init`)** | **Available & Verified** | `memoria init <path>` initializes or validates a local Git store without clobbering existing files. Zero GitHub account required. |
| **Standalone binary (build from source)** | **Available & Verified** | `cargo build --release --locked` produces `target/release/memoria` with zero runtime dependency on Cargo or Decapod. |
| **Prebuilt GitHub Release Tarballs** | **Automated via `release.yml`** | Tag-triggered multi-platform builds for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, and `x86_64-apple-darwin` with per-archive `.sha256` and `SHA256SUMS.txt`. |
| **Nix Flake (`flake.nix`)** | **In-Repo (Ready for Nix hosts)** | Reproducible `flake.nix` (`pname = "memoria-ai"`) included at repository root (`nix build` / `nix run`). |
| **Homebrew Formula (`packaging/homebrew/memoria.rb`)** | **Planned (In-Repo, Pending Tap Release)** | Ready-to-publish formula included in `packaging/homebrew/memoria.rb`; not yet published to `decapodlabs/homebrew-tap`. |

---

## Install From Crates.io (Recommended)

```bash
cargo install memoria-ai --locked
memoria --version
```

The crate name on crates.io is `memoria-ai`, and the installed command is `memoria`.

---

## Two Independent Setup Paths

### Path A: Local-Only Directory (Zero Account, 100% Offline)

Once the `memoria` binary is on your `PATH`:

```bash
memoria --version
memoria init ~/my-memoria
memoria --store ~/my-memoria setup
```

- Preserves any existing files in `~/my-memoria`.
- Creates a local Git repository with an initial commit so `remember` and `recall` work immediately.
- Zero network traffic; `memoria sync` reconciles local branches cleanly and reports `"sync_state": "local_only"`.

### Path B: Private GitHub Repository (Multi-Device Sync)

If you want encrypted-in-transit sync across devices through your own private GitHub repository:

1. **With GitHub CLI (`gh`) authenticated:**
   ```bash
   memoria setup --provision-private --name memoria
   ```
2. **Or in your browser:**
   [Create Private Memoria Repository →](https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me), then clone locally:
   ```bash
   git clone git@github.com:<your-username>/memoria.git
   memoria --store ./memoria setup
   ```

> **Privacy guardrail:** Memoria refuses to write or push personal notes when `origin` points to the public `DecapodLabs/memoria` repository.

---

## Building the Standalone Binary From Source

If you are building from source on macOS or Linux (requires Git and Rust 2021 edition):

```bash
git clone https://github.com/DecapodLabs/memoria.git /tmp/memoria-src
cd /tmp/memoria-src
cargo build --release --locked
mkdir -p ~/.local/bin
cp target/release/memoria ~/.local/bin/memoria
memoria --version
```

After copying `memoria` into `~/.local/bin/memoria`, you can delete `/tmp/memoria-src`—the binary has zero runtime dependency on Cargo, Rust, or the source checkout.

---

## Global Store Selection

Run `memoria` from any directory without `cd`:
- Flag: `memoria --store /path/to/memoria <command>` (alias: `--repo <path>`)
- Environment variable: `MEMORIA_STORE=/path/to/memoria memoria <command>`
