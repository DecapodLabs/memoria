# Installation & Setup

Memoria compiles to a single standalone Rust binary with zero external database dependencies (`serde` and `serde_json` only) and zero requirement for Decapod on core operations.

---

## Upgrading to 0.2.0

**Breaking write change.** Update clients before writing. Supply a complete `classification` object on each `memoria remember` request and each entry in `nodes` for `memoria capture`. All 14 fields are required. Replace legacy partial metadata and use `"unknown"` for unknown values. Run `memoria schema` for a complete example or read `classification_schema` in `memoria discover`.

`memoria rank` remains the default ranking method. To opt in to `memoria prism-relevance`, supply your own history with the request on standard input.

## Available installation methods

Homebrew, release archives and Cargo are available today. Nix can build a checkout with the flake. **Planned** formats include Windows MSI and native Linux DEB and RPM packages.

### Install with Homebrew

Homebrew and [GitHub Releases](https://github.com/DecapodLabs/memoria/releases/latest) provide native binaries for Apple Silicon and Intel macOS, and ARM64 and x86-64 GNU/Linux. Git manages the store. No Rust toolchain is needed for these binaries.

```sh
brew install DecapodLabs/tap/memoria
memoria --version
```

Run `brew update` followed by `brew upgrade memoria` to upgrade and `brew test DecapodLabs/tap/memoria` to check the installed version. Agents can parse the JSON from `memoria --version` and check `name`, `crate_name` and `version` before writing data.

### Linux runtime compatibility (glibc floor)

Direct GNU/Linux release archives (`aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`) and the corresponding Linux Homebrew formula payload dynamically link against the system glibc loader. Keep direct archive results separate from Homebrew and the self-contained Nix closure:

- **Published `v0.1.1` and `v0.2.0` archives (immutable):** Both `aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu` binaries were built on Ubuntu 24.04 and import `GLIBC_2.39` (verified via `readelf -V`). They run on Ubuntu 24.04+ and other distributions with glibc 2.39+, and fail before `main` on Debian 12 (glibc 2.36). Existing tags, archives, and checksums for `v0.1.1` and `v0.2.0` are preserved unchanged.
- **Declared oldest supported GNU/Linux floor (future releases):** Release builds after `v0.2.0` build native Linux archives inside Debian 12 (bookworm, **glibc 2.36**) on both `aarch64` and `x86_64`, enforce `<= GLIBC_2.36` via automated `readelf -V` symbol checks on the extracted release binary, and execute the extracted binary offline in Debian 12 userspace before publishing.
- **No-compilation fallback for older Linux distributions (including Debian 12 on `v0.1.1`/`v0.2.0`):** Use the signed Nix closure from `https://memoria.cachix.org`, which carries its own runtime closure instead of relying on host glibc 2.39 (verified offline on Debian 12 ARM64 with local builds disabled):

```sh
nix run --accept-flake-config github:DecapodLabs/memoria/v0.1.1 -- --version
```

Replace `/v0.1.1` with any release tag with flake support, or omit the tag to run `main`.

### Nix with optional Cachix substitution

```sh
nix run --accept-flake-config github:DecapodLabs/memoria -- --version
nix profile install --accept-flake-config github:DecapodLabs/memoria
```

The default reference follows main. Append `/vX.Y.Z` to pin a release with flake support. Only accept configuration from a trusted revision. The flake requests read access to `https://memoria.cachix.org` with public key `memoria.cachix.org-1:lLNMjIbmkPi6neaLUIXz9fIWNj5aOhbtgiNtbRqku20=`. Multi-user Nix may require the administrator to trust that substituter and key. No token is needed. Cache misses build from pinned sources. In a checkout use `nix build --accept-flake-config` and run `./result/bin/memoria --version`.

### Verify a GitHub Release

Run with GitHub CLI and `shasum` installed. All four hashes are also in the release's `SHA256SUMS.txt`.

```sh
set -eu
repo=DecapodLabs/memoria
tag=$(gh release view -R "$repo" --json tagName -q .tagName)
case "$(uname -s)" in
  Darwin) os=apple-darwin ;;
  Linux) os=unknown-linux-gnu ;;
  *) exit 1 ;;
esac
case "$(uname -m)" in
  arm64|aarch64) arch=aarch64 ;;
  x86_64) arch=x86_64 ;;
  *) exit 1 ;;
esac
archive="memoria-$tag-$arch-$os.tar.gz"
cd "$(mktemp -d)"
gh release download "$tag" -R "$repo" -p "$archive" -p "$archive.sha256"
shasum -a 256 -c "$archive.sha256"
tar -xzf "$archive" memoria
mkdir -p "$HOME/.local/bin"
install -m 755 memoria "$HOME/.local/bin/memoria"
"$HOME/.local/bin/memoria" --version
```

Keep `~/.local/bin` on your PATH.

### Build from source

```sh
cargo install memoria-ai --locked
memoria --version
```

The published package is `memoria-ai` and the command is `memoria`. To install a checkout instead, run `cargo install --path . --locked` at its root.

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
source_dir="$(mktemp -d)"
git clone https://github.com/DecapodLabs/memoria.git "$source_dir"
cd "$source_dir"
cargo build --release --locked
mkdir -p ~/.local/bin
cp target/release/memoria ~/.local/bin/memoria
~/.local/bin/memoria --version
```

Once you verify the installed binary, leave the temporary directory. You can delete the checkout at `"$source_dir"`. The binary runs independently of Cargo, Rust and the source checkout.

---

## Global Store Selection

Run `memoria` from any directory without `cd`:
- Flag: `memoria --store /path/to/memoria <command>` (alias: `--repo <path>`)
- Environment variable: `MEMORIA_STORE=/path/to/memoria memoria <command>`
