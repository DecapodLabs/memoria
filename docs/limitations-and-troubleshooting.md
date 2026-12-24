# Limitations & Troubleshooting

Memoria is deliberately transparent about what works today, what is planned next, and how to resolve common operational issues.

---

## Available Today vs. Planned Capabilities

| Capability | Status | Tracking / Details |
|---|---|---|
| Crates.io (`cargo install memoria-ai --locked`) | **Available & Verified** | Installs executable `memoria` (`v0.2.0`); verified on a clean host with `init`, `remember`, `sync`, and offline `recall`. |
| Private GitHub template + autonomous setup | **Available & Verified** | `memoria setup --provision-private --name memoria` verified live end-to-end with independent fresh-clone offline recall. |
| Local-only Git repo (100% offline) | **Available & Verified** | Works with zero remote and zero Decapod. |
| Prebuilt standalone binaries (GitHub Releases `v0.2.0`) | **Available & Verified** | Multi-platform Linux/macOS `.tar.gz` + `.sha256` + `SHA256SUMS.txt` verified with `shasum -a 256 -c` and clean-host execution. |
| Homebrew (`brew install decapodlabs/tap/memoria`) | **Available & Verified** | Published in `DecapodLabs/homebrew-tap` (`v0.2.0`) and verified with `brew install` + `brew test`. |
| JSON CLI for any terminal agent (`setup`, `remember`, `recall`, `revise`, `provenance`, `recover-store`) | **Available** | Self-describing JSON stdin/stdout with `--store`/`--repo` and `--version`. |
| Native stdio MCP server (`memoria mcp serve` / `memoria mcp schema`) | **Merged on `main`** | Merged on `main` and shipping in the next release (read-only by default, `--allow-writes`, Content-Length & JSONL framing); IDE plugins remain planned. |
| Automatic local conversation indexing across AI clients | **Planned** | Use `memoria remember` or `import-messages` today. |
| Shared URL / reading-list live ingestion | **Planned** | Use `memoria remember` or `import-bookmarks` today; `check-url` validates offline without fetching. |
| Cross-vault personal librarian auto-discovery | **Planned** | Explicit multi-store search with denied-store isolation is available via `memoria recover-research`. |
| Remote BYOK embeddings / vector DB | **Stub / Offline Fallback** | `remote_byok` requires `remote_consent: true` and currently falls back offline. |
| Glacier 50M-record storage engine (`memoria.scale.v1`) | **Available** | `migrate-glacier`, `get`, `scale-deps`, `scale-history`. |
| Diverged 3-way Glacier branch reconciliation | **Planned** | Fast-forward Glacier sync works today; 3-way reconciliation currently operates on v2 layouts. |
| Automated silent note purging | **Not supported by design** | `retention-preview` is read-only; Git history is never silently rewritten |

---

## Automated Verification vs. Real Client Capabilities

Memoria's quickstart handoff ([First Task: Save & Recall xkcd](xkcd-quickstart.md)) is verified by deterministic offline integration tests and clean-room standalone binary runs. Be clear on what those checks prove—and what depends on your specific AI client:

- **What `tests/xkcd_quickstart_131.rs` proves deterministically (offline in CI):**
  - Saving synthetic comic `N` into an isolated template-like store via `memoria capture` and `memoria sync`, with idempotent retry handling and zero accidental duplicates.
  - Switching the synthetic `"latest"` homepage to comic `N+1`, then having a fresh offline Reader B (clean checkout of `main`, no network, no shared chat history) recall comic `N` with exact citations (note ID, commit SHA, canonical URL, title, timestamp).
  - Saving comic `N+1` afterwards so both `N` and `N+1` remain cleanly distinguishable.
  - Five failure modes: unreadable bookmarks without invented summaries, denied writes, pending PRs invisible on `main` until merged, wrong repositories returning abstention, and revoked read access disclosing nothing.
- **What depends on your mobile, web, or desktop AI client (not tested on a physical phone by CI):**
  - Whether your client can browse live URLs (web access), run local shell commands (`memoria` CLI), or authenticate to a private GitHub repository (`<github-org>/memoria`) with read/write grants.
  - If your client is read-only or cannot run local binaries, review the client capability matrix in [First Task: Save & Recall an xkcd Comic](xkcd-quickstart.md#client-capabilities--honest-boundaries) or run the local CLI commands in [5-Minute Getting Started](getting-started.md).

---

## Known Technical Limits

- **256-byte datagram ceiling:** Each node holds up to 240 UTF-8 payload bytes. Split longer notes into linked atomic datagrams and store large binary files (up to 64 MiB) via `memoria blob-put`.
- **Append-only Git history after `redact`:** `memoria redact` removes a note from active search, resurfacing, and exports and blocks resurrection, but prior Git commits still contain earlier bytes. For hard removal of an accidentally committed secret, run a filtered `memoria export`, initialize a new private repo, and delete the old repository and clones.
- **Full-clone visibility & non-recallable prior copies in shared stores:** Any Git clone exposes all reachable history to its reader (`per_record_acl_in_full_clone: "unsupported"`, `write_limited_in_shared_branch: "unsupported_without_host_or_branch_protection"`, `prior_copies_non_recallable: true`). Isolate distinct audiences into separate repositories or an independently mediated scope. Offline reads from pinned or cached snapshots always report `currency: "unknown"`, `permission_currency: "unknown"`, and `revocation_status_unverifiable_offline: true`. Run `memoria store-boundaries` for the complete machine-readable contract.

---

## Troubleshooting

### `KERNEL_UNSUPPORTED` when running `config` or `update`
**Cause:** Root `config.toml` or a governed template upgrade command (`update`, `auto-update`, `upgrade`, `upgrade-dry-run`, `verify-upgrade`) requires `decapod >= 0.196.4`, and `decapod` was not found or is older than `0.196.4`.
**Fix:**
- Install or upgrade `decapod` (`>= 0.196.4`) and ensure it is on `PATH` (or set `MEMORIA_DECAPOD_BIN=/path/to/decapod`).
- If you want to run Memoria completely without Decapod, remove root `config.toml` and use Git config (`memoria.*`) or environment variables (`MEMORIA_*`) instead.

### `memoria sync` refuses to push to `DecapodLabs/memoria`
**Cause:** Built-in privacy safeguard (`is_public_memoria_url`) prevents accidentally pushing personal notes to the public upstream template repository.
**Fix:** Point `origin` at your own private repository (`git remote set-url origin git@github.com:<your-username>/memoria.git`) or remove `origin` for local-only operation.

### `privacy_unverified` during protected-branch PR fallback
**Cause:** Direct push to `main` was rejected by branch protection, so Memoria checked repo visibility with `gh repo view --json isPrivate` and could not confirm the repository is private (for example, `gh` is not authenticated or offline).
**Fix:** Authenticate GitHub CLI (`gh auth login`), confirm your repository is private, and re-run `memoria sync`. Your commits remain safely preserved locally until verified.

### `memoria` command not found
**Cause:** Release binary hasn't been built or added to `PATH`.
**Fix:** Run `cargo build --release --locked` inside your Memoria repo and either invoke `./target/release/memoria` or copy it into `~/.local/bin/memoria`.
