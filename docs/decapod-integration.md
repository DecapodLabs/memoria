# Independent Operation & Optional Decapod Integration

Memoria and Decapod are companion tools from Decapod Labs with distinct responsibilities—and **Memoria does not require Decapod to capture, search, sync, or recover your knowledge.**

---

## Independent Operation (Zero Decapod Required)

You can use Memoria completely standalone on any machine with Git and Rust—without installing `decapod` at all.

When `decapod` is not installed (and no root `config.toml` requires external kernel validation), all of the following work 100% independently and offline:

- **Core knowledge graph:** `discover`, `status`, `get`, `capture`, `query`, `lookup`, `verify`, `resurface`, `snapshot`, `recover`
- **Ranked retrieval & truth:** `rank`, `resurface-context`, `evidence`, `scan-injection`
- **Glacier 50M-record engine:** `migrate-glacier`, `scale-deps`, `scale-history`
- **Sync & verification:** `sync`, `verify-data`, `check-ci-diff`
- **Lifecycle, privacy & ingest:** `export`, `privacy-audit`, `redact`, `dedupe`, `contradictions`, `archive`, `archive-status`, `index`, `inbox-list`, `import-bookmarks`, `import-messages`, `check-url`, `blob-put`, `blob-verify`
- **Configuration via Git config & environment variables:** `memoria.autoFetch`, `memoria.autoMerge`, `memoria.autoPush`, `memoria.remote`, `MEMORIA_*`, or legacy `memoria.json`

---

## When Optional Decapod Integration Applies

If you install **`decapod >= 0.196.4`** (auto-discovered via `MEMORIA_DECAPOD_BIN`, `PATH`, `~/.cargo/bin/decapod`, `/opt/homebrew/bin/decapod`, or `/usr/local/bin/decapod`), Memoria delegates two governance-grade capabilities to the Decapod kernel (`src/decapod_kernel.rs`):

| Capability | Requires Decapod (`>= 0.196.4`)? | What It Does |
|---|---|---|
| **Root `config.toml` external config resolution** | Yes (when `config.toml` is present) | Validates `[retention]`, `[sync]`, and `[updates]` via `decapod config external` with full provenance tracking. If root `config.toml` is absent, Memoria gracefully skips this. |
| **Governed template-fork upgrades** | Yes (`upgrade`, `upgrade-dry-run`, `verify-upgrade`, `update`, `auto-update`) | Delegates preservation and upgrade verification (`decapod config preservation`, `upgrade-plan`, `upgrade-verify`, `upgrade-apply`) to guarantee `note-data/`, `config.toml`, and `memoria.json` stay byte-for-byte untouched. |

If a command requires Decapod and the binary is missing or older than `0.196.4`, Memoria fails closed with a clear `KERNEL_UNSUPPORTED` JSON error rather than guessing.

---

## How Memoria and Decapod Complement Each Other

| Dimension | Memoria | Decapod |
|---|---|---|
| **What it owns** | Long-lived personal, research, and organizational knowledge across time, agents, and devices | Repository-scoped engineering governance, task custody, isolated workspaces, and commit proof gates |
| **Primary storage** | Your private Memoria Git repository (`note-data/`) | Governed software repositories (`.decapod/`) |
| **Typical question** | *"What did we learn six months ago about why Postgres vacuum stalled on Mondays?"* | *"Is this PR validated against every required proof gate before merge?"* |

Using both together means your coding agents govern their software changes with [Decapod](https://decapodlabs.ai/docs/decapod/) while preserving cross-project lessons, research, and personal memory in Memoria—without mixing personal notes into project repositories.
