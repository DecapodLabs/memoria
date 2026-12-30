# Sync, Backup, Recovery & Migration

Because Memoria's canonical database is plain Git history under `note-data/`, synchronization, backup, recovery, and migration are transparent, auditable, and completely independent of any cloud vendor.

---

## Multi-Device Synchronization (`memoria sync`)

Run `memoria sync` (or let your agent run it after capturing) to keep laptops and workstations in sync through your private Git remote:

```bash
memoria sync
```

What `memoria sync` does in one deterministic pass:
1. **Fetch** updates from your configured private remote (default `origin`).
2. **Reconcile** local and remote changes. If your local branch is behind, Memoria fast-forwards it. If the branches have diverged, Memoria uses three-way reconciliation to combine compatible changes.
3. **Drain** any pending `refs/heads/memoria/*` capture branches into `main`.
4. **Verify & push** fast-forward-only to your private remote (verified with `git ls-remote`; refuses to push to public `DecapodLabs/memoria`).
5. **Protected-branch PR fallback:** If your private `main` branch has branch protection enabled and rejects direct pushes, Memoria checks that the repo is private via `gh repo view`, pushes to `memoria/pr-<short-tree>`, opens a zero-PII PR, requests `--auto --merge` (never `--admin`), and verifies incorporation by `note-data` tree OID.
6. **Optional post-sync update check:** If `[updates] auto_apply = true` is configured in `config.toml` with a valid external SSH signer, checks for upstream Memoria upgrades.

### When both devices made changes

Memoria compares each branch with its last common ancestor (the merge base). Both branch tips and the merge base must use the same supported layout, either flat v2 or Glacier v1 (`memoria.scale.v1`). Sync stops if it cannot identify a unique merge base or if the three revisions mix flat and Glacier layouts.

For example, two devices can add different notes while offline and sync them later. If they assign the same new note ID to different content, Memoria reports a conflict. Keep both versions and review the changes before retrying.

### Configuring Automatic Sync
Configure sync behavior in root `config.toml`, Git config (`memoria.autoFetch`, `memoria.autoMerge`, `memoria.autoPush`, `memoria.remote`), or environment variables (`MEMORIA_AUTO_FETCH`, `MEMORIA_AUTO_MERGE`, `MEMORIA_AUTO_PUSH`, `MEMORIA_REMOTE`):

```toml
[sync]
auto_fetch = true
auto_merge = true
auto_push = true
remote = "origin"
```

Inspect your active settings and where each value came from (with `remote_url` safely masked):

```bash
memoria config --redacted
```

---

## Sharing Knowledge Safely

- **Shared team library:** Create a private GitHub repository for your team or project. Collaborators clone it, run their own agents, and sync via `memoria sync` (with branch protection + PR reviews if desired).
- **One-off filtered share:** Export a sensitivity-bounded subset as Markdown, JSON, or `.tar.gz`:
  ```bash
  memoria export HEAD markdown ./handover.md 1
  memoria export HEAD tar.gz ./handover.tar.gz 1
  ```
  Notes with `sensitivity > 1` are strictly excluded (`PermittedExportView`).

---

## Backup & Recovery

### Named Snapshots
Tag a known-good state before a major reorganization or migration:

```bash
memoria snapshot HEAD pre-migration-2026
```

### Clean-Room Recovery (`memoria recover`)
Your entire knowledge graph lives in `note-data/` inside Git. Derived caches under `<git-common-dir>/memoria/` (`index/`, `archive/`, `inbox/`) are strictly disposable.

To verify a backup or recover onto a brand-new machine:

```bash
git clone git@github.com:<your-username>/memoria.git
cd memoria
cargo build --release --locked
memoria recover HEAD <expected-note-data-tree-oid>
```

`memoria recover` verifies the exact `note-data` tree OID and validates every graph invariant without needing any prior cache or Decapod state.

### Age-Based Local Archival (`memoria archive`)
Create atomic `.tar.gz` archives of older records under `<git-common-dir>/memoria/` (outside `note-data/`):

```bash
memoria archive-status HEAD <now-unix-secs> <cutoff-unix-secs>
memoria archive HEAD <now-unix-secs> <cutoff-unix-secs>
```

---

## Migration

### 1. Migrating from v2 Flat Layout to Glacier (`memoria.scale.v1`)
As your library grows past tens of thousands of notes, migrate to the **Glacier** sharded storage engine (qualified up to 50 million records):

```bash
memoria migrate-glacier HEAD glacier-migration
memoria sync
```

- Reversible: all prior v2 commits remain intact in Git history.
- `memoria status`, `lookup`, `rank`, `capture`, `sync`, `verify-data`, and `check-ci-diff` automatically detect Glacier and dispatch transparently.
- `memoria scale-history` traces any note ID seamlessly across both v2 and Glacier commits.

### 2. Migrating Legacy `memoria.json` to `config.toml`
```bash
memoria migrate-config
```
Reversibly migrates legacy `memoria.json` settings into root `config.toml` while keeping `memoria.json` intact.

---

## Upgrading a Private Template Repository

Because your private Memoria repo was created from a GitHub template (not a submodule), Memoria provides a verified upgrade workflow that guarantees your `note-data/`, `config.toml`, and `memoria.json` remain **byte-for-byte unchanged**:

1. **Check for updates:**
   ```bash
   memoria update-check
   ```
2. **Preview what will change (dry run):**
   ```bash
   memoria upgrade-dry-run HEAD <upstream-sha>
   ```
3. **Apply an approved update:**
   ```bash
   memoria update --approve <upstream-sha>
   ```
   Or trigger the included `.github/workflows/memoria-update.yml` workflow manually from GitHub Actions, which opens a verified PR on `memoria-upgrade/upgrade-<sha12>`.

> **Security note:** Unattended `auto_apply = true` requires an offline SSH trust anchor (`git config --local memoria.updateAllowedSigners /path/outside/repo/allowed_signers`) stored **outside** the replaceable repository tree, plus anti-rollback verification.
