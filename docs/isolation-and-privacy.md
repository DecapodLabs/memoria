# Isolation, Privacy & Git Repositories

Your thoughts, personal decisions, work notes, and research are deeply private. Memoria is built from the ground up so you control **where** your data lives, **who** can see it, and **how** separate contexts stay isolated.

---

## Private GitHub Template & Privacy Implications

When you click the one-click install link:

[Create Private Memoria Repository →](https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me)

GitHub pre-selects **`visibility=private`**, creating a fresh, independent repository under your own account—not a public fork.

### What GitHub Sees vs. What Decapod Labs Sees
- **Decapod Labs sees nothing.** There is no Decapod Labs server, telemetry endpoint, analytics beacon, or cloud sync service.
- **GitHub hosts your private repo** (if you choose to sync to GitHub), subject to your GitHub account security, SSH keys, and repository access controls.
- **Want zero third-party hosting?** Use a [Local-Only Directory](installation/#option-2-local-only-directory-no-github-required) with no remote, or push to your own self-hosted Git server (Gitea, Forgejo, bare SSH server).

### Built-In Privacy Safeguards in Memoria
Memoria enforces multiple fail-closed privacy guards in code:
1. **Hard block on public upstream pushes:** `memoria sync` refuses to push to `DecapodLabs/memoria` (`src/config.rs::is_public_memoria_url`).
2. **Verified private visibility before PRs:** When a protected branch requires a PR fallback (`src/pr_publish.rs`), Memoria runs `gh repo view --json isPrivate`. If the repo is `Public`, it aborts with an error. If visibility is `Unknown`, it keeps changes local (`privacy_unverified`).
3. **Zero-PII CI verification:** Both `memoria status` and `memoria check-ci-diff` validate graph integrity and report counts without printing note text to logs or CI output.
4. **Redacted config output:** `memoria config --redacted` masks your `remote_url` before sharing diagnostics.

---

## Personal, Organizational & Project-Specific Isolation

In Memoria, **one Git repository = one isolated knowledge library**.

This gives you clean, unbreakable boundaries with zero risk of accidentally leaking personal notes into a work context (or vice versa):

| Library | Where It Lives | Access Control |
|---|---|---|
| **Personal Second Brain** | Private personal GitHub repo (`github.com/<you>/memoria`) or local-only folder | Only you |
| **Team / Organization Knowledge** | Private org GitHub repo (`github.com/<org>/team-memoria`) | Org GitHub teams & branch protection |
| **Project-Specific Knowledge** | Dedicated private repo per client or project (`github.com/<org>/project-x-memoria`) | Project collaborators only |

*(Note: Built-in cross-vault search across multiple Memoria repositories from a single librarian query is planned and tracked in [DecapodLabs/memoria#123](https://github.com/DecapodLabs/memoria/issues/123). Today, you open your agent in the repository you want to query, or point it explicitly at separate local checkouts.)*

---

## Sensitivity Controls, Audits & Filtered Exports

Every note supports a 4-level **`sensitivity`** metadata dimension (`0` to `3`):

- **Audit without exposing text:**
  ```bash
  memoria privacy-audit HEAD
  ```
  Classifies note IDs by sensitivity and durability without printing payloads.
- **Fail-closed filtered exports:**
  ```bash
  memoria export HEAD markdown ./shared-notes.md 1
  ```
  The optional trailing `MAX_SENSITIVITY` argument (`0..=3`) guarantees no note above level `1` enters the exported JSON, Markdown, or `.tar.gz` bundle.

---

## Redaction & the Honest Git History Caveat

If you need to remove a sensitive note from active recall and exports:

```bash
memoria redact HEAD <node-id> redact-cleanup
```

- Replaces the node's payload and provenance with `[REDACTED]`.
- Marks the node `Superseded` and `Dismissed`, and blocks accidental resurrection.
- Reports any `unresolved_dependent_copies` (by ID only, never payload).

> **Important Git reality:** Because Git history is append-only, `memoria redact` prevents the note from ever appearing in future searches, resurfacing, or exports—but **prior Git commits still contain the historical bytes**. If you accidentally committed a secret or legally sensitive record that must be purged from history completely, run a filtered `memoria export`, initialize a brand-new repository from that clean export, and delete the old repository and all clones.
