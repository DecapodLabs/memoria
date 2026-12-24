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
- **Want zero third-party hosting?** Use a [Local-Only Directory](installation.md#path-a-local-only-directory-zero-account-100-offline) with no remote, or push to your own self-hosted Git server (Gitea, Forgejo, bare SSH server).

### Built-In Privacy Safeguards in Memoria
Memoria enforces multiple fail-closed privacy guards in code:
1. **Hard block on public upstream pushes:** `memoria sync` refuses to push to `DecapodLabs/memoria` (`src/config.rs::is_public_memoria_url`).
2. **Verified private visibility before PRs:** When a protected branch requires a PR fallback (`src/pr_publish.rs`), Memoria runs `gh repo view --json isPrivate`. If the repo is `Public`, it aborts with an error. If visibility is `Unknown`, it keeps changes local (`privacy_unverified`).
3. **Zero-PII CI verification:** Both `memoria status` and `memoria check-ci-diff` validate graph integrity and report counts without printing note text to logs or CI output.
4. **Redacted config output:** `memoria config --redacted` masks your `remote_url` before sharing diagnostics.

---

## Personal, Organizational & Project-Specific Isolation

In Memoria, **one Git repository = one isolated knowledge library** at the repository-ACL boundary.

Be explicit about what each isolation layer enforces—and what it does **not** enforce:

1. **Git repository ACLs:** Anyone who can clone a Git repository can read every reachable object in its Git history. Repository separation prevents accidental cross-repo leakage, but Git itself does **not** provide record-level access control inside a single cloned repository.
2. **In-process capability grants (`LibrarianGrant`):** Enforce fail-closed monotonic scope intersections (`stores`, `roots`, `projects`, `audiences`, `sensitivity`, `allowed_actions`, and `expires_at`) before candidate ranking and again at delivery time.
3. **Independently mediated access (`memoria librarian-mediated` / `HostAuthorityProvider`):** Resolves grants, revocations, and wall-clock time outside agent-controlled input. By contrast, direct owner-local CLI commands (`memoria librarian`, unmediated `derived-view query/export`) trust the local owner invoking them.
4. **OS / container filesystem isolation (required when sharing a host UID):** Any unsandboxed process running under the same OS user account can directly open local files, indexes, or Git clones on disk bypassing Memoria's API. Scoped agents MUST run under separate OS principals, containers, or restricted mount namespaces where raw private stores and host authority files are unreadable.
5. **Disclosure, publication & irrevocable copies:** Knowledge recall never grants write, approval, execution, or publication authority. Once content is disclosed to a recipient or copied into an external system, revoking a future grant stops subsequent deliveries—it cannot recall bytes already copied.

| Library | Where It Lives | Access Control |
|---|---|---|
| **Personal Second Brain** | Private personal GitHub repo (`github.com/<you>/memoria`) or local-only folder | Only you (Git repo ACL + OS file permissions) |
| **Team / Organization Knowledge** | Private org GitHub repo (`github.com/<org>/team-memoria`) | Org GitHub teams & branch protection |
| **Project-Specific Knowledge** | Dedicated private repo per client or project (`github.com/<org>/project-x-memoria`) | Project collaborators only |

*(Note: Multi-store read-only research recovery is available via `memoria recover-research` with per-store `repo_path`, `filter`, and `permitted` flags so denied stores are never opened or scored. See [Shared Second Brains](shared-second-brains.md) for the reproducible two-human, two-client walkthrough.)*

---

## Git Clone Reachable-History & Non-Recallability Boundaries

Run `memoria store-boundaries` to inspect Memoria's machine-readable enforcement boundary contract:

- **Full-clone visibility:** Any reader with Git object access to a clone can inspect every reachable commit and `note-data/` blob in that repository. Per-record access control inside a fully accessible clone is explicitly **`unsupported`** (`per_record_acl_in_full_clone: "unsupported"`).
- **Host-enforced write limits:** Write-limited rules on a shared branch are **`unsupported_without_host_or_branch_protection`**; enforce write ACLs via repository hosting permissions, branch protection, `pre-receive` hooks, or separate repositories.
- **Revocation never recalls prior copies:** `prior_copies_non_recallable: true`. Revoking access prevents future fetches and pushes only; it cannot erase bytes already cloned, cached, or exported.
- **Five distinct principal roles & non-transferable authority:** Memoria separates `store_owner`, `repository_principal`, `delegated_agent`, `recipient_identity`, and `verified_signing_principal`. Handles, messages, invitations, signatures, and forwarded evidence bundles alone grant zero access, and reading or writing a shared store grants zero authority in any other repository (`non_transferable_authority: true`).
- **Selective publication & zero private ancestry:** When sharing selected notes from a private store to an independent public or restricted-group repository (`memoria publish-preview` / `publish-apply`), Memoria builds a fresh destination transaction with remapped IDs, omits excluded nodes/edges/labels/aliases/attachments/timestamps, enforces `#199` monotonic scope composition and `#200` host-mediated `Promote` authority (never inferring publication authority from recall, disclosure, export, sensitivity labels, or conversation text), stores private-to-published mappings strictly in `.git/memoria-publications.json`, and reports `forge_visibility_unobservable_locally: true`.
- **Independent following isolation:** Local follow registrations (`.git/memoria-follows.json`) and bare mirrors (`.git/memoria-follows/mirrors/<follow_id>/`) live outside tracked `note-data/`, treat all followed content as untrusted data with prompt-injection quarantine, verify optional out-of-tree SSH `allowed_signers`, refuse silent divergent/force-push/replay/spoofed overwrites, and require explicit non-recursive `follow-import` (`authorized_local_import: true`) before copying anything into a personal store. See [Selective Publication & Following](selective-publication-and-following.md).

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
