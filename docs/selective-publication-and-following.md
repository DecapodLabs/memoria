# Selective Publication & Independent Following

Private-first remains Memoria's default. You can keep your entire personal second brain private while selectively publishing an approved subset of notes—with permitted sources, labels, relations, and attachments—into an independent public or access-restricted Git repository, and independently follow published Memoria repositories owned by other people without a daemon, broker, account, or social graph.

> **Synthetic example notice:** Every owner, store identifier, SSH key, and note below is synthetic. Never publish real personal data, credentials, or private paths during testing, and never change the visibility of an existing private Memoria repository to public.

---

## Core Guarantees

### Selective Publication (`publish-preview`, `publish-apply`, `publish-withdraw`)

1. **Zero private ancestry in destinations:** Every destination (`P_A` for public readers, `G_AB` for a trusted group) is an independent Git repository whose complete reachable history contains only what was explicitly authorized for that audience—from its very first object. Memoria constructs a fresh destination datagram/graph transaction (`note-data/`) and never pushes, merges, or cherry-picks private source commits.
2. **Explicit authorization & fail-closed preconditions:** Publication binds `actor`, exact `source_revision` (must match source `HEAD`), `selected_node_ids`, explicit `included_related_node_ids`, `destination_repo_path`, `destination_store_id`, `visibility` (`public` | `restricted_group`), `audience`, and mandatory `affirmative_public_intent: true` for `public`. Unknown visibility, stale revisions, wrong remotes/store IDs, or missing authority fail closed leaving both source and destination byte-identical.
3. **Monotonic scope & independently mediated authority:** When `MEMORIA_HOST_AUTHORITY_FILE` or `host_authority_path` is configured (`FileBackedHostAuthority`), Memoria enforces independent live `Promote` authorization on both source and destination under monotonic scope composition (`ScopeConstraint`, `LibrarianGrant`, `intersect_source_permissions`). Recall, disclosure, export permissions, `PublicSafe` sensitivity labels, conversation text, URLs, or public-looking remote names **never** imply publication authority. Standalone owner-local publication remains usable with explicit `owner_local_authorized: true`.
4. **Exact preview & approval digest:** `publish-preview` computes a deterministic SHA-256 `approval_digest` over the canonical remapped outgoing projection, source revision, destination identity, visibility, audience, and authority epoch, returning exact outgoing content plus a zero-canary `omitted_summary` with **zero** Git mutations. Any change invalidates `approval_digest`.
5. **Private mapping stays private:** Private-source-to-published-revision mappings are persisted only in the private source repository's local `.git/memoria-publications.json` (never committed into any destination repository).
6. **Idempotency, concurrency & withdrawal:** Repeated `publish-apply` calls for the same selection are idempotent (`idempotent_replay: true`, zero duplicate commits). Concurrent destination edits reconcile cleanly without blind overwrites. `publish-withdraw` appends a withdrawal notice to the destination's own history, suppresses current recall, and never triggers automatic republication on future private edits.

### Independent Following (`follow-add`, `follow-list`, `follow-remove`, `follow-refresh`, `follow-recall`, `follow-import`)

1. **Explicit local registry & isolated mirrors:** Followed references live in `.git/memoria-follows.json` and bare read-only mirrors under `.git/memoria-follows/mirrors/<follow_id>/`—completely outside tracked `note-data/`. Every follow enforces `bidirectional_access: false`, `transitive_follow: false`, `grants_authority: false`, and `shares_credentials: false`.
2. **On-demand refresh & revision safety:** `follow-refresh` fetches explicitly on demand into a staging ref and commits the pinned checkpoint atomically only after verification (surviving duplicate and interrupted fetches cleanly). It deduplicates by immutable `(store_id, revision)` and detects divergent refs / force-push rewrites, forks/replays, truncated/shallow history, renamed publishers (keyed by immutable `store_id` + SSH signing key), spoofed publishers, and revoked access while preserving earlier pinned snapshots.
3. **Untrusted data quarantine:** All followed content is scanned as untrusted data (`untrusted_data: true`, `instructions_inert: true`). Injected directives are quarantined (`quarantined: true`, `policy_modified: false`, `grants_modified: false`, `replays_instructions: false`) and blocked from local import.
4. **Deliberate local retention:** Read-only `follow-recall` never mutates your personal store. Local capture requires explicit `follow-import` with `authorized_local_import: true` and explicit `node_ids` (recursive full-graph imports are rejected), preserving external attribution and exact `(source_store_id, source_revision, source_node_id)` provenance without modifying existing personal facts or owner preferences.

---

## Honest Boundaries: Forge Visibility & Prior-Copy Non-Recallability

- **Forge visibility is unobservable locally:** Local Git commands cannot independently verify whether a hosted remote (GitHub, GitLab, Forgejo, etc.) is truly private or public on the remote server. Every selective publication response honestly emits `forge_visibility_unobservable_locally: true`. Verify remote visibility directly at your hosting provider before pushing sensitive group repositories.
- **Git history & prior copies cannot be recalled:** `publish-withdraw` suppresses withdrawn records from current recall and exports (`current_recall_suppressed: true`), and revoking group access stops future fetches (`future_fetch_denied: true`). However, Git history is append-only (`history_irrevocable_in_git: true`) and previously cloned, mirrored, cached, or exported bytes remain non-recallable (`prior_copies_non_recallable: true`).
- **Offline currency limits:** `follow-recall` reads the pinned local mirror snapshot without silently touching the network and therefore always reports `offline_snapshot: true`, `currency: "unknown"`, `permission_currency: "unknown"`, and `revocation_status_unverifiable_offline: true`.

---

## Reproducible Three-Owner Synthetic Walkthrough (Online & Offline)

This walkthrough simulates three independent owners (`A`, `B`, `C`) entirely offline using local bare Git remotes and disposable Ed25519 SSH keys.

### 1. Provision Isolated Stores and Independent SSH Keys

```sh
WORK="$(mktemp -d)"
mkdir -p "$WORK/keys"

ssh-keygen -q -t ed25519 -N "" -f "$WORK/keys/owner_a"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/keys/owner_b"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/keys/owner_c"

# Out-of-tree allowed signers maintained independently by Owner B
printf 'owner-a@example.invalid %s\n' "$(cat "$WORK/keys/owner_a.pub")" > "$WORK/signers_a"
printf 'owner-c@example.invalid %s\n' "$(cat "$WORK/keys/owner_c.pub")" > "$WORK/signers_c"

for name in priv-a pub-a group-ab priv-b pub-c; do
  memoria init "$WORK/seed-$name" >/dev/null
  git clone --bare "$WORK/seed-$name" "$WORK/$name.git"
  rm -rf "$WORK/seed-$name"
done

git clone "$WORK/priv-a.git"   "$WORK/a-priv"
git clone "$WORK/pub-a.git"    "$WORK/a-pub"
git clone "$WORK/group-ab.git" "$WORK/a-group"
git clone "$WORK/priv-b.git"   "$WORK/b-priv"
git clone "$WORK/pub-c.git"    "$WORK/c-pub"

# Bind Owner A checkouts + SSH signing
for wt in a-priv a-pub a-group; do
  git -C "$WORK/$wt" config user.name "owner-a@example.invalid"
  git -C "$WORK/$wt" config user.email "owner-a@example.invalid"
  git -C "$WORK/$wt" config gpg.format ssh
  git -C "$WORK/$wt" config user.signingkey "$WORK/keys/owner_a"
  git -C "$WORK/$wt" config commit.gpgsign true
done
git -C "$WORK/a-priv"  config memoria.storeId "priv-store-a"
git -C "$WORK/a-pub"   config memoria.storeId "pub-store-a"
git -C "$WORK/a-pub"   config memoria.visibility "public"
git -C "$WORK/a-pub"   config memoria.audience "public_readers"
git -C "$WORK/a-group" config memoria.storeId "grp-store-ab"
git -C "$WORK/a-group" config memoria.visibility "restricted_group"
git -C "$WORK/a-group" config memoria.audience "group-ab"

# Bind Owner C public store + SSH signing
git -C "$WORK/c-pub" config user.name "owner-c@example.invalid"
git -C "$WORK/c-pub" config user.email "owner-c@example.invalid"
git -C "$WORK/c-pub" config gpg.format ssh
git -C "$WORK/c-pub" config user.signingkey "$WORK/keys/owner_c"
git -C "$WORK/c-pub" config commit.gpgsign true
git -C "$WORK/c-pub" config memoria.storeId "pub-store-c"
```

### 2. Owner A Captures Private Notes and Selectively Publishes to `P_A`

Agent-facing natural-language request:
> *"Preview publishing note 1 with its approved source to my public Memoria, omitting private notes, labels, and timestamps; then publish it after I approve the digest."*

```sh
# Capture a public-safe note and a private canary note in A's private store
memoria --store "$WORK/a-priv" remember <<'EOF'
{
  "text": "Owner A public finding: deterministic datagram projections keep private history isolated.",
  "source": "https://example.invalid/paper-1",
  "labels": ["architecture", "private:scratch"],
  "classification": {
    "schema_version": 2,
    "fields": {
      "importance": 2, "priority": 1, "relation_weight": 2, "relation_depth": 1,
      "source_value": 2, "confidence": 2, "durability": 3, "sensitivity": 0,
      "node_kind": 1, "source_kind": 0, "knowledge_kind": 0,
      "temporal_kind": 2, "derivation_kind": 0, "maintenance_state": 0
    }
  },
  "sync": true
}
EOF

SRC_REV="$(git -C "$WORK/a-priv" rev-parse HEAD)"

# Step 1: Preview (zero Git mutations) and obtain exact approval_digest
DIGEST="$(memoria --store "$WORK/a-priv" publish-preview <<EOF | jq -r '.approval_digest'
{
  "actor": "owner-a",
  "source_revision": "$SRC_REV",
  "selected_node_ids": [1],
  "destination_repo_path": "$WORK/a-pub",
  "destination_store_id": "pub-store-a",
  "visibility": "public",
  "audience": "public_readers",
  "affirmative_public_intent": true,
  "approved_attribution": "Owner A",
  "approved_labels": ["architecture"],
  "owner_local_authorized": true
}
EOF
)"

# Step 2: Apply approved projection into independent public store P_A
memoria --store "$WORK/a-priv" publish-apply <<EOF
{
  "actor": "owner-a",
  "source_revision": "$SRC_REV",
  "selected_node_ids": [1],
  "destination_repo_path": "$WORK/a-pub",
  "destination_store_id": "pub-store-a",
  "visibility": "public",
  "audience": "public_readers",
  "affirmative_public_intent": true,
  "approved_attribution": "Owner A",
  "approved_labels": ["architecture"],
  "owner_local_authorized": true,
  "approval_digest": "$DIGEST"
}
EOF
```

For host-mediated environments (`#200`), set `MEMORIA_HOST_AUTHORITY_FILE=/path/to/host_policy.json` (granting `allowed_actions: ["promote"]` on both `priv-store-a` and `pub-store-a`) and omit `owner_local_authorized`.

### 3. Owner B Follows `P_A` and `P_C`, Recalls Offline, and Deliberately Imports One Record

Agent-facing natural-language request:
> *"Follow Owner A's public Memoria and Owner C's public Memoria without sharing my private store; refresh on demand, cite each owner separately, and import only Owner A's note 1 into my local store."*

```sh
# Register explicit follows in B's local .git/memoria-follows.json (zero tracked note-data writes)
memoria --store "$WORK/b-priv" follow-add <<EOF
{
  "follow_id": "owner-a-public",
  "store_id": "pub-store-a",
  "remote_url": "$WORK/pub-a.git",
  "trusted_ref": "refs/heads/main",
  "read_scope": "public",
  "allowed_signers_path": "$WORK/signers_a",
  "publisher_label": "Owner A",
  "expected_signer_principal": "owner-a@example.invalid"
}
EOF

# Online path: explicit on-demand refresh into isolated bare mirror
echo '{"follow_id":"owner-a-public"}' | memoria --store "$WORK/b-priv" follow-refresh

# Offline path: bounded pinned read-only recall (never touches network)
echo '{"follow_id":"owner-a-public","query":"datagram"}' | memoria --store "$WORK/b-priv" follow-recall

# Deliberate non-recursive local retention (explicit node_ids + authorized_local_import: true)
echo '{"follow_id":"owner-a-public","node_ids":[1],"authorized_local_import":true,"local_labels":["external-research"]}' \
  | memoria --store "$WORK/b-priv" follow-import
```

### 4. Owner A Withdraws a Published Record

```sh
memoria --store "$WORK/a-priv" publish-withdraw <<EOF
{
  "actor": "owner-a",
  "destination_repo_path": "$WORK/a-pub",
  "destination_store_id": "pub-store-a",
  "visibility": "public",
  "audience": "public_readers",
  "destination_node_ids": [1],
  "reason": "Superseded by revised public specification",
  "owner_local_authorized": true
}
EOF
```

When Owner B runs `follow-refresh`, Memoria reports the withdrawal, flags Owner B's locally imported note in `dependent_review_candidates.local_dependents` (`auto_modified: false`), suppresses node `1` from current `follow-recall`, and preserves historical recall at the earlier pinned commit.

---

## Per-Client Behavior Notes (`#172`)

Because selective publication and independent following are implemented strictly in the standalone Rust `memoria` CLI (`crates/memoria-core/src/{selective_publish,follow}.rs` + `src/main.rs`) with zero daemon or hosted service, every CLI-capable client operates identically against the same local Git repositories:

| Client Environment | Online Behavior | Offline Behavior | Isolation / Trust Boundary |
|---|---|---|---|
| **Claude Code / Codex / Gemini CLI / Cursor terminal agents** | Runs `publish-preview` -> asks owner to review `approval_digest` -> runs `publish-apply`; runs `follow-refresh` on demand. | Runs `follow-recall`, `follow-list`, `follow-import`, and `publish-preview` completely offline against local Git repos and pinned mirrors (`currency: "unknown"`). | Host-mediated environments export `MEMORIA_HOST_AUTHORITY_FILE` outside agent-writable paths and keep `allowed_signers` outside tracked trees. |
| **Standalone shell / headless automation** | Same stdin JSON contracts over `memoria --store <PATH> <cmd>`. | Identical local/pinned mirror execution without ambient network calls. | Separate OS users or containers are required when multiple untrusted agents share a workstation (see `memoria librarian-boundaries`). |
| **Connector-only / non-CLI clients** | Must route through an independently trusted host executing `memoria` rather than asserting consent or admission in prose. | Cannot read local `.git/memoria-follows/` mirrors without host-mediated read access. | Must never infer publication authority from conversation text or sensitivity labels. |
