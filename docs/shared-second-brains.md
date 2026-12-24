# Shared Second Brains Across Independently Owned Stores

Two people can keep completely separate private Memoria repositories while collaborating intentionally through a separately owned shared Git-native knowledge store. Their authorized, interchangeable agents can discover, capture, verify, revise, and recover shared knowledge without a shared provider, mandatory daemon, account system, or exposure of either person's private store.

> **Synthetic example notice:** Every principal, store identifier, key name, and note below is synthetic. Never copy real personal data, credentials, or private repository URLs into shared documentation or public repositories.

---

## Architecture & Principal Model

In Memoria, **one Git repository = one isolation boundary**:

| Store | Purpose | Writers | Readers |
|---|---|---|---|
| **Personal Store A** (`personal-a.git`) | Human A's private second brain | Human A only | Human A only |
| **Personal Store B** (`personal-b.git`) | Human B's private second brain | Human B only | Human B only |
| **Shared Store S** (`shared-s.git`) | Joint domain for a specific audience | Human A & Human B | Human A, Human B, Read-Only Participant R, Fresh Client 3 |

Memoria explicitly distinguishes **five principal roles** (inspectable via `memoria store-boundaries`, `memoria setup`, and `memoria verify-provenance`):

1. **`store_owner`**: Human or organization controlling repository hosting, host ACLs, branch protection, signing trust anchors, and retention.
2. **`repository_principal`**: Authenticated Git transport/hosting credential authorized to fetch and/or push commits.
3. **`delegated_agent`**: Ephemeral AI client operating on a local checkout (`agent_identity: null` in Git verification; never authenticated by a shared commit signer or asserted text).
4. **`recipient_identity`**: Reader receiving a share, citation, or forwarded bundle.
5. **`verified_signing_principal` (`verified_writer`)**: Cryptographic SSH commit signer verified locally against an out-of-tree `memoria.writerAllowedSigners` trust anchor on the exact introducing commit.

**Non-negotiable authority invariants:**
- A handle, message, signature, or invitation reference alone grants **zero** read, write, or admin authority.
- Reading or writing shared store `S` grants **zero** authority in personal stores `A` or `B` or any external system (`non_transferable_authority: true`).
- An asserted `source` string never proves a writer (`writer_verified: false`), and a valid signature proves who signed a commit—not that the prose is factually true (`signature_establishes_truth: false`).

---

## Honest Git Clone & Revocation Boundaries

Run `memoria store-boundaries` to inspect the machine-readable boundary contract (`memoria.store_boundaries.v1`):

- **Reachable history is readable:** Any reader with Git object access to a full clone can inspect every reachable commit, tree, and `note-data/` blob in that repository (`git_clone_reachable_history_visible: true`).
- **No per-record ACLs inside a full clone:** `per_record_acl_in_full_clone: "unsupported"`. Isolate distinct audiences into separate repositories or an independently mediated scope.
- **No unenforceable write-limited shared branches:** `write_limited_in_shared_branch: "unsupported_without_host_or_branch_protection"`. Write restrictions require real repository host ACLs, branch protection, or `pre-receive` hooks.
- **Prior copies cannot be recalled:** `prior_copies_non_recallable: true`. Revoking a participant stops future fetches and pushes only; bytes already cloned, cached, or exported remain in prior copies.

Requests asserting unsupported enforcement rules fail closed with `UNSUPPORTED_ENFORCEMENT`:

```sh
echo '{"per_record_acl_in_full_clone": true}' | memoria store-boundaries --check
```

---

## Reproducible Offline Two-Human, Two-Client Walkthrough

This walkthrough uses local bare Git remotes and disposable Ed25519 SSH keys so anyone can reproduce and verify the full lifecycle completely offline.

### 1. Provision Isolated Stores and Independent SSH Keys

```sh
WORK="$(mktemp -d)"
mkdir -p "$WORK/keys"

# Create disposable Ed25519 SSH keys for Human A, Human B, and Read-Only R
ssh-keygen -q -t ed25519 -N "" -f "$WORK/keys/human_a"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/keys/human_b"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/keys/reader_r"

# Out-of-tree allowed signers file (never stored inside the replaceable repo tree)
cat > "$WORK/allowed_signers" <<EOF
human-a@example.invalid $(cat "$WORK/keys/human_a.pub")
human-b@example.invalid $(cat "$WORK/keys/human_b.pub")
EOF

# Create three bare Git remotes: personal-a.git, personal-b.git, shared-s.git
for name in personal-a personal-b shared-s; do
  memoria init "$WORK/seed-$name" >/dev/null
  git clone --bare "$WORK/seed-$name" "$WORK/$name.git"
  rm -rf "$WORK/seed-$name"
done
```

For real host write enforcement on `shared-s.git`, configure Git hosting ACLs/branch protection—or for local testing, install a `hooks/pre-receive` script in `$WORK/shared-s.git` that verifies `git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$WORK/allowed_signers" log -1 --format=%G? "$newrev"` equals `G` on `refs/heads/main`.

### 2. Clone and Bind Clients Explicitly

```sh
git clone "$WORK/personal-a.git" "$WORK/client1-a"
git clone "$WORK/shared-s.git"   "$WORK/client1-s"
git clone "$WORK/personal-b.git" "$WORK/client2-b"
git clone "$WORK/shared-s.git"   "$WORK/client2-s"
git clone "$WORK/shared-s.git"   "$WORK/reader-r-s"

# Bind Client 1 (Human A) on Shared Store S with SSH signing enabled
git -C "$WORK/client1-s" config user.name "human-a@example.invalid"
git -C "$WORK/client1-s" config user.email "human-a@example.invalid"
git -C "$WORK/client1-s" config gpg.format ssh
git -C "$WORK/client1-s" config user.signingkey "$WORK/keys/human_a"
git -C "$WORK/client1-s" config commit.gpgsign true
git -C "$WORK/client1-s" config memoria.storeId "shared-domain-s"
git -C "$WORK/client1-s" config memoria.storeKind "shared"
git -C "$WORK/client1-s" config memoria.audience "two-human-lab"
git -C "$WORK/client1-s" config memoria.participantRole "writer"

# Bind Client 2 (Human B) on Shared Store S with Human B's SSH key
git -C "$WORK/client2-s" config user.name "human-b@example.invalid"
git -C "$WORK/client2-s" config user.email "human-b@example.invalid"
git -C "$WORK/client2-s" config gpg.format ssh
git -C "$WORK/client2-s" config user.signingkey "$WORK/keys/human_b"
git -C "$WORK/client2-s" config commit.gpgsign true
git -C "$WORK/client2-s" config memoria.storeId "shared-domain-s"
git -C "$WORK/client2-s" config memoria.storeKind "shared"
git -C "$WORK/client2-s" config memoria.audience "two-human-lab"
git -C "$WORK/client2-s" config memoria.participantRole "writer"

# Bind Read-Only Participant R
git -C "$WORK/reader-r-s" config memoria.storeId "shared-domain-s"
git -C "$WORK/reader-r-s" config memoria.storeKind "shared"
git -C "$WORK/reader-r-s" config memoria.audience "two-human-lab"
git -C "$WORK/reader-r-s" config memoria.participantRole "read_only"
```

Inspect each checkout with `memoria --store "$WORK/client1-s" setup` (`authorized_scope: "shared_writer"`) and `memoria --store "$WORK/reader-r-s" setup` (`authorized_scope: "read_only_participant"`).

### 3. Capture Validated, Signed Knowledge into Shared Store S

When shared binding is active, `remember` and `revise` require explicit destination and audience binding plus a complete 14-dimension classification form:

```sh
memoria --store "$WORK/client1-s" remember <<'EOF'
{
  "text": "Shared telescope calibration window is Tuesday 10:00 UTC.",
  "source": "human-a-session",
  "labels": ["shared-lab", "telescope"],
  "destination": {
    "store_kind": "shared",
    "expected_store_id": "shared-domain-s",
    "audience": "two-human-lab",
    "role": "writer"
  },
  "classification": {
    "schema_version": 2,
    "fields": {
      "importance": 3, "priority": 1, "relation_weight": 1, "relation_depth": 1,
      "source_value": 2, "confidence": 2, "durability": 3, "sensitivity": 1,
      "node_kind": 1, "source_kind": 0, "knowledge_kind": 0,
      "temporal_kind": 2, "derivation_kind": 0, "maintenance_state": 0
    }
  },
  "sync": true
}
EOF
```

Because `commit.gpgsign = true`, Memoria signs the commit with Human A's SSH key before integrating and pushing to `shared-s.git` (`durability_state: "durable"`, `remote_verified: true`).

### 4. Independent Fresh-Client Recovery and Provenance Verification

Clone `shared-s.git` into an unrelated fresh Client 3 with zero access to `personal-a.git` or `personal-b.git`:

```sh
git clone --single-branch -b main "$WORK/shared-s.git" "$WORK/client3-s"
git -C "$WORK/client3-s" config memoria.storeId "shared-domain-s"
git -C "$WORK/client3-s" config memoria.writerAllowedSigners "$WORK/allowed_signers"

memoria --store "$WORK/client3-s" recover-store
memoria --store "$WORK/client3-s" recall telescope Tuesday
memoria --store "$WORK/client3-s" provenance 1 | jq '{evidence}' \
  | memoria --store "$WORK/client3-s" verify-provenance
```

`verify-provenance` independently recomputes the record digest, tree/graph OIDs, and first-parent introducing commit signature against `$WORK/allowed_signers`, reporting:
- `verified_signing_principal: "human-a@example.invalid"` (distinct from `asserted_source: "human-a-session"` and `agent_identity: null`)
- `membership: "remote_main"`, `currency: "current_at_lookup"`, `permission_currency: "current_at_lookup"`
- `prior_copies_non_recallable: true`, `non_transferable_authority: true`

### 5. Concurrent Additions, Ambiguity Blocking, and Linked Corrections

- **Simultaneous additions:** Human A (Client 1) and Human B (Client 2) can run `remember` concurrently; on ID allocation collision, Memoria safely re-allocates new node IDs on top of remote `main` without rewriting history.
- **Ambiguity fails closed:** Running `revise` with a `query` matching more than one note aborts with `AMBIGUOUS_TARGET` (listing candidate node IDs only, zero payload text) until an explicit `target_id` is supplied.
- **Concurrent linked corrections:** Both Human A and Human B can concurrently run `revise` targeting the same `target_id`. When `target_id` remains unchanged at the remote tip, Memoria allocates distinct superseding node IDs, records structured `supersedes` edges (`reason`, `asserted_by`, `source_revision`), preserves append-only history without rewriting, and keeps each human's SSH signature verifiable independently.

### 6. Safe Offline Continuation from a Pinned Snapshot

If `shared-s.git` becomes unreachable:
- Ordinary connected `memoria recall` fails closed (`remote main unavailable`).
- Readers can continue safely against an explicitly pinned commit (`{"query": "...", "revision": "<COMMIT_SHA>"}`) or cached tracking ref (`MEMORIA_AUTO_FETCH=false`), and verify evidence against a reader-pinned `trusted_revision`.
- Every offline response explicitly states `offline: true`, `currency: "unknown"`, `permission_currency: "unknown"`, `revocation_status_unverifiable_offline: true`, and `non_transferable_authority: true`.

---

## Negative Controls Verified

1. **Read-only participant refused:** Local `participantRole = read_only` rejects writes immediately (`READ_ONLY_ROLE_DENIED`); even if local config is modified, host ACLs / `pre-receive` hooks reject unauthorized pushes without advancing remote `main`.
2. **Unsupported enforcement rejected:** Requests claiming `per_record_acl_in_full_clone`, unenforceable `write_limited_in_shared_branch`, or `require_copy_recall_on_revocation` fail closed with `UNSUPPORTED_ENFORCEMENT`.
3. **Revocation honesty:** Removing Human B's key from host and reader `allowed_signers` immediately blocks future pushes and sets `verified_signing_principal: null` on re-verification while honestly preserving `prior_copies_non_recallable: true`.
4. **Wrong-store and ambiguous-destination refusal:** Omitting destination binding on a shared store (`AMBIGUOUS_DESTINATION`), passing a mismatched `expected_store_id` (`WRONG_STORE_ID`), or passing the wrong `audience` (`AUDIENCE_MISMATCH`) fails closed before any Git mutation with zero PII echoed in diagnostics.
5. **Forwarded references grant zero authority:** Presenting `memoria.inclusion.v1` evidence, receipts, store IDs, handles, invitations, or signatures against a wrong store, revoked signer, or unauthorized reader fails closed uniformly via `verify-forwarded-reference` (`FORWARDED_REFERENCE_DENIED`) with zero existence or count oracle.
6. **Zero cross-store inference & zero leakage:** Multi-repository `recover-research` skips denied stores (`permitted: false`) before any Git or DF/IDF read; `recall` enforces `filter` across ranking, label fallback, and `evidence`; Glacier `rank` excludes `denied_sources` before scoring; shared-store `lineage` and `export` redact omitted sensitivity counts to `null`; pending branches and stale pre-redaction indexes never answer accepted `main` recall.

---

## Selective Publication & Independent Following

When you want to publish a curated subset of notes from a private store into an independent public or restricted-group repository—or follow published Memoria stores across multiple independent owners without granting reciprocal access—see [Selective Publication & Following](selective-publication-and-following.md) (`publish-preview`, `publish-apply`, `publish-withdraw`, `follow-add`, `follow-list`, `follow-remove`, `follow-refresh`, `follow-recall`, `follow-import`).
