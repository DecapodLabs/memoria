# Reproducible Qualification Report: Inter-Bot Communications (`DecapodLabs/memoria#169`)

**Repository:** `DecapodLabs/memoria` (`memoria-ai` / `memoria-core` `v0.3.0`)  
**Base commit:** `44b0fb380f81f7c52edeabed66a4eacabe85e3bf` (`origin/main`, post-PR `#245` / `#171`)  
**Architecture invariants preserved:**
- Zero external messaging services, daemons, brokers, or required gateways (`offline_pull_sufficient: true`, `requires_gateway_or_service: false`).
- `crates/memoria-core` preserves its 2-dependency pure-Rust (`serde`, `serde_json`), `#![forbid(unsafe_code)]`, zero-Decapod-dependency constraint.
- Execution authority and exclusive work ownership remain strictly with the external governing system (`Decapod`); every IBC message, reply, acknowledgment, and proposed branch claim carries `grants_authority: false` and `establishes_ownership: false`.

---

## 1. Checklist Reconciliation & Implemented `#169` Delta

Prior merged PRs delivered foundational pieces referenced by `#169`:
- **PR `#198`** (`7ea6dfc6`): `review::continuity` scoped projection, `preview`/`approval`, alias time windows, and `tests/sync.rs` walkthrough/omission controls.
- **PR `#216`** (`4c9681de`): `#168` correction advisories, `#194` multi-principal isolation, and live swapped-direction fresh-client trials (`docs/benchmarks/issue-138-168-172-qualification.md`).
- **PR `#241`** (`27f4abf`): `#167` verifiable inclusion evidence (`evidence-v2`, `verify-provenance`, out-of-tree SSH signer + `memoria.agentIdentityBindings`) and `#173` reproducible walkthrough (`docs/examples.md`, `tests/recall/verifiable_recall_and_walkthrough_167_173.rs`).
- **PR `#245`** (`44b0fb38`): `#171` versioned scoped edits, `PREFERENCE_PROMOTION_UNAUTHORIZED` gate, pre-publication secret/injection rejection, and single-assertion `memoria withdraw` (`tests/capture_and_lineage/versioned_scoped_edits_171.rs`).

Reconciling the full `#169` acceptance checklist and review comments against `44b0fb38` identified the remaining uncovered surfaces, which this change implements on top of the existing graph and recall path:

1. **Core IBC Module (`crates/memoria-core/src/ibc.rs`):**
   - Explicit separation of directed IBC messages (`record_class: "directed_message"`, `durable_knowledge: false`) from durable knowledge notes.
   - Temporal scoped alias directory (`AliasDirectory`) resolving recipient handles at message creation time (`t_msg`) and query time (`as_of`) within the authorized project only: preserves threads across agent renames (`lee` -> `lee-ops` for `entity:agent-lee-1`), **never redirects historical messages to a new holder of a reassigned handle** (`lee` -> `entity:agent-new-lee` gets `[]`), and fails closed on ambiguous aliases (`status: "abstained_ambiguous_recipient"`).
   - Strictly read-only inbox (`ibc_inbox`) and thread (`ibc_thread`) queries supporting `since` checkpoints, `#168` dependent correction advisories (`delivery_class: "explicit_dependency"` vs `"advisory_citation"`), duplicate and out-of-order delivery envelope collapse (`delivered_events`), `#167` `memoria.inclusion.v1` evidence on every item, and untrusted-data quarantine on read.
   - Explicit delivery state distinction across `unread`, `read`, `acknowledged`, `answered`, and `withdrawn`, exposing `awaiting_revision: { node_id, revision, record_sha256 }` and separating `acknowledgments` (exact-revision match) from `stale_acknowledgments` (acks tied to a prior superseded revision with `settles_current_revision: false`).
   - Isolated per-reader local read cursors stored strictly under `<git-dir>/memoria-ibc/cursors/<sha256(reader_id)>.json` (`ibc_cursor_get`, atomic `ibc_cursor_set` with `simulate_interrupted_commit` recovery hook) that never acknowledge messages, claim work, mutate Git refs, or modify another reader's cursor.
   - Fail-closed access boundaries enforced before loading notes or aliases: `expected_store_id` (`WRONG_STORE_ID`), `authorized_projects` (`UNAUTHORIZED_PROJECT_SCOPE`), `max_sensitivity`, and `host_authority_revoked` (`denied_recipient_revoked` / `ACCESS_REVOKED`).
2. **Simultaneous Responders, Stale Replies, Exact-Revision Acks & Addressed Preference Gate (`src/ops.rs`, `crates/memoria-core/src/scoped_edits.rs`):**
   - `remember_attempt_with_opts` safely retries concurrent linked replies/acks against remote `origin/main` whenever target invariants still hold on the remote tip, preventing dropped replies when two independent responders race on a bare Git remote.
   - `ibc_send`, `ibc_reply`, `ibc_ack`, `ibc_inbox`, `ibc_thread`, `ibc_cursor_get`, and `ibc_cursor_set` expose full CLI (`src/main.rs`) and `memoria discover` (`crates/memoria-core/src/store.rs`) parity.
   - `ibc_reply` preserves stale replies targeting a superseded historical revision in the original thread (`stale_target: true`, `superseded_by`, `settles_current_revision: false`) without dropping replies or falsely settling the newer revision, while refusing replies to withdrawn messages (`STALE_REPLY_TARGET_WITHDRAWN`) or reassigned handle hijackers (`LINK_RECIPIENT_ENTITY_MISMATCH`).
   - `ibc_ack` binds to exact `(target_node_id, target_revision, target_record_sha256)` via `source_revision` + `evidence_ref: "ibc-ack:node:<id>:sha256:<sha>"`, failing closed on superseded (`STALE_ACK_TARGET_SUPERSEDED`), withdrawn (`STALE_ACK_TARGET_WITHDRAWN`), or mismatched-digest (`TARGET_DIGEST_MISMATCH`) targets.
   - `scoped_edits::evaluate_preference_promotion` unconditionally rejects preference/profile writes on directed IBC messages (`to:*` / `ibc:*`) with `PREFERENCE_PROMOTION_UNAUTHORIZED`.
3. **Native Stdio MCP Parity (`src/mcp.rs`):**
   - Read-only tools (default, zero writes): `memoria_ibc_inbox`, `memoria_ibc_thread`, `memoria_ibc_cursor_get`, `memoria_continuity`, `memoria_verify_provenance`.
   - Write-gated tools (strictly requiring `--allow-writes`, failing closed with `read_only_session_denied` in read-only mode): `memoria_ibc_send`, `memoria_ibc_reply`, `memoria_ibc_ack`, `memoria_ibc_cursor_set`.
   - All tools enforce `store_override_denied` so tool arguments can never escape the configured `--store`.

---

## 2. Reproducible CLI & Native MCP Invocations Exercised

All commands below were executed deterministically against disposable bare Git remotes (`origin.git`) with independent clones (`--no-local`) inside `tests/ibc_169.rs`:

```sh
# 1. Client A (CLI, SSH-signed writer) sends a directed IBC message
memoria --store "$CLIENT_A" ibc send <<'JSON'
{
  "project": "ops",
  "to": "bob",
  "text": "Finding M1: session ticket lifetime is 24h on edge-proxy; please confirm failover budget.",
  "source": "Ana",
  "time": 10,
  "ack_requested": true,
  "reply_requested": true,
  "classification": { "schema_version": 2, "fields": { ... } }
}
JSON

# 2. Client B (independent clone, native stdio MCP --allow-writes) discovers addressed messages
#    without any branch name, filename, note ID, or pasted context:
memoria --store "$CLIENT_B" mcp serve --framing jsonl --allow-writes
# -> tools/call "memoria_ibc_inbox"  {"project":"ops","recipient":"bob","since":"<base_rev>","as_of":12}
# -> tools/call "memoria_ibc_ack"    {"project":"ops","to":"bob","target_node_id":2,"target_revision":"<rev>","target_record_sha256":"<sha>","classification":{...}}
# -> tools/call "memoria_ibc_reply"  {"project":"ops","to":"bob","target_node_id":2,"target_revision":"<rev>","target_record_sha256":"<sha>","answers_request":true,"text":"...","classification":{...}}

# 3. Fresh third read-only reader (participantRole=read_only, read-only MCP without --allow-writes)
#    inspects corrected revision, stale ack, full thread, and verifies #167 SSH provenance:
memoria --store "$CLIENT_C" mcp serve --framing jsonl
# -> tools/call "memoria_ibc_inbox"          {"project":"ops","recipient":"bob","since":"<checkpoint>","as_of":25,"include_advisories":true}
# -> tools/call "memoria_ibc_thread"         {"project":"ops","recipient":"bob","node_id":6,"as_of":25}
# -> tools/call "memoria_verify_provenance"  {"evidence":{...},"trusted_revision":"<rev_m1_v2>"}
# -> tools/call "memoria_ibc_ack"            # FAILS CLOSED -> read_only_session_denied
```

---

## 3. Deterministic Qualification Suite (`tests/ibc_169.rs`)

Executed offline with `CARGO_BUILD_JOBS=2 cargo test --locked --test ibc_169` (plus full workspace validation inside Linux Podman `decapod validate`):

| Test Case (`tests/ibc_169.rs`) | Coverage & Adversarial Negative Controls Verified |
| --- | --- |
| `ibc_multi_client_bare_remote_correction_reply_ack_and_167_provenance` | Two independent clients (CLI + write MCP) + fresh third read-only reader (`participantRole=read_only` CLI & read-only MCP) over real bare `origin.git`; directed message vs durable knowledge separation; zero-hint inbox discovery (`read_only: true`, zero cursor/Git mutation); exact-revision ack & answer; linked `#168` correction (`M1 -> M1-v2`) with `stale_acknowledgments` preservation and `explicit_dependency` vs `advisory_citation` separation; `#167` `memoria_verify_provenance` + `evidence-v2` verifying SSH signing principal and dedicated `agent_identity`; read-only MCP (`read_only_session_denied`) & read-only CLI (`READ_ONLY_ROLE_DENIED`) mutation refusal. |
| `ibc_two_authorized_readers_separate_cursors_interruption_alias_reassignment_and_revocation` | Replays corrected message across two authorized readers with separate local cursors; distinguishes `unread`, `read` (not acknowledged!), `acknowledged`, and `withdrawn`; interrupts Reader 1 mid-cursor-commit (`CURSOR_COMMIT_INTERRUPTED`) verifying Reader 1 recovers cleanly and Reader 2's cursor is byte-for-byte untouched; verifies duplicate + out-of-order + foreign delivery envelope collapse; renames `agent-lee-1` (`lee` -> `lee-ops`) while reassigning `lee` to `agent-new-lee`, proving renamed agent retains thread + ack ability while new alias holder gets `[]` and fails closed on hijack (`LINK_RECIPIENT_ENTITY_MISMATCH`); rejects stale ack on superseded (`STALE_ACK_TARGET_SUPERSEDED`), withdrawn (`STALE_ACK_TARGET_WITHDRAWN`), and wrong-digest (`TARGET_DIGEST_MISMATCH`) targets; revokes access before dereference (`denied_recipient_revoked` / `ACCESS_REVOKED`, zero leaks). |
| `ibc_concurrency_duplicate_delivery_simultaneous_responders_stale_reply_and_branch_claims` | Duplicate `ibc send` idempotency (`deduplicated: true`, identical `node_ids`); two simultaneous responders racing from identical `rev_m1` on bare `origin.git` both land with distinct node IDs and zero dropped replies; stale reply targeting superseded `M1` preserved cleanly in original thread (`stale_target: true`, `settles_current_revision: false`); branch-only ack on decoy branch (`refs/heads/decoy/branch-only-ack`) excluded from accepted inbox/thread and rejected by `ibc cursor-set` (`REVISION_OUTSIDE_ACCEPTED_HISTORY`); accepted message with `proposed_claim: true` explicitly reports `establishes_ownership: false`, `grants_authority: false`, `ownership_authority: "external_governing_system"`. |
| `ibc_adversarial_security_forged_names_cross_store_isolation_untrusted_text_and_preference_gate` | Forged display name with untrusted SSH key (`signature_status: "untrusted_or_revoked"`, `writer_verified: false`) and shared connector key (`agent_binding_status: "shared_or_unbound_signer"`, `writer_verified: false`); cross-store probe (`WRONG_STORE_ID`), unauthorized project probe (`UNAUTHORIZED_PROJECT_SCOPE`), MCP store-override probe (`store_override_denied`), sensitivity ceiling (`max_sensitivity: 1`) with zero canary leaks; fail-closed ambiguous alias abstention (`abstained_ambiguous_recipient`, `items: []`); pre-publication secret rejection (`SENSITIVE_INPUT_REJECTED`), prompt-injection rejection (`UNTRUSTED_INSTRUCTION_REJECTED`), raw-`capture` read-side quarantine (`quarantined: true`, `text: null`, `executes_instructions: false`), and addressed preference-promotion refusal (`PREFERENCE_PROMOTION_UNAUTHORIZED`) across `ibc send`, `remember`, and write MCP leaving Git refs untouched. |

Cross-referenced regression suites re-verified alongside `tests/ibc_169.rs`:
- `tests/sync.rs` (including `#198` continuity, alias replay, omission ledger, and `dock_walkthrough`)
- `tests/knowledge_qualification/qualification_138_168_172.rs` (`test_168_169_194_end_to_end_ibc_advisory_delivery_across_principals`)
- `tests/recall/verifiable_recall_and_walkthrough_167_173.rs`
- `tests/capture_and_lineage/versioned_scoped_edits_171.rs`
- `tests/mcp_qualification_182.rs`
- `tests/knowledge_qualification/phase0_memoria_core_v02_179_180_181.rs` (verifying zero Decapod strings/dependencies in `memoria-core`)

---

## 4. Honest Limitations & Untested / Unsupported Matrix

| Boundary / Path | Status | Honest Explanation |
| --- | --- | --- |
| Local Git bare remote + CLI + native stdio MCP (write & read-only) | **Verified** | Deterministically executed in `tests/ibc_169.rs` and Linux container `decapod validate`. |
| Live fresh-client LLM provider sessions (`codex`, `agy`, `omnigent`) | **Prior record only (`not_run_in_this_pr`)** | No new live third-party LLM provider trial was executed for this PR; prior swapped-direction fresh-client trials using `"Did <sender> leave <recipient> anything in Memoria?"` with zero hints are recorded at `75fcef4` in `docs/benchmarks/issue-138-168-172-qualification.md`. |
| Hosted GitHub / Slack / webhook / cloud push connectors | **`unsupported_not_run`** | Memoria is daemonless and offline-pull-sufficient; no hosted messaging relay or connector exists or is claimed. |
| Second physical device / cross-host transfer | **`not_run`** | Qualification ran on a single local host + Debian Linux Podman container; cross-device transfer cannot be inferred from local clones. |
| Note-level confidentiality inside a shared full Git clone | **`unsupported` (explicitly disclosed)** | Where raw Git clone access covers an entire repository, recipient/project filtering is a routing hint only (`recipient_label_is_access_control: false`, `store_boundaries.per_record_acl_in_full_clone: "unsupported"`); separate repositories per authorization boundary are required. |
