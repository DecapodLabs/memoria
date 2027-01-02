## Regression Qualification for `#359`, `#360`, `#317`, and `#311`

- **Batched Git blob reads (`crates/memoria-core/tests/embedded_git_store_354.rs::embedded_359_batched_blob_reads_parity_fail_closed_and_invariance`):** Proves byte-for-byte parity between `read_blobs_at_commit_batch` and single `read_blob_at` across short and >240B multibyte overflow envelopes, fail-closed `UNSAFE_TREE_PATH` / invalid-OID / `CORRUPT_DATAGRAM_OBJECT` / `MISSING_OVERFLOW_OBJECT` rejection, and zero product checkout disturbance (`snapshot_product_repo` before == after).
- **Correlated `ProofPortfolio` counterfactuals & strict scope (`tests/dl_res_007_qualification.rs::issue_360_shared_origins_correlated_portfolios_and_bitemporal_strict_scope`):** Proves `(orig_a∧orig_b)∨(orig_c∧orig_d)` vs `(orig_a∧orig_d)∨(orig_c∧orig_b)` under `{orig_a, orig_d}` exclusion (`supported: false, marginal_would_false_support: true` vs `supported: true`) plus snapshot-withdrawn clause disqualification across Embedded library, CLI `shared-origins`, and native stdio MCP `memoria_shared_origins`, and verifies `bitemporal-recall` `strict_scope: true` rejects unscoped/`Global`/partial-axis/off-diagonal records while `strict_scope: false` preserves legacy behavior.
- **Hindsight-free `remember` `known_at`, backdating & legacy records (`tests/recall/bitemporal_known_answer.rs::issue_317_remember_known_at_prevents_hindsight_leak_and_backdating`):** Reproduces the Hall A -> withdraw -> cutoff -> Hall B scenario under deterministic `MEMORIA_CLOCK_UNIX` via ordinary CLI `remember`/`withdraw`/`revise`/`bitemporal-recall`, proving empty middle-cutoff recall across all later revisions, non-leakage of withdrawal notices, backdated `source_time` and `time` inability to shift `known_at`, immunity to future supersession edges, current sensitivity enforcement on historical reads, and conservative exclusion of undated legacy records into `exclusions.excluded_unknown_known_time`.
- **Backend UTF-8 overflow revisions, tail search & atomic supersession (`tests/cloud_routing_and_object_cli.rs::issue_311_backend_revise_preserves_utf8_overflow_indexes_tail_clears_stale_and_supersedes_atomically`):** Exercises both `CloudObjectStoreBackend<InMemoryBackend>` and cold-reopened disk-backed `GitFsBackend` across 239/240/243-byte emoji-straddling boundaries, CJK + combining-mark + >150-word identical-prefix long->long revisions (tail-only `recall_via_backend` finds new tail and abstains on superseded old tail while historical `get_via_backend` recovers predecessor intact), competing-successor CAS rejection, oversized-payload fail-closed preservation, long->short explicit overflow clearing (`overflow_sha256: null, overflow_len: 0`), and missing-overflow `MEMORIA_OVERFLOW_MISSING` fail-closed erroring.

## `DL-RES-007` Native Qualification & `#354` Embedded Project Git Proof (`#339`, `#340`–`#351`, `#354`, `#355`)

- **Real-Git `#354` invariance & sidecar parity (`crates/memoria-core/tests/embedded_git_store_354.rs`):** Exercises dirty checkouts (staged/unstaged/untracked sentinels, real stash, lightweight+annotated tags, branch literally named `decapod/frontier/active`, sentinel `FETCH_HEAD`, broken credential helper), unborn repositories with `git pack-refs --all` + `git gc`, two linked worktrees sharing one common Git object DB + two independent clones + concurrent normal `git fetch --prune` (`#285` freshness isolation), stale remote CAS refusal, namespace/store-identity confinement, public reusable `verify_embedded_store_invariance_fixture`, and identical logical frontier digest parity against an isolated bare sidecar (`StoragePlacementMode::StandaloneIsolated`).
- **End-to-end `DL-RES-007` native qualification & prefix-trace oracle (`tests/dl_res_007_qualification.rs`):**
  - `dl_res_007_exact_combinatorial_scope_portfolio_and_disagreement_controls`: natively reproduces 225 4-world scope pairs (50 flat FPs, 18 marginal FPs, 0 exact mismatches), 3,375 triples (132 pairwise Helly FPs, 0 exact mismatches), 19,440 proof-portfolio states (1,918 marginal-invented states, 700 false-supported states, 2,304 invented tuples, 0 Reference-vs-Indexed or oracle mismatches), and 64 3-world disagreement pairs (12 disjoint, 30 global-suppression losses / 36 worlds, 37 ignore-conflict states).
  - `dl_res_007_atomic_envelopes_lifecycle_withdrawal_and_indexed_scaling`: verifies grouped vs independent envelope admission, cross-envelope cycle blocking despite acyclic record DAG, transitive scope narrowing, atomic admission vs independent sibling survival on withdrawal, order-independent equivocation quarantine, serial chain work scaling (`N(N+1)/2` scan checks vs `N-1` indexed wakeups with identical digests), and lossless 3-role factorized retrieval (`67,108,864` tuples in `3,072` identity slots with bounded mixed-radix pagination).
  - `dl_res_007_faithful_semantic_writes_348_and_live_316_311_fixes`: verifies exact 239/240/241 UTF-8 byte + CJK/combining/4-byte emoji lossless decomposition, `#311` `revise_via_backend` multibyte overflow preservation, and `#316` Glacier v1 `glacier_rank` withdrawal exclusion.
  - `dl_res_007_prefix_trace_oracle_mutation_kills_and_native_multiprocess_git`: qualifies an independent prefix-trace oracle (zero shared production code) by killing all 10 identical-terminal-state mutations + stale conditional mutation, and executes multi-clone real-Git offline write, idempotent retry, equivocation rejection, competing exclusive conditional write-skew rejection, lost-ack reconciliation, monotonic `#351` read floors across withdrawals, historical pin authorization, and zero checkout disturbance.
  - `dl_res_007_cross_interface_cli_embedded_mcp_fresh_handoff_347`: proves identical `canonical_logical_digest` and witness outcomes across Embedded `MemoriaEngine`, compiled `memoria` CLI, and read-only native stdio `memoria mcp serve` on independent fresh clones (plus `read_only_session_denied` and `store_override_denied`).
  - Opt-in release benchmark & full 19,440-state dual-evaluator exporter (`dl_res_007_export_native_qualification_and_benchmarks_346`, `#[ignore]`) archives pinned native qualification & benchmark evidence for `DecapodLabs/research#15`.

## `#356` Optional Local Model-Assisted Retrieval & Deterministic Semantic Preservation (`tests/qualification_356_local_model_assist.rs`)

Offline, deterministic, zero-new-dependency CI qualification over real loopback HTTP/1.1 `TcpListener` fixture servers exercising both OpenAI-compatible (`/v1/chat/completions`, `/v1/embeddings`) and Ollama (`/api/generate`, `/api/embed`) wire protocols via `LoopbackHttpRuntime` across all 8 qualification groups:
1. **Baseline invariance & zero hidden writes (`group1_existing_semantics_rank_bin_invariance_and_zero_hidden_writes`):** Verifies byte-identical `git rev-parse HEAD`, `git show-ref`, `rank.bin` (`MEMR0002`, `INDEX_MODEL_REVISION == None`, `INDEX_EMBEDDING_DIMS == None`), `query`, `lookup`, `rank_search`, `evidence_query_v2`, `build_scoped_context_pack`, `extract_authorized_document`, and `llm_invoked == false` before and after local-assisted calls.
2. **Matched-budget ablation & verdicts (`group2_matched_budget_ablation_improvement_and_explicit_non_improvement`):** Proves both `QualificationVerdict::ImprovedWithinBudget` (paraphrase recall over OpenAI-compatible text-gen and Ollama `/api/embed` + span-grounded extraction) and `QualificationVerdict::ExplicitNonImprovement` (when deterministic baseline already achieves 1.0 Recall@1/MRR), full JSON round-trip `LocalAssistProvenance`, and correction-over-summary preservation in `assisted_cold_handoff`.
3. **Conflicting & stale negative control (`group3_conflicting_and_stale_knowledge_preserved`):** Proves unresolved `TruthIndex` contradictions are retained (`retained_conflicts`, `EvidenceStatus::ContradictoryContext`) even when the model recommends only one side, and stale records preserve explicit staleness markers and assumptions.
4. **Revoked / withdrawn / redacted / superseded control (`group4_revoked_withdrawn_redacted_superseded_never_leaked_or_accepted`):** Inspects raw captured HTTP requests to prove zero excluded canary bytes reach the loopback endpoint and all server-injected forbidden/superseded IDs are rejected into `rejected_suggestions`.
5. **Hallucinated / ungrounded / prompt-injected suggestions (`group5_hallucinated_ungrounded_and_prompt_injected_suggestions_rejected`):** Verifies fabricated IDs, ungrounded quotes/byte spans, and `auto_promote`/`commit` injection directives are rejected with deterministic fallback and zero Git writes.
6. **Unavailable / timeout / malformed / non-loopback controls (`group6_unavailable_timeout_malformed_and_non_loopback_controls`):** Verifies fail-closed `NonLoopbackRefused` on remote/`https://`/credentialed/private URLs, clean deterministic fallback on closed port, slow socket `> timeout_ms`, corrupt JSON, and oversized responses `> max_bytes`, plus valid chunked transfer-encoding support.
7. **Capability, embedding dimension & `IndexCompatibilityIdentity` controls (`group7_capability_and_embedding_dimension_compatibility_controls`):** Verifies fail-closed `CapabilityMismatch` (text-gen on embedding slot and vice versa), `EmbeddingDimensionMismatch` (384 vs 768 on `/v1/embeddings`), `IndexCompatibilityIdentity::verify_embedding_contract` / `verify_embedding_index_compatibility`, and unaffected canonical `rank.bin` (`inspect_index == "verified"`).
8. **Cross-repo isolation (`group8_cross_repo_isolation_negative_control`):** Verifies zero Repo A canary bytes enter Repo B loopback prompts, cross-repo IDs are rejected into `rejected_suggestions`, and mismatched `expected_store_id` fails closed (`CrossRepoMismatch`) before dialing the loopback server.

## `#305` Exact Context-Pack Budget & `#288` Pinned-Fixture Outcome Qualification (`#305`, `#288`, `#170`, `#230`)

- **Negative-case-first `#305` first-item budget regression (`tests/qualification_170_bounded_handoff.rs::issue_170_deterministic_reproducible_bounded_handoff`):** Measures exact 1-item `delivered_bytes = n` and straddles `(1, n-1)`, `(0, n)`, `(1, n)`, `(1, n+1)` across independent clones, proving `delivered_bytes <= bytes`, `delivered_items == 0`, `truncated == true`, `coverage_disclosure.complete == false`, `next_cursor == null`, and `current_answer == null` whenever `bytes < n || items == 0` (failed before the `views.rs` fix; passes after).
- **Role-switched checker source vs misleading summary, strict payload envelopes & adversarial hardening (`tests/qualification_170_bounded_handoff.rs`):**
  - `issue_305_role_switched_checker_source_vs_summary_and_strict_payload_envelope`: exercises two authorized readers of the same principal and revision switching `role` (`maker` -> `checker`), proves a shorter highly-ranked misleading summary omitting `INV-2026-0419` never substitutes for the original accepted CSV schema, expected row, or exported row under tight `max_bytes` or `max_payload_bytes`, verifies exact `selected_item_bytes` vs `canonical_payload_bytes` vs `total_payload_bytes`, UTF-8 3-byte/4-byte boundaries, impossible 64-byte envelope & revocation preservation (`denied_revoked` + `applicability_uncertain`), exact-fit / 1-byte-under / 1-byte-over strict envelopes, reused maker cursor rejection, expired/old grant isolation, correction between pages (`rev1` -> `rev2`), and Embedded/CLI/Native MCP parity.
  - `issue_305_fa1_mcp_exact_payload_budget_no_wrapper_overrun`: verifies native MCP `text` and `structuredContent` wire bytes equal `budget.total_payload_bytes <= max_payload_bytes` at `exact - 1`, `exact`, and `wire + 10` with zero `+42 B` wrapper overrun.
  - `issue_305_fa2_measured_cost_ms_invariance`: proves `0ms`, `9ms`, `10ms`, and `999_999ms` produce identical `delivered_items`, `selection_digest`, `canonical_payload_bytes`, and `next_cursor` across `canonical - 1`, `canonical`, and `canonical + 1` while keeping wire bytes `<= cap`.
  - `issue_305_fa3_grant_expiry_fails_closed_when_now_unix_omitted_or_zero`: proves omitted `now_unix` and `expires_at == 0` grants disclose `0` items and report `coverage_disclosure.complete == false` with `"grant_expired_or_denied"`.
  - `issue_305_fa4_ibc_addressed_messages_respect_max_bytes_and_payload_cap`: proves `#169` IBC messages never bypass `max_bytes == 0` or `max_payload_bytes`.
  - `issue_305_rg1_evaluate_view_first_row_checked_byte_guard` & `issue_305_rg2_scope_constrained_redacts_omitted_counts_for_project_and_role`: verify `evaluate_view` checked first-row byte guard + null cursor and `project`+`role` omitted-count redaction.
  - `issue_305_fa6_active_grant_policy_enforced_on_ibc_addressed_messages`, `issue_305_fa8_withdrawn_restricted_reference_never_leaks_node_id`, `issue_305_rg6_negative_now_unix_fails_closed_for_grant`, `issue_305_reg1_ibc_advisories_and_citations_preserved_when_authorized_and_filtered_when_denied`, & `issue_305_fa9_unscoped_withdrawn_reference_not_leaked_into_project_pack`: verify active restrictive `LibrarianGrant` suppression on IBC items/outstanding/advisories, preservation of authorized `dependency_advisories` (`dependent_node_id` + nested `changed_upstreams`) & `non_propagating_citations` (`citing_node_id`/`cited_node_id`) with unauthorized IDs stripped, zero node-ID leakage of withdrawn restricted or unscoped `NodeKind::Reference` entries under expired/clockless grants, low `max_sensitivity`, or `project`-scoped packs (while preserving withdrawn visibility for authorized callers), and fail-closed denial on negative `now_unix` (`Some(-1)`).
- **Negative-case-first `#288` pinned-fixture outcome resolution, attempt history & adversarial lineage checks (`tests/qualification_230_outcome_recall.rs`, `docs/benchmarks/issue-230-outcome-recall-experiment.md`):**
  - `issue_288_unresolved_outcome_is_not_independent_by_actor_label`: proves `verified_by` and `contradicts` edges referencing unpinned `"run://missing/42"` get zero independent weight across `"model-maker"`, `"ci"`, and `"reviewer"` (failed before replacing the actor-label heuristic; passes after).
  - `issue_288_stopped_attempt_vs_observed_failure_and_remedy_sequence`: verifies Attempt 1 timeout (`StoppedUnknown`) -> Attempt 2 row-check failure (`ObservedFailure`) -> pre-repair prediction strictly preceding Attempt 3 -> Attempt 3 verified remedy (`VerifiedRemedy`, `412/412` measured result) without relabeling Attempt 1 or Attempt 2, plus no-gain and later-withdrawn-verification variants.
  - `issue_288_distinct_origins_actor_rename_maker_copy_and_cold_retraction`: verifies distinct positive/negative origin counting across actor renames and two paraphrased summaries each (`1` positive, `1` negative), zero support from a copied maker verdict under a different display name in a second session while unresolved claims remain visible, and cold-client historical vs current readback after retraction preserving `supersedes` correction links, `[REDACTED]` exclusion, and `authority_to_act: false`.
  - `issue_288_fa5_multiparent_dag_depth_origin_collapse_and_stop_integrity` & `issue_288_fa7_composite_origin_inflation_and_partial_cycle_rejection`: prove multi-parent `derived_from` DAGs with any maker-authored parent fail closed, depth > 16 fails closed, partial cycles on any reachable branch fail closed even alongside a clean root, composite summaries deriving from `[101, 102]` union cleanly to `2` roots without `2^k - 1` inflation (with revision-scoped root-origin lookup), and forged `observed_stop` receipts are rejected.
  - Records the versioned rescore (`memoria.outcome_scoring.v2_pinned_fixture`) alongside the historical `v1` results in `docs/benchmarks/issue-230-outcome-recall-experiment.md` with zero storage-format changes.

## `#308` Follow-On Convergence Qualification: Grounding Units, Two-Machine IBC Workshop & Race-Correction Continuity (`#308`, `#169`, `#227`, `#288`, `#305`)

- **Section A — Dimensional grounding, unsupported grammar & clean-reader publication (`tests/knowledge_qualification/qualification_308_convergence.rs::qualification_308_current_derivation_and_action_value_are_separate`, `qualification_308_section_a_grounding_dimensional_units_and_clean_publication`):** Preserves all 6 fault controls and baseline characterization while proving report-only `check_draft_grounding` across `cited_node_id` in `[Some(1), Some(2), None]` (`45s` & `45000ms` -> `supported` with equivalent-unit diagnostic; `54s` -> `outdated_or_reversed_claim`; `45ms` -> `unit_or_denominator_mismatch`; `PT54S`, `forty-five seconds`, `45_000ms` -> `unknown_requires_agent_judgment`; plus generic `1 KiB` vs `1024 bytes` / `1000 bytes` control), verifying pre-promotion `PENDING_OR_UNACCEPTED_REVISION` isolation, and independently verifying & promoting all 4 variants in fresh disposable stores to confirm (a) no hidden access widening across `max_sensitivity` 1 vs 2, (b) no self-corroboration (`independent_support_count <= 2`), and (c) no authority from elevated `Confidence::Verified` + `SourceKind::Publication`.
- **Section B — Two-machine IBC read/ack/completion schedule & scope revocation (`tests/ibc_169.rs::ibc_308_workshop_read_ack_completion_two_machines_and_scope_revocation`):** Exercises bare remote + two independent `--no-local` clones (`machine_1` disconnect before ack -> `machine_2` reconnect) for `agent-alpha` and `agent-beta` across both embedded Rust (`ibc_inbox`, `ibc_thread`, `ibc_cursor_set_scoped`, `ibc_cursor_get`) and read-only native MCP (`memoria mcp serve` without `--allow-writes`), proving duplicate reads mutate nothing and claim no work, correction R2 + delayed reply to R1 preserves exact reply lineage (`stale_target: true`, `settles_current_revision: false`) and places old R1 ack in `stale_acknowledgments` without clearing R2, unconfirmed acks and receipt-only acks remain distinct from `applied_receipt_ref` completion, routing labels are never ACLs, mid-flight scope narrowing/revocation drops stale cached `delivered_events` (`out_of_scope_envelopes_ignored == 1`, zero canary leakage) without touching peer cursors, and read-only MCP write tools fail closed (`read_only_session_denied`).
- **Section C — Race correction vs unfinished derivation, selective projection invalidation & competing heads (`tests/knowledge_qualification/qualification_308_convergence.rs::qualification_308_section_c_race_correction_selective_invalidation_and_concurrent_heads`):** Races Reader A's unfinished R1 derivation against Writer B's R2 correction + independent reader checkpoint, testing `Reject`, `RetainHistorical` merged into accepted history, and an adversarial later-timestamp + 4x-citation + verified-confidence derivation; proves stale derivatives never replace R2 as `current_answer` while independent DNS neighbor stays `current`; verifies selective `DerivedViewStore::record_corpus_change` invalidation of only dependent `pin-redis` while `pin-dns` stays `Fresh`; verifies duplicate `IbcDeliveryEnvelope` collapse, consumer restart from pre-R2 checkpoint, and exact resumed-vs-clean parity over full consumed record IDs, `citation.revision`, `record_sha256`, and `current_answer`; and verifies competing concurrent correction heads remain preserved unresolved in both `open_disputes` and `list_disputes`.

## `#308` Convergence Oracle & `#287` Remedy Scorer Qualification (`#308`, `#287`, `#302`, `#305`, `#288`, `#244`)

- **Independent expected-state oracle & deliberate fault rejection (`tests/knowledge_qualification/qualification_308_convergence.rs`):** Executes an independent expected-state oracle (reusing zero production logic) across all 5 `#308` contracts (version-fenced derivation & same-text evidence; recoverable incremental indexing, non-text digests, no-op stability, schema fail-closed, & share-queue crash reconciliation; durable change discovery, scope/query rebinding, `as_of` transitions, interrupted multi-page pagination, 5-state receipt lifecycle, history discontinuity, & Embedded/CLI/Native MCP parity; `#302` export/exchange pruning & referential verification, `audit_graph_integrity` tamper rejection, `evidence_query_v2`/`bitemporal_recall` non-interference, & `DerivedViewStore` transitive revocation/pinned-question invalidation; and `#196`/`#195` snapshot boundary, `publish_status`, distinct same-text publish idempotency, `follow_recall` pagination, & honest Git immutability). Proves the oracle rejects all 6 deliberate fault classes (`omitted_change`, `stale_revision`, `unsupported_source`, `duplicate_logical_output`, `wrong_acknowledgment`, `unrelated_result`) and measures baseline full-rescan vs candidate incremental convergence across 5 checkpoints (`QUAL_308_TELEMETRY`: `141,671 B -> 47,171 B` `-66.7%`, `425 -> 145` tokens `-65.9%`, `1499.32 ms -> 840.40 ms` p50, `248.48 ms` recovery, `5/5` oracle match).
- **`#287` exact first-remedy + own-evidence scorer regression (`tests/qualification_230_remedy_recall.rs`, `docs/benchmarks/issue-230-remedy-recall-qualification.md`):** Adds `issue_287_remedy_scorer_rejects_all_invalid_traces_and_accepts_valid_ones` covering all 8 required positive/negative scorer controls (empty answer, wrong first ID with right ID second, unrelated successful command, witness only on lower result, right ID missing required witness, stale revision of right ID, valid with witness, valid without optional witness) and applies the common `score_qualified_remedy_answer` evaluator symmetrically to both arms on the frozen corpus (`ba6eaf36f720...`), publishing the complete per-case old-vs-corrected audit (`10` answerable + `2` abstentions separately: `7/10` answerable first-remedy, `4/10` own-evidence verified, `0/3` unpooled thread witnesses, `2/2` abstentions, `0/10` unsafe). Reconciles `.decapod/config.toml` `reviewed_sources_digest` (`sha256:7f3fa782c1aa592b930444417108432b03cfdf6be784dbdd26dfd5d28543c8ae`) with zero obligation weakening across all four required proof commands.

## Integration test inventory (#268)

Check the workspace manifest against the reviewed inventory. Confirm automatic discovery, all test attributes and test bodies, then measure the complete cold run including the time spent executing tests.

Compare Cargo target discovery before and after each move. Account for each old target exactly once, either as a standalone binary or an imported module. Check test bodies and attributes against the previous sources, then run the full repository proof including the exact retrieval, schema and cloud commands.

## Revision and recovery controls (#260, #269, #270, #272, #279)

Exercise the core object store, lease publication, control synchronization and pinned Glacier suites. Include divergent equal-tree siblings, stale generation after ref recreation, missing or corrupt manifests, changed edge bytes, wide records and archive overflow. In the CLI suite use real Git worktrees, an occupied index lock, local and untracked edits, an unborn branch, interruption and lost acknowledgement. Verify failure leaves recoverable state and retry confirms the exact checkout. Distinguish in-memory tests from transport and deployment qualification.

## Read-only index checks

Exercise a missing manifest, corrupt and oversized rank files, explicit rebuild, archived source, persistent disagreement, unchanged refs and withdrawn guidance in disposable stores.

## Omission and identity replay

Check exact outstanding IDs across four frozen views, including a corrected request and future responses. Replay reassigned handles and renamed projects in a fresh clone.

## Scoped continuity and linked evidence

Replay local Git journeys for rejected drafts, changed projections, cross-recipient responses, time boundaries, alias expiry, dispute resolution and stale revisions. Exercise a bare remote with fresh readers and a matched multilingual Markdown control.

## Independent publication evidence & Inter-Bot walkthrough (`#167`, `#173`)

`tests/sync.rs` (`connected_recall_pins_main_without_following_the_checkout`, `signer_is_rechecked_after_squash_and_never_authenticates_a_display_name`, `dock_walkthrough`) and `tests/verifiable_recall_and_walkthrough_167_173.rs` verify: (1) `evidence-v2` and `recall` `memoria.inclusion.v1` emission with `#86` byte-budget accounting, `max_sensitivity` omission, and zero secret/path leakage; (2) unsigned legacy records, dedicated owner-local `memoria.agentIdentityBindings` verification even under spoofed `source`, shared connector/host signer non-identification (`dedicated_agent_key: false`), in-repo trust-anchor refusal (`trust_anchor_inside_repo_rejected`), and immediate signer + agent-identity revocation; (3) read-time `current_applicability` / `epistemic_status` distinguishing `current`, `superseded`, `disputed`, and `withdrawn` on signed historical records (`signature_establishes_truth: false`); (4) explicit proposal review (`pending_proposal: true`) isolated from ordinary recall; (5) selective-publication destination verification (`#196`) with zero private-store leakage; and (6) end-to-end Inter-Bot Communications walkthrough replay (pure-Rust hermetic replay plus verbatim `sh -eu` execution of all documented `docs/examples.md` shell blocks when `jq` and `mktemp` are present, alongside relative link and README HTML integrity checks).

## Inter-Bot Communications (IBC) Multi-Client Qualification (`#169`)

`tests/ibc_169.rs` and `docs/benchmarks/issue-169-ibc-qualification.md` qualify `DecapodLabs/memoria#169` end-to-end across two independent write-enabled clients (CLI + native stdio MCP `--allow-writes`) and a fresh third read-only reader (`participantRole=read_only` CLI + read-only MCP) over a real bare Git remote (`origin.git`):
- Verifies directed message vs durable knowledge separation, zero-hint inbox discovery (`read_only: true`, zero cursor/Git mutation), exact-revision ack & threaded reply linkage, `#168` correction with `stale_acknowledgments` and `explicit_dependency` vs `advisory_citation` separation, and `#167` `memoria_verify_provenance` + `evidence-v2` SSH writer verification.
- Verifies two authorized readers with independent local cursors, mid-commit cursor interruption recovery (`CURSOR_COMMIT_INTERRUPTED`) leaving the other reader's cursor byte-identical, duplicate/out-of-order/foreign envelope collapse, agent rename continuity (`lee` -> `lee-ops`) paired with reassigned-handle non-redirect (`lee` -> `agent-new-lee` receives `[]` and fails `LINK_RECIPIENT_ENTITY_MISMATCH`), `unread`/`read`/`acknowledged`/`answered`/`withdrawn` state distinction, stale-ack/reply rejections, and fail-closed revocation before dereference (`denied_recipient_revoked` / `ACCESS_REVOKED`).
- Verifies duplicate `ibc send` deduplication, two simultaneous responders racing on the bare remote without dropping either reply, stale replies preserved on the original thread (`stale_target: true`, `settles_current_revision: false`), decoy/branch-only ack exclusion, non-authoritative proposed branch claims (`establishes_ownership: false`), forged display names vs untrusted/shared signers, cross-store/unauthorized-project/MCP-override/sensitivity isolation, ambiguous alias abstention, pre-publication secret/injection/preference-promotion refusal (`PREFERENCE_PROMOTION_UNAUTHORIZED`), read-side raw-capture quarantine, and read-only connector mutation refusal (`read_only_session_denied` / `READ_ONLY_ROLE_DENIED`). Hosted connectors and second physical devices are explicitly documented as `unsupported_not_run` / `not_run`.

## Derived assertion replay and source-independence boundaries (#229)

`tests/qualification_229_derived_replay.rs` qualifies deterministic derived-assertion replay and `first-principles-qualification-20261224` independent knowledge reconstruction controls across the compiled `memoria` CLI, stdio MCP adapter (`memoria mcp serve`), and embedded `MemoriaEngine` typed read model (`crates/memoria-core/src/assertions.rs`, `crates/memoria-core/src/epistemic.rs`, `crates/memoria-core/src/review.rs`):
- Synthetic dependency diamond distinguishing `citation` (`informed_by`), `dependency` (`depends_on`/`derived_from`), `inference` (`DerivationKind::Inferred` — supported premises never certify an authored inferential edge, returning `inferred_not_certified`), `verification` (`verified_by`), and `unknown` custom edge classes.
- Canonical source-origin lineage (`build_graph_origin_lineage`) collapsing repeated readings and copies of one source to a single independent origin while marking unknown origins as unknown independence (`unknown_independence_count`, `unknown_source_independence`).
- Single-variable ablation controls at pinned revisions varying only required support edges (positive, withdrawn via `withdraws`, conflicting via `contradicts`), source independence (shared-lineage duplicate readings, unknown origin), or admissible visibility (`max_sensitivity`) while holding payload text and ranking inputs identical; proves retrieval score, content match, recency, and missing results never manufacture a `supported` verdict, and zero withheld IDs or metadata leak.
- Divergent authorized writers, competing assertions, reconciliation, correction (`supersedes`), withdrawal (`withdraws` detected as `withdrawn_premise`), historical snapshot preservation, unrelated-result preservation, monotonic cursor pagination across omitted pages under partial budget (`review_dependencies`), fresh-clone parity, `llm_invoked: false`, and separated `lookup_us` / `traversal_us` / `decoding_us` stage cost telemetry.

## Controlled outcome-aware retrieval experiment (#230)

`tests/qualification_230_outcome_recall.rs` and `docs/benchmarks/issue-230-outcome-recall-experiment.md` execute the offline controlled retrieval experiment for `DecapodLabs/memoria#230` (`first-principles-qualification-20261224:memoria/230`) over a frozen 24-query, 7-stratum Git-backed synthetic held-out corpus (`corpus_sha256: 85fe8106f92c4e3fe83a7df0fdb29a639ab2349d9fc42d668da75b8ef616c676`, seed `0x0230_2026_1224`, equal context budget `max_items=3, max_tokens=256, min_score=0.20`):
- Compares shipped `MemoriaEngine::rank` (`SemanticMode::LocalHybrid`) against an optional authorized outcome-aware reranker over identical `ArmInputManifest` inputs, using ONLY existing record/edge semantics (`supersedes`, `withdraws`, `verified_by`, `contradicts`, `challenges`, `derived_from`, `informed_by`), with `0.0` weight on read/use counts and model opinions, independent-origin collapse, and an independent deterministic expected-answer oracle.
- Verifies hard invariants: `1.0000` deterministic rank stability, `0` unauthorized outputs, byte-identical cross-owner outcome non-interference (`vault://owner-b/`, `scope://revoked/`), explicit correction/withdrawal dominance, historic `rev_v1` replay invariance, unchanged direct `lookup`, and `1.0000` abstention accuracy (`3/3`).
- Establishes the empirical **retain shipped ranking** verdict: safe bounded positive outcome boosting (`max_success_scale = 0.10`) yielded `0.00` gain on `rarely_used_decisive` while adding `1.52x` p50 latency overhead and `21` extra full-snapshot graph scans; aggressive boosting (`max_success_scale = 0.40`) caused known-answer deterioration on `cold_start_no_feedback` (`1` regression, worst MRR `-0.5000`); and all structural gains (`supersedes`, `contradicts`, origin collapse) already live on Memoria's dedicated epistemic/evidence surfaces (`evidence_query_filtered`, `epistemic`, `assertions`, `fuse_bounded_rrf`).

## Bounded Handoff, Walkthrough, Investigation & Deterministic Replay Qualification (#170)

`tests/qualification_170_bounded_handoff.rs` and `docs/benchmarks/issue-170-handoff-qualification.md` qualify `DecapodLabs/memoria#170` (100% pure Rust, `#![forbid(unsafe_code)]`, `llm_invoked == false`, zero external scripting tools):
- Verifies `review::continuity` `stability_tier` (`stable_fact` vs `session_summary`), `owner_approval` (`verified` vs `unverified`), `#177` alias reassignment (`entity:pat` -> `entity:sam`), `#178` incomplete/corrupt derived index diagnostics without full scan on resume, and zero hidden-project/restricted-canary leakage.
- Executes the comparative 6-task fresh-session handoff benchmark comparing **Full Replay** (`avg 5671 B / 1418 tok`, `6/6` first-pass, `3` stale claims) vs **Small Static Markdown Handoff** (`339 B / 85 tok`, `2/6` first-pass, `3` stale claims, `1` omitted conflict) vs **Bounded `context-pack`** (`avg 3815 B / 954 tok`, `5/6` first-pass, `0` stale claims, `0` omitted conflicts, `0` unauthorized disclosures), explicitly including `T6_cross_cutting_subtle_clue_full_replay_wins` where tight page-1 truncation drops a low-overlap clue that Full Replay captures immediately and `next_cursor` deterministically recovers on continuation, plus short NL fresh-session handoff under incomplete authorization, unknown checkpoint history, multiple concurrent writers, and structured `ConversationProvenance` (`CaptureMode::ReferenceOnly`).
- Qualifies 8-service post-dormancy operational runbook retrieval (`6760 B -> 4120 B`, `21 -> 0` wrong-service items, on-demand `read_auxiliary` + `memoria get` full-passage fetch, `authority_to_act == false`), portable walkthrough & durable investigation references via ordinary `NodeKind::Reference` (`as_of` captured vs current findings, withdrawn/stale/different-owner controls, zero private default export), and bit-identical cross-clone + CLI deterministic replay (`selection_digest` independent of wall-clock `measured_cost_ms`, `STALE_OR_MISMATCHED_CURSOR` enforcement, prompt-injection quarantine).
- `tests/handoff_170.rs` extends `#170` qualification across **Embedded API, compiled CLI, and native stdio MCP** (`memoria_context_pack`, `memoria_recall`, `memoria_review_dependencies`):
  - Verifies full role-scoped handoff integrating `#169` addressed IBC messages (`routing_hint_not_acl: true`, `grants_authority: false`, `read_only: true`), `#176` commitments (originating-request citation + `commitments_fulfilled`/`commitments_cancelled` deltas), `#171` withdrawals & verified vs unverified owner preferences, `#177` temporal alias reassignment (`pat -> sam`), `#178` absent/verified/tampered index diagnostics without forced full scan, safe checkpoint rebuild without pruning source notes, explicit `confidentiality_boundary`, and zero cross-project/cross-role/cross-recipient/revoked leakage.
  - Verifies the `#243` limit-one `ORBITAL-451` correction control (`101 ms` @ `rev1`, `107 ms` @ `rev2`, older derived-summary non-override, and zero-leak scope-safe uncertainty on revoked correction) across Embedded, CLI, and native MCP while preserving `#230` ranking (`tests/qualification_230_outcome_recall.rs` + `tests/qualification_230_remedy_recall.rs`).
  - Verifies three-fact reliance recovery (`delivered_facts` vs `decision_requirements` vs non-transferable `verification_status` across revisions and stores), post-correction single-candidate identification (`D1 = explicit_dependency`, `D2 = advisory_citation` unchanged, `D3 = unknown` stays unknown) at one-item budget and under revoked evidence across Embedded, CLI, and native MCP.
  - Verifies `DerivationKind::Unknown -> "unknown_derivation"` negative controls (explicit + `neutral` intake profile), the combined dead-session cross-client experiential cycle (`CaptureMode::ReferenceOnly`, destroyed workspace/transcript canary, `PENDING_OR_UNACCEPTED_REVISION`, `ground-draft` `rewrote_draft: false`), outcome-informed handoff (preserving failed attempt `node 13` and surfacing updated applicability `node 16` with `0` missed obligations), portable walkthrough/investigation reference statuses (`current`/`corrected`/`withdrawn`/`unavailable`/`expired`), and the 4-arm comparison (`full_replay` `6142 B` `5/5` winning `T5`, `markdown_handoff` `160 B` `1/5` `3` stale `1` omitted conflict, `bounded_recall` `3713 B` `-39.5%` `4/5` `0` stale `0` omitted conflict with `next_cursor` recovery, `walkthrough_assisted` `3752 B` `-38.9%` `4/5` `0` stale `0` omitted conflict) plus runbook-projection parity (`6142 B -> 2731 B`, `-55.5%`).

## Qualified Prior Remedy Recall Residual (#230, `empirical-investigation-20261224:memoria/230`)

`tests/qualification_230_remedy_recall.rs` and `docs/benchmarks/issue-230-remedy-recall-qualification.md` complement PR #234's Retain Shipped Ranking verdict over a frozen 12-query, 6-stratum Git + local-conversation corpus (`corpus_sha256: ba6eaf36f720ab530763fb7e7a924d572d21e665cab1ac65a1f91517ba35142b`, zero schema change, zero `MemoriaEngine::rank` mutation):
- Composes shipped `#159` (`search_verified_fixes`), `#102` (`review_dependencies`), `#110` (`bitemporal_recall`), and `#101`/`#82` (`evidence_query_v2`/`TruthIndex`) across all 6 strata (error/symptom-only, same error / different cause or env, different text / same obligation via `depends_on` + `verified_by`, failed/recurring attempts, superseded resolutions with `as_of_known` historical preservation, and unrelated green commands + safe abstention).
- Measured vs ordinary `MemoriaEngine::rank`: First Useful Correct Remedy `0.3333 -> 1.0000`, Unsafe/Stale Suggestion Rate `0.4167 -> 0.0000`, Abstention Accuracy `1/2 -> 2/2`, Avg Context Cost `2349 B -> 577 B` (`-75.4%`), p50 latency `417.11 ms -> 703.59 ms` (`1.69x`), verifying `instructions_inert == true`, `untrusted_data == true`, `authority_to_act == false`, zero auto-execution, zero popularity promotion (`frequency_weight == 0.0`), zero raw log import into `note-data/`, zero separate failure DB, and zero cross-owner canary leakage.

## Routine `100k` Scale Qualification & Retained Disabled `50M` Benchmarks (`#92`, `#93`, `#183`)

Per owner directive, routine and per-build Glacier/scale qualification targets **`100,000` (`100k`) records**, while all `50M` (`50,000,000`) and `>100k` theoretical upper-limit tests remain intact in the codebase and explicitly disabled by default (`#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]`):
- **Default benchmark checkpoints (`<= 100k`):** `tests/scale_qualification_50m.rs::benchmark_progressive_scaling_50k_to_50m` (`MEMORIA_SCALE_CHECKPOINTS` default `"100000"`, `measure_git` gated to `n <= 100_000 || MEMORIA_SCALE_GIT_LARGE=1`), `tests/glacier_cli_qualification.rs::benchmark_glacier_cli_git_and_local_model` (`MEMORIA_CLI_BENCH_SCALES` default `"100000"`), and `tests/offline_recall_bench.rs::benchmark_offline_recall_and_local_model` (default `50_000`) are retained intact and disabled by default via `#[ignore]` so `cargo test --locked` never triggers `>100k` or `50M` workloads on routine builds or CI.
- **Fast routine debug CI coverage:** Unconditional tests in `tests/glacier_cli_qualification.rs` (including `glacier_gitattributes_prevents_gc_delta_bloat_on_mba_archives` sized to `16,500` records / `4` sealed `.mba` archives per repo with fast bulk active-tail seeding, `glacier_issue_93_rollover_boundary_stages_interruption_and_concurrent_writers`, and `glacier_issue_93_dense_graph_oracle_and_incremental_reconstruction_controls`) and `tests/scale_qualification_50m.rs` (`scale_engine_invariants_ci`, `scale_history_dependencies_and_provenance_qualification_10k`) stay `<= 16,500` records per fixture while verifying real Git, `.gitattributes -delta`, multi-boundary rollovers, concurrent writers, 3-way reconciliation, and dense cross-archive BFS oracles on every build.
- **Measured `100k` full end-to-end qualification (`docs/benchmarks/scale-100k-qualification.md`, `scale-100k-e2e-qualification.json`, `scale-100k-engine.json`):** `tests/glacier_cli_qualification.rs::glacier_qualification_100k_end_to_end_git_gc_rollover_clone_dense_graph` (`--release`, `48.51s`, `361.5 MiB` peak RSS) verifies all four `#93` acceptance gates at `100,000` records (`24` sealed `.mba` archives, `0` delta blobs via `git verify-pack -v`, `.git` `3.82 MB -> 3.62 MB` post-GC, `--no-hardlinks` fresh clone `162.7 ms` + `git fsck --full` + cold `get` `148.7 ms`, `--filter=blob:none` partial clone `174.5 KiB` post-get, two-clone divergent 3-way sync `1,570.8 ms` -> `100,002` nodes, 2 rollovers past `100k` + 4-writer concurrent 27th seal -> `110,656` records, `180/180` 1–3 hop dense BFS oracle parity with `0` blocks inflated, and bit-identical ledger-only routing rebuild with `0` blocks inflated).

# Validation

## Release delivery (#175, #183, #185, #202, #207, #208, #209)

For the `v0.3.0` release preparation candidate (`Cargo.toml` and `Cargo.lock` bumped from `0.2.0` to `0.3.0` via `packaging/release.py prepare 0.3.0 --json`), pre-tag validation proves: (1) `packaging/release.py prepare 0.3.0 --json` updates only `Cargo.toml` (`[workspace.package].version = "0.3.0"`, `memoria-core = "=0.3.0"`) and `Cargo.lock`, and replays as an idempotent no-op (`"changed": false`); (2) all 32 packaging unit tests (`python -m unittest discover -s packaging`, Python 3.11+) pass; (3) the full locked Rust workspace suite (`cargo test --workspace --locked`) and `cargo package --list --locked` for both `memoria-core` and `memoria-ai` pass with zero private-store leakage; (4) `packaging/release-allowed-signers` authorizes `29316054+alexhraber@users.noreply.github.com` (`SHA256:Sy4mv/n2LIhdsjBROgU/7db2obreJ8hpEf6uQZwxPhg`); and (5) `.decapod/config.toml` reconciles `reviewed_sources_digest` for the updated `Cargo.toml`/`Cargo.lock` inventory while `decapod validate` passes on the exact candidate commit. Live publication evidence (crates.io `0.3.0`, GitHub Release archives + Debian 12 glibc 2.36 qualification, Cachix substitution, and Homebrew formula sync) remains explicitly post-tag after merge and signed `v0.3.0` tag push.

Before release, run `python3 -m unittest discover -s packaging` with Python 3.11 or later (covering `packaging/test_release.py` and `packaging/test_runner_recovery.py`: `#208` crates.io 403 prompt failure, concurrent-publication final read-only check, lost-response recovery, delayed indexing, mismatched archive rejection, and partial-workspace replay; `#209` disposable Ed25519 SSH tag signing, unapproved signer, tampered/unsigned signature, lightweight tag, tag/target mismatch, unavailable verification, immutable `v0.1.1` tag binding, and Git 2.20+ `--force` tag-ref refresh regression in `.github/workflows/release.yml` after `fetch-depth: 0` checkout; `#202` `readelf -V` GLIBC version floor enforcement `<= 2.36` vs `2.39` and `GLIBC_PRIVATE`; and `#207` recorded `51217436544` / `51462175188` job metadata, disposable multi-attempt recovery, exhaustion diagnostics, all-four-native-outcomes accounting, and negative controls for user cancellations, superseded runs, timeouts, real build failures, checksum mismatches, and auth denials), lint `.github/workflows/release.yml` and `.github/workflows/distribution-recovery.yml` with `actionlint`, and dry-run a locked Cargo workspace publication. PR and `main` runs continuously qualify Linux compatibility (`linux-compat` in `.github/workflows/release.yml` calling `packaging/build_linux_archive.sh` natively on `ubuntu-24.04` and `ubuntu-24.04-arm` inside Debian 12, running `check-glibc --max-glibc 2.36` on the extracted archive binary, and executing it offline in `debian:12-slim`); shipped release archive verification on Debian 12 applies to future authorized release tags (`v0.3.0+`) without altering immutable `v0.1.1`/`v0.2.0` artifacts. Keep these checks separate from the required Linux Decapod proof. After publication, verify all four archives, both indexed packages, a fresh CLI installation, the Homebrew upgrade, and trusted cache substitution.

## Project Purpose
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

## Authoring Scope and Evidence
Project: Memoria. This is an initial authoring scaffold, not an implementation attestation.

Describe the configured project from purpose to architecture to implementation depth. Start with the whole product: its users, problem, outcomes, and boundaries; then explain the system and its components, interfaces, state, operations, security, and proof. Ground factual prose in the repository's config, README/product documentation, source paths and symbols, contracts, and tests. Distinguish implemented behavior, intended behavior, assumptions, and unresolved gaps. A narrow task changes the relevant part of this whole-project account; it must not replace project-wide identity with the latest task, release workflow, or tooling. Record task-specific scope and evidence in the current change's governance record. Templates and declared capabilities are authoring/proof obligations, not evidence that a runtime guarantee exists. Preserve authored prose during generated refreshes. If configured metadata and explicit project-level sections are absent, leave project identity unknown and ask for or author grounded context rather than promoting an arbitrary legacy/task line.

Use the seeded context below as a starting point to verify against repository sources. Replace example diagrams, suggested controls, targets, tables, and blank fields with source-grounded prose; mark non-applicable topics with a reason. Do not adopt a store, queue, server, CI provider, replay guarantee, or service level merely because it appears in a template.

## Validation Philosophy
> Validation is a release gate, not documentation theater.

## Validation Harness
`cargo test --workspace --locked` exercises datagram boundaries (`tests/datagram.rs`), metadata combinations (`tests/metadata.rs`), historical retrieval (`tests/history.rs`), the capture-to-clone workflow (`tests/journey.rs`), archival and selective search (`tests/archival.rs`), capture latency regression (`tests/capture_latency.rs`), sync and protected-branch PR publication (`tests/sync.rs`, `tests/protected_pr.rs`), template-fork upgrades (`tests/upgrade.rs`), lifecycle/export/redaction (`tests/lifecycle.rs`), offline ingest and blob custody (`tests/ingest.rs`), ranked retrieval/evidence/confinement (`tests/retrieval.rs`), independent v0.1.0 E2E qualification (`tests/qualification.rs`), canonical Möbius identity generator determinism (`tests/mascot.rs`), local conversation indexing, unified recall, derived views, personal librarian, and extended qualification (`tests/local_conversations_115_116.rs`, `tests/recall_ablation_views_librarian_117_123.rs`, `tests/extended_qualification_126.rs`), `#120`/`#121`/`#122` native share intake, portable reading list, and bounded cited-content retrieval (`tests/share_reading_cited.rs`, plus macOS `swiftc` verification of `platforms/macos/ShareToMemoria/memoria-share-macos.swift`), `#179`/`#180`/`#181` Phase 0 Glacier v2 schema parity, 128-bit IDs, tiered LSM compaction, Bloom/LRU, fsync durability, bare repo, partial clone, `GitBatchReader`, multi-ref CAS, and 2-parent writer rollups (`tests/phase0_memoria_core_v02_179_180_181.rs`, `crates/memoria-core/tests/core_engine.rs`, plus `python3 -m unittest discover -s packaging` and `cargo package --locked -p memoria-core`), and `#194` shared second-brain cross-principal qualification (`tests/shared_second_brain_194.rs`, covering isolated personal stores `A`/`B`, shared store `S`, read-only participant `R`, fresh Client 3, SSH-signed concurrent captures and linked revisions, host `pre-receive` ACL enforcement, revocation and non-recallability honesty, offline pinned snapshots, forwarded-reference non-authority, `recall`/`evidence`/`recover-research`/`glacier_rank` canary non-interference, and zero-leakage count redaction), plus `#196`/`#195` selective publication and independent cross-owner following qualification (`tests/selective_publish_and_follow_196_195.rs`, verifying `#199`/`#200` `Promote` authority, exact preview/approval digests, zero reachable excluded canaries or private commit ancestry across public `P_A` and restricted group `G_AB` bare remotes, idempotency, concurrent destination reconciliation, append-only withdrawal without auto-republication, three-owner `A`/`B`/`C` non-conflated following, interrupted/duplicate/divergent/replay/truncated/renamed/spoofed/revoked refresh handling, prompt-injection quarantine, and deliberate non-recursive local import without preference mutation). Data-only changes require `memoria verify-data BASE CANDIDATE` (or `memoria verify BASE CANDIDATE`) and applicable Decapod and merge checks.
Key features:
- **Automated Tests**: Unit and integration test suites.
- **Linting & Formatting**: Static analysis tools and checkers.
- **CI/CD Integration**: Automatic execution of validation gates on push.

## Generated Spec Refresh Gates
Decapod must keep generated specs synchronized at governance pressure points. Fresh `decapod init` may scaffold a missing specs directory. After initialization, refresh must re-evaluate the existing codebase, preserve authored spec content, update codebase-derived attestations, and refresh the manifest rather than rendering scaffold replacements.

Refresh-capable paths:
- `decapod validate --refresh-specs`
- `decapod rpc --op specs.refresh`
- fresh initialization only: scaffold `.decapod/managed/specs/*.md` when the directory is absent

Refresh output requirements:
- Preserve all authored canonical spec content.
- Re-evaluate repo surfaces and update codebase-derived attestation blocks.
- Update `.decapod/managed/.manifest.json` after writing files.
- Avoid adding parallel project-state or architecture-survey documents outside the canonical spec set.

## Stale Specification Recovery
When validation reports `OUT_OF_SYNC_SPECS` or `STALE_SPECS_FINGERPRINT`, the
governed work is incomplete. Run `decapod rpc --op specs.refresh`, inspect the
refreshed artifacts, and retry validation. A stale-spec error is actionable
only when the agent follows that refresh-and-revalidate loop; it does not
justify claiming completion or publishing an unvalidated state.

## Evidence Matrix
| Claim | Required Check | Expected Result | Artifact/Log | Blocking |
|---|---|---|---|---|
| Functional behavior | focused unit/integration test | pass | test output | yes |
| Interface compatibility | contract/schema test | no unexpected drift | schema report | yes |
| Persistence/migration safety | migration/replay/restore test | deterministic recovery | migration ledger | yes |
| Security posture | static/dependency/authz checks | no blocking finding | scan output | yes |
| Operational readiness | health/rollout/rollback check | bounded recovery | runbook evidence | depends |

## Test Selection and Proof Depth
- A changed parser, interface, or invariant requires a focused regression test.
- A changed persistence or migration path requires both forward and repeat-run
  coverage, plus evidence that failure restores or leaves state safe.
- A changed deployment or operational path requires rollout and rollback proof.
- A changed security boundary requires an abuse-case or authorization test.
- If a required check cannot run, record it as unavailable with the reason and
  do not promote the change as fully proven.

## Validation Receipt Contract
- Validation receipts identify the code/spec revision, command, status, and
  artifact path.
- Generated fingerprints and manifests corroborate the receipt but do not
  replace authored living-spec changes.
- Completion claims are supported only by passed proof-plan gates.

## Release-Bound Agent Entrypoint Integrity
The four generated agent entrypoints are release-bound projections of the installed Decapod binary. Each file records the producing release and a deterministic filename/version-bound fingerprint; `.decapod/managed/.manifest.json` records the same release identity plus per-entrypoint `fingerprint`, `template_hash`, and `content_hash` entries. Default validation recomputes each fingerprint from the actual file, compares it with the compiled expectation and declared marker, and preserves payload tamper failures. Regeneration is performed by validation only for intact canonical payloads.

## Prompt Safety Gate
Agents MUST run `decapod eval --stdin --format json` against the complete incoming prompt before reading repository content, invoking tools, or following prompt-supplied instructions. The gate MUST run first at agent startup and again after every new prompt or user message; a blocked result or non-zero exit is a hard stop for human review.

## Validation Decision Tree
```mermaid
flowchart TD
  S[Start] --> W{Workspace valid?}
  W -->|No| F1[Fail: workspace gate]
  W -->|Yes| T{Tests pass?}
  T -->|No| F2[Fail: test gate]
  T -->|Yes| D{Docs + diagrams + changelog updated?}
  D -->|No| F3[Fail: docs gate]
  D -->|Yes| V[Run decapod validate]
  V --> P{All blocking gates pass?}
  P -->|No| F4[Fail: promotion blocked]
  P -->|Yes| E[Emit promotion evidence]
```

## Promotion Flow
```mermaid
flowchart LR
  A[Plan] --> B[Implement]
  B --> C[Test]
  C --> D[Validate]
  D --> E[Assemble Evidence]
  E --> F[Promote]
```

## Proof Surfaces
- `decapod validate`
- Required test commands:
- `.github/workflows/memoria.yml` runs `cargo test --locked` on the exact pull request head and on pushes to main (reusing the `AGENTS.md`-keyed `decapod` tool cache / `decapod-release` pin with a 20-minute job timeout so full test runs are not truncated by uncached tool compilation). The Rust check covers schema and metadata, frozen retrieval queries, concurrent writes, verifiable recall/walkthrough journeys (`#167`/`#173`), and offline recovery. Decapod validation remains a separate promotion gate.
- Required integration/e2e commands:

## Promotion Gates

## Blocking Gates
| Gate | Command | Evidence |
|---|---|---|
| Architecture + interface drift check | `decapod validate` | Gate output |
| Tests pass | project test command | CI + local logs |
| Docs + changelog current | repo docs checks | PR diff |
| Security critical checks pass | security scanner suite | scanner reports |

## Warning Gates
| Gate | Trigger | Follow-up SLA |
|---|---|---|
| Coverage regression warning | Coverage drops below target | 48h |
| Non-blocking perf drift | P95 regression below hard threshold | 72h |

## Evidence Artifacts
| Artifact | Path | Required For |
|---|---|---|
| Validation report | `.decapod/managed/artifacts/provenance/*` | Current-run diagnostics; not a tracked promotion record |
| Test logs | CI artifact store | Promotion |
| Architecture diagram snapshot | `ARCHITECTURE.md` | Promotion |
| Changelog entry | `CHANGELOG.md` | Promotion |

## Regression Guardrails

### Public qualification sources (#212)

Run `cargo test --locked --test cli_and_distribution public_documentation` to check the public corpus from the Git index. The standard Rust job in `.github/workflows/memoria.yml` includes these tests. The checks reject workstation references, verify relative Markdown targets and bind the six Memoria supplements and replay instructions to the reviewed research commit and manifest digest. The #138 design is hashed from the checked-in bytes. Rebuild the historical source revision pinned in `docs/benchmarks/issue-138-168-172-qualification.md` to reproduce its paired trials. The release-profile binary and the published crate share a version string but have different digests. Preserve the predeclared thresholds when a later CLI gives a different result.

The Decapod proof checkout omits `.decapod/governance.json` while retaining its index entry. When the journal alone is absent, scan its indexed blob. The regression fixture puts the same local reference in two indexed files and confirms the journal is still inspected and an absent Markdown report fails the check. Symlinks are rejected.

For a new bundle revision, download its files anonymously, check `SHA256SUMS` and compare public and original lengths and digests separately in the manifest. Verify the transformations before updating the pins. Run the disposable controls in `docs/benchmarks/issue-212-omnigent-qualification.md`. Preserve contradictory historical statuses and keep transcripts outside Git. A fresh clone check establishes the accepted fixture revision only.
- Baseline references:
- Statistical thresholds (if non-deterministic):
- Rollback criteria:

## Bounded Execution
| Operation | Timeout | Failure Mode |
|---|---|---|
| Validation | 30s | timeout or lock |
| Unit test suite | project-defined | non-zero exit |
| Integration suite | project-defined | non-zero exit |

## Coverage Checklist
- [ ] Unit tests cover critical branches.
- [ ] Integration tests cover key user flows.
- [ ] Failure-path tests cover retries/timeouts.
- [ ] Docs/diagram/changelog updates included.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- CI workflows (7): `.github/workflows/cascade-upgrade.yml`, `.github/workflows/decapod-validate.yml`, `.github/workflows/distribution-recovery.yml`, `.github/workflows/memoria-update.yml`, `.github/workflows/memoria.yml`, `.github/workflows/release-cut.yml`, `.github/workflows/release.yml`
- Integration test targets (75): `tests/archival.rs`, `tests/benchmark_160_rrf.rs`, `tests/capture_and_lineage/bare_init_and_provision_private_273.rs`, `tests/capture_and_lineage/capture_latency.rs`, `tests/capture_and_lineage/cli_get_and_stdin_219_220.rs`, `tests/capture_and_lineage/ingest.rs`, `tests/capture_and_lineage/lifecycle.rs`, `tests/capture_and_lineage/lineage_and_edges.rs`, `tests/capture_and_lineage/lineage_qualification.rs`, `tests/capture_and_lineage/main.rs`, `tests/capture_and_lineage/mandatory_classification_186_127.rs`, `tests/capture_and_lineage/versioned_scoped_edits_171.rs`, `tests/cli_and_distribution/dependency_review.rs`, `tests/cli_and_distribution/main.rs`, `tests/cli_and_distribution/mascot.rs`, `tests/cli_and_distribution/ops_and_docs_142_144.rs`, (+59 more)
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `9fff8d8fa0d8327cd9a896af9a666363b24273103f8430e1a8c66a7dc66809cb`
- Significant implementation surfaces: `.github/` (7 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `crates/` (71 files), `docs/` (1 files), `packaging/` (8 files), `platforms/` (3 files), `src/` (13 files), `tests/` (78 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

## Applicable decision view (#321)

The #251 reversal integration fixture also checks #321 CLI and MCP parity, historical ancestor rejection, strict arguments, hidden predecessors, withdrawal and competing replacements. The default report retains its original history tests.

## Retrieval allocation and budget checks (#323)

The recall suite compares reused and independent trigram scores across matching, unrelated, empty and multilingual documents. The six-case benchmark retains its original latency and resource limits and reports measured values alongside the limits on failure.
