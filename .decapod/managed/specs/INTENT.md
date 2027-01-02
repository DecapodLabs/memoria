## Post-DL-RES-007 Follow-Up Closures: Batched Git Blob Reads, Correlated Shared-Origin Portfolios, Strict Scope, Deterministic `known_at`, and Backend Overflow Supersession (`#359`, `#360`, `#317`, `#311`)

Close four empirical and semantic follow-up defects uncovered during `DL-RES-007` native baseline/benchmark qualification and live CLI/backend auditing while preserving 100% wire/struct-literal compatibility, `#44` max-256-byte datagrams, `#186` 14D fields, and 2-dependency `#![forbid(unsafe_code)]` `memoria-core`:
- **Batched Git object streaming (`#359`):** Eliminate `O(N)` per-envelope/per-datagram/per-overflow `git cat-file -p` subprocess spawning inside `EmbeddedGitStore` and `composition/replication.rs` using `GitBatchReader` (`git cat-file --batch`), closing the real-Git frontier read latency bottleneck while keeping fail-closed OID/path/SHA-256 checks and `#354` zero product-repo disturbance intact.
- **Correlated `ProofPortfolio` counterfactuals & opt-in strict scope (`#360`):** Bring non-marginalized OR-of-AND `CorrelatedOriginPortfolio` counterfactual evaluation onto user-facing `shared-origins` (library, CLI, and native stdio MCP) and add opt-in `strict_scope: bool` (`default = false`) onto `bitemporal-recall` so callers requesting explicit non-global axes can disable silent unscoped/`Global` fallback and enforce joint multi-axis scope matching.
- **Hindsight-free `remember` `known_at` & conservative legacy treatment (`#317`):** Populate `bitemporal.temporal.known_at` on ordinary `remember` captures (and withdrawal notices) independently of backdated source publication timestamps (`source_time` / controlled `MEMORIA_CLOCK_UNIX`), and conservatively exclude legacy records missing `known_at` into `exclusions.excluded_unknown_known_time` when querying `as_of_known` instead of inferring prior knowledge from an absent field.
- **Complete UTF-8 backend revisions, tail-only search & atomic supersession (`#311`):** Share byte-safe `decompose_faithful_payload_utf8` preparation across `remember_via_backend` and `revise_via_backend`, index full UTF-8 overflow words (raising the term cap to 4096), batch-verify overflow blobs during `query_v2_records` final word filtering (failing closed on missing/corrupt overflow), explicitly clear stale `overflow_sha256`/`overflow_len` on short replacements, and atomically mark the superseded predecessor non-current via single-winner CAS (`refs/memoria/records/<target_hex>/superseded`) while leaving original predecessor segments immutable for historical lookup.

## Context-Preserving Concurrent Composition, Embedded Project Git Storage & Correlated Proof Portfolios (`#339`, `#340`–`#351`, `#354`, `#355`)

Qualify and refine Memoria natively as the standalone, Git-native reference implementation for `DL-RES-007` (*Context-Preserving Composition in Replicated Knowledge Graphs*) while preserving `#44` max-256-byte variable-length datagrams (16-byte header + `1..=240` UTF-8 payload bytes), `#186` 14 classification dimensions (strictly distinct from finite evidential context worlds), zero new Cargo dependencies in `memoria-core`, standalone zero-Decapod runtime operation, and zero disturbance to ordinary product Git checkouts, branches, tags, or remotes:
- **Frozen native baseline & live defect closure (`#340`, `#316`, `#311`):** Freeze unmodified `v0.6.1` (`f74255f854c82d2aaf50688d4da945f6b75daab4`) baseline behavior reproducing flat/marginal context leaks, `#355` role-marginal proof recombination, `#317` `known_at` hindsight leak, and `#354` `refs/heads/main` mutation before refinement; fix `#316` Glacier v1 `glacier_rank` withdrawal leakage (`crates/memoria-core/src/glacier_cli.rs`) and `#311`/`#348` `revise_via_backend` multibyte UTF-8 truncation (`src/ops.rs`).
- **Embedded existing-project Git store (`#354`):** Let embedders (including Decapod) and standalone clients share one Git-plumbing store (`crates/memoria-core/src/git_transport/embedded_store.rs`) operating across normal checkouts, linked worktrees, detached HEAD, unborn repos, bare stores, and packed-refs under explicit validated ref namespaces and store identity manifests—leaving `HEAD`, `refs/heads/*`, `refs/tags/*`, `refs/notes/*`, `refs/remotes/*`, `refs/stash`, index, working tree, `FETCH_HEAD`, hooks, and remotes bit-identical, never inferring publish authority from `origin`, and keeping host freshness markers outside product checkouts (`#285`).
- **Exact atomic envelopes, correlated contexts, correlated proof portfolios, stage receipts & session floors (`#341`–`#351`, `#355`):** Bind lossless UTF-8 semantic writes (`#348`) and exact 128-bit `RecordId` membership into additive canonical Git envelopes (`memoria.contribution.envelope.v1`), enforce exact correlated finite context worlds and transitive dependency scope narrowing (`#342`), preserve DNF OR-of-AND correlated proof portfolios and 4-way context-local explicit disagreement partitions (`#355`), separate atomic admission from independent sibling lifetime across withdrawals and pinned historical frontiers (`#343`), pair an unindexed reference evaluator with a strictly independent disposable indexed/factorized evaluator (`#344`), emit readback-verified stage-bound operation receipts (`#349`) and atomic conditional-authority multi-writer rollups without global ordering locks for independent appends (`#350`), verify optional monotonic session/receipt read floors (`#351`), and expose identical semantics across Embedded Rust (`MemoriaEngine`), CLI, and native stdio MCP (`#347`).

## Optional local model-assisted retrieval qualification (#356)

Enable strictly optional, read-only, loopback-only local model-assisted reranking, cold-handoff prioritization, and bounded document extraction over local open-weight endpoints (OpenAI-compatible `/v1/chat/completions` & `/v1/embeddings` and Ollama `/api/generate` & `/api/embed`) while preserving deterministic Memoria knowledge semantics unchanged:
- **Zero drift in canonical defaults:** Default `capture`, `query`, `lookup`, `rank`, `evidence`, `evidence_v2`, `context_pack`, `extract_document`, `rank.bin` (`MEMR0002`, `INDEX_MODEL_REVISION = None`, `INDEX_EMBEDDING_DIMS = None`), and MCP surfaces (`llm_invoked: false`) remain byte-identical and model-free.
- **Matched-budget qualification with honest verdicts:** Evaluate optional local model assistance against the deterministic baseline under identical corpus, pinned revision, and `LocalAssistBudgets`, reporting `ImprovedWithinBudget`, `ExplicitNonImprovement` (when deterministic retrieval already matches or suffices), or `RejectedGuardrailViolation` alongside persisted `LocalAssistProvenance` (`schema_version = "memoria.local_assist_provenance.v1"`).
- **Strict epistemic & isolation custody:** Pre-filter revoked, withdrawn, redacted, superseded, denied, out-of-scope, and cross-repo records before building candidate pools or prompts; retain all active `TruthIndex` conflict clusters and staleness assumptions without model-driven collapse; reject hallucinated IDs, ungrounded extraction spans, and prompt-injection directives; fail closed on non-loopback endpoints, capability/dimension mismatches, and cross-repo mismatches; and fall back cleanly to deterministic baseline hits on endpoint unavailability, timeout, or malformed responses with `canonical_write_performed = false`, `auto_promoted = false`, and `authority_to_act = false`.

## Non-interactive Git transport subprocess safety (#320)

All subprocess `git` helpers in `memoria_core::git_transport` must fail fast rather than opening `/dev/tty` or triggering interactive credential-manager prompts when talking to unauthenticated remotes in headless CI, container workspaces, or background workflows, without mutating process-global environment variables or adding dependencies to `memoria-core`.

## Exact First-Item Checked Byte Budgets, Role-Switched Source Delivery & Pinned-Fixture Outcome Resolution (#305, #288)

Ensure bounded context projections and experiential outcome scoring never substitute unverified summaries for selected source material, never emit non-advancing pagination cursors, and never grant independent verification credit from actor display labels alone:
- **Exact bounded disclosure (`#305`):** Charge the first whole serialized item against `max_bytes` with checked arithmetic (`checked_add`), distinguish selected item bytes (`selected_item_bytes`/`delivered_bytes`) from total serialized recipient payload bytes (`total_payload_bytes`, optionally bounded by `max_payload_bytes`) without breaking legacy `ContextPackRequest` semantics, return an honest incomplete zero-item page (`delivered_items: 0`, `truncated: true`, `coverage_disclosure.complete: false`, `next_cursor: null`, `current_answer: null`) with disclosed `limiting_budget` when no permitted item fits, never fall back to a shorter misleading summary when a selected source does not fit, and never drop revocation or applicability uncertainty to meet a byte cap.
- **Independent outcome grounding (`#288`):** Keep stopped/timed-out attempts (`StoppedUnknown`) strictly distinct from observed failures (`ObservedFailure`) and verified remedies (`VerifiedRemedy`), record pre-repair predictions before applying repairs without relabeling earlier attempts, and resolve outcome independence strictly against an independently pinned, permitted outcome fixture bound to originating attempt, pinned revision, canonical edge kind, observed result, witness digest, and maker-independent lineage—never by actor string heuristics or arbitrary URI fetches, and with zero storage-format changes or automatic authority from knowledge.

## `#308` Dimensional Grounding, IBC Multi-Machine Schedule & Stale-Derivation Non-Override (`#308`, `#169`, `#227`, `#288`, `#305`)

Close the remaining `#308` convergence qualification gaps without adding Cargo dependencies, changing wire formats, or hardcoding domain rules in the store:
- **Dimensional grounding & clean post-publication invariants (`crates/memoria-core/src/assertions.rs`):** Ground quantitative drafts using generic SI/IEC time and byte unit equivalence so equivalent expressions (`45s` vs `45000ms`, `1 KiB` vs `1024 bytes`) no longer emit false value-mismatch alarms, real value transpositions (`54s` vs `45s`) and unit slips (`45ms` vs `45s`) remain detected, unsupported quantitative grammars (ISO-8601 durations such as `PT54S`, spelled-out quantities such as `forty-five seconds`, and underscore/scientific/compound numeric literals such as `45_000ms`) report `unknown_requires_agent_judgment` honestly instead of silently emitting `"supported"` or bogus units, and synthesized/inferred derivations never gain verified-publication authority from elevated `Confidence::Verified` alone.
- **Two-machine IBC read/ack/completion schedule & stale-envelope scope filtering (`crates/memoria-core/src/ibc.rs`, `tests/ibc_169.rs`):** Keep reading, receipt-only acknowledgment, and outcome-evidenced completion independently observable across separate machine clones, embedded and read-only MCP consumers, delayed replies, corrections, and mid-flight scope narrowing/revocation (ignoring stale cached `delivered_events` for out-of-scope records with zero canary leakage while preserving peer cursors).
- **Race-correction staleness blocking & concurrent head preservation (`crates/memoria-core/src/views.rs`, `tests/knowledge_qualification/qualification_308_convergence.rs`):** Block `MaintenanceState::Stale`, `historical-speculative`, and `derived_from_superseded` records from ever surfacing as `current_answer` even when retained in accepted history with later timestamps or repeated citations, while keeping independently valid neighbors applicable, selectively invalidating only dependent `DerivedViewStore` projections, matching resumed pre-correction reads against clean reads on full consumed IDs/revisions/digests, and preserving competing concurrent correction heads explicitly in `open_disputes` and `list_disputes`.

## Local capture before private synchronization (#60)

A caller of memoria capture --stream can consume the local Git receipt while private synchronization continues. The default command keeps its single JSON response. Neither response promises hosted delivery until remote verification succeeds.

## Public handoff evidence (#212)

A reader should be able to follow the accepted Git heads from the Omnigent CLI handoff to their public summaries and run the disposable clone controls. A replay cannot attest an earlier client session. Keep incomplete controls, unavailable binary identities and withheld transcripts explicit in `docs/benchmarks/issue-212-omnigent-qualification.md`.

## Source pins after consolidation (#308)

Readers should be able to trace a consolidation to the exact observations that supported it, even after correction or withdrawal.

## Capture and historical decision reporting (#60, #251)

A decision report must distinguish what was known at the requested time from a later explanation. An unresolved fork must never select a current directive. Capture must remain recoverable after a failed publication attempt. The 100 ms p95 objective remains open.

## Durable single-note capture (#60)

Each pending capture must remain independently recoverable through the acknowledged local Git ref, including at 52,000 nodes.

## Read the evidence available at a past decision

A reader can revisit an earlier engineering choice with an accepted knowledge snapshot and an observation cutoff, then explicitly request later information. Availability does not establish what an agent read, believed or used.

## Completed local agent messages

Recover completed local agent answers as observations under an explicit read grant. No message grants authority or automatic publication.

## Dependency review pagination (#229, #103)

A reader paging through a pinned review can recover every visible dependency of a decision, even when several assumptions changed together. A citation alone still does not establish reliance.

## Current support after consolidation and withdrawal (#244, #251, #252, #288, #298)

An owner can review a proposed conclusion, authorize it against a particular revision, and later withdraw an input. A conclusion that required that input must leave current recall. Previously superseded answers stay historical, and independent surviving observations remain available.

## Revision-Fenced Derivation, Recoverable Change Discovery, Derived-View Validity & Independent Oracle Qualification (`#308`, `#287`, `#302`, `#305`, `#288`, `#169`, `#196`, `#195`, `#244`)

Converge end-to-end knowledge lifecycle correctness across derivation, incremental indexing, change discovery, derived views/exports, explicit sharing boundaries, and qualification scoring while preserving architectural minimalism (zero new Cargo dependencies, strictly 2-dep pure-Rust `memoria-core`, zero wire-format breaks, zero servers/brokers, zero Decapod coupling in `memoria-core`):
- **Version-fenced derivation (`#308` Contract 1, `#288`, `#116`, `#243`):** Require bounded source-pin metadata (`memoria.derivation.v1`), re-check exact source revision/digest, eligibility (`withdrawn`/`quarantined`/`superseded`/`redacted`), sensitivity monotonicity, and destination base independently at publication time, offer explicit `Reject`, `DiscardAndRederive`, or `RetainHistorical` stale dispositions (never silently admitting stale derivations as current), preserve independent same-text evidence across disjoint observation sets, and ensure authored `derived_from` conclusions surface cleanly in scoped continuity rather than being skipped as long-body chunks.
- **Recoverable incremental work (`#308` Contract 2, `#116`, `#120`):** Preserve non-text observations (`image`/`audio`/`file`/`document`) with deterministic SHA-256 digests, eliminate pure no-op generation/cache-epoch churn (including unchanged files carrying unresolved gaps), fail closed on incompatible local index/checkpoint schema versions, prevent duplicate turn revisions after mid-checkpoint crashes, and reconcile already-committed share-queue envelopes on post-crash drain retries without creating duplicate Git nodes.
- **Durable change discovery & orthogonal receipt lifecycle (`#308` Contract 3, `#169`, `#195`, `#243`):** Bind per-reader cursors to store identity, accepted history, reader scope, and query semantics so scope/query widening, `as_of` advancement, interrupted multi-page pagination, concurrent updates, and history discontinuities never skip changes; expose all five orthogonal receipt states (`delivered`, `read`, `acknowledged`, `answered`, `applied` — none granting authority) while preserving backward-compatible `delivery_state`; and verify Embedded/CLI/Native MCP parity.
- **Derived-view validity & export internal consistency (`#308` Contract 4, `#302`, `#305`):** Ensure `PermittedExportView` and `export_exchange` exclude withdrawn records, prune orphaned dictionaries/aliases, strip dangling edges, and honor `redact_omitted_counts` whenever withdrawals omit records; enforce referential consistency in `verify_exchange_bundle_json`; fail closed on tampered derived indexes in `audit_graph_integrity`; filter unauthorized records before BM25 DF/avgdl scoring in `evidence_query_v2` and enforce `max_sensitivity` on `bitemporal_recall` `review_candidates` and `non_propagating_citations`; and enforce transitive `RevokeSource` lineage purging, read-only `Query`, and `TimeSemantics::Current` pinned-question staleness in `DerivedViewStore`.
- **Explicit sharing snapshot boundary (`#308` Contract 5, `#196`, `#195`):** Keep published destinations strictly bounded to explicitly approved snapshots (never auto-joining later private edits/attachments/withdrawals), reject internal `note-data/aux/*` `evidence_ref` leaks, bind publish idempotency to exact source identity (distinguishing true retries from later distinct same-text sources), expose read-only `publish_status` currency inspection, and surface `removed_on_rewrite` and pagination metadata in independent following.
- **Honest `#287` scorer reconciliation & `#308` independent oracle (`#287`, `#308`, `#244`):** Replace the defective `#230` composed scorer with a symmetric first-remedy + own-evidence evaluator (`score_qualified_remedy_answer`), publish the full per-case old-vs-corrected audit (`7/10` answerable first-remedy, `0/3` unpooled thread witnesses, `2/2` abstentions, `0/10` unsafe), and qualify `#308` via an independent expected-state oracle that rejects all 6 deliberate fault classes (`omitted_change`, `stale_revision`, `unsupported_source`, `duplicate_logical_output`, `wrong_acknowledgment`, `unrelated_result`) with measured baseline-vs-candidate telemetry (`tests/knowledge_qualification/qualification_308_convergence.rs`).

## Read-only lifecycle preview, batch citation corrections, shared-origin convergence & recovery qualification (`#298`, `#251`, `#252`, `#299`, `#288`, `#243`, `#244`)

Give owners and authorized consumers honest, read-only visibility into what leaves ordinary recall, what remains recoverable, what depends on shared evidence, and what storage can actually be reclaimed—without conflating forgetting, withdrawal, archival, pruning, redaction, or erasure, and without adding dependencies to `memoria-core`:
- **Read-only lifecycle preview & separately authorized maintenance (`#298`, `#288`):** Separate event time (`bitemporal.temporal.valid_from`), recording time (`bitemporal.temporal.known_at` / Git version introduction), and correction time (`decision_time` / supersession introduction) so a recent correction to an old event never ages out prematurely; protect open commitments, unresolved disputes, active requirements, explicit holds, and unique evidence whose loss would leave a conclusion unsupported; favor reversible cooling (`Attention::Dormant`) for resolved investigations while preserving dormant/dismissed exclusions without conflating them with withdrawn evidence or reviving older superseded predecessors; require justified consolidation (zero novel conclusions -> zero durable writes; source observations never disposed); prune disposable rebuildable indexes and verified redundant archive copies first while keeping canonical Git intact; account for net physical storage across every retained copy including shared Git objects and reject apparent savings that lose unique evidence or merely relocate bytes; and gate all state transitions behind explicit authorization bound to exact base commit, policy digest, and preview digest.
- **Batch cited-revision correction paths & bidirectional decision rationale (`#251`):** Resolve a bounded batch of cited `(node_id, revision)` pairs to visible replacement, disagreement, and invalidation paths under a single pinned snapshot and live host-authority boundary (indistinguishably marking restricted, missing, and post-`as_of`-redacted citations as `unavailable` without leaking hidden nodes or payloads), and walk bidirectional decision reversal chains (`30 -> 7 -> 30`) keeping "What applies now?" strictly distinct from historical rationale, pending proposals, rejected changes, future-effective replacements, unrelated scopes, and supporting advice while preserving unresolved forks without timestamp tie-breaking.
- **Multi-assertion shared-origin provenance & withdrawal-through-summary blocking (`#252`):** Expose when apparently independent citations trace back to a single primary observation via inspectable permitted witness paths, distinguish `all_of` vs `any_of` support and `replaces` vs `depends_on`, support zero-write consumer-side counterfactual withdrawal matching real withdrawal disposition, preserve `indeterminate` on hidden intermediates/cycles/unknown ancestry, and block withdrawn sources from silently re-entering current recall through 1-hop or multi-hop consolidated summaries (marking conclusions `unsupported_for_current_use` with `historically_falsified: false`).
- **Batch Git pipe safety, delivery accuracy & snapshot recovery (`#299`, `#243`, `#244`, `#326`):** Eliminate `git cat-file --batch` OS pipe deadlocks for batched reads across macOS/Linux; preserve `SessionDeliveryLedger` `A -> B -> A` restoration and content-byte hashing; keep unaccepted corrections eligible when a host drops or truncates a delivery preview by separating read-only preview/preparation (`preview_delivery` / `prepare_delivery`) from explicit per-record host acceptance (`acknowledge_delivery` / `record_accepted_delivery`) while keeping `filter_delivery` usable for synchronous full-batch insertion, bounding outstanding pending previews, rejecting stale/cross-session/cross-epoch/reset-scope/mismatched acknowledgements, and distinguishing preview estimates from measured host acceptance (without implying the agent used the fact); prevent storeless deliveries and unperformed verification checks from gaining verification credit; enforce proven common ancestors and symmetric anti-withdrawal-resurrection in 3-way reconciliation; and qualify pre-removal snapshot recovery with clock-ahead stale offline writer replay and explicit `incomplete_newer_history_unavailable` reporting.

## Cold integration tests (#268)

Keep a full cold run feasible within the existing proof deadline. The set of behaviors exercised by Cargo must survive any change in binary layout.

## Preserving an accepted knowledge revision (#260, #279)

A reader can reproduce a particular revision after a ref advances. A writer receives success only for a confirmed publication and, when requested, a coherent checkout. Local edits, independent concurrent writers and interrupted operations must survive retry.

## Read-only index checks

An agent can inspect local search integrity and outstanding work without silently rebuilding or removing evidence.

## Git-Structured Cloud Object-Store Sync & Migration (`memoria.git-object-store.v1`)

Preserve Memoria's exact Git repository structure (`blob`, `tree`, `commit`, `tag` objects plus atomic CAS `refs/heads/*` and `refs/tags/*`) when operating against hosted S3-style binary object stores over `dactyl-db =0.30.0`, so any local Git or GitHub-backed Memoria repository can push, fetch, synchronize (with Memoria's semantic 3-way graph merge on concurrent divergence), hydrate/clone onto a fresh machine with byte-for-byte identical Git OIDs and `git fsck --strict` verification, verify remote graph integrity without a checkout, and interoperate with standard `gitremote-helpers(7)` workflows without changing Memoria's data model, adding Cargo dependencies, or weakening `memoria-core`'s 2-dep zero-network default build.

## Omission and identity replay

Readers should be able to see the evidence behind an unanswered request or reassigned handle without relaying private context.

## Scoped continuity and linked evidence

Independent readers can resume one project, check what remains unanswered and inspect conflicting claims at a reproducible time.

## Independent publication evidence & reproducible Inter-Bot walkthrough (`#167`, `#173`)

Let a fresh reader verify a note at remote `main` or a previously trusted offline commit directly from `recall`, `provenance`, or `evidence-v2` without introducing a second log. Separate accepted `main` membership, asserted source text, verified SSH signing principal, optional explicit out-of-tree owner-bound agent identity (`memoria.agentIdentityBindings`), trust-policy status (`unsigned`, `unverified_no_trust_policy`, `untrusted_or_revoked`, `verified`), and read-time current applicability (`current`, `superseded`, `withdrawn`, `disputed`, `redacted`) so authenticated historical assertions are never confused with current truth. Publish a concise, verbatim-reproducible two-agent Inter-Bot Communications walkthrough across `docs/examples.md`, `docs/interchangeable-librarian.md`, `docs/cli-reference.md`, and `README.md` covering private-store setup, minimum grants, shipped CLI and `v0.3.0` native stdio MCP paths vs generic Git connectors and optional skills, pending/resume and missing-grant controls, correction lineage, historical pins, and independent verification.

## Versioned Scoped Memory Edits, Owner Preference Protection & Single-Assertion Withdrawal (`#171`)

Protect narrowly scoped `remember`, `revise`, and `withdraw` operations from stale readers, silent preference/profile drift, overly broad retraction, and unsafe pre-publication inputs while keeping 100% offline local-first operation intact across `memoria-core`, the `memoria` CLI, and native stdio MCP (`memoria mcp serve`). Expected version and store pins safely rebase across unrelated additions and return deterministic structured conflicts on changed targets rather than silently overwriting newer values; near matches remain review candidates (`auto_update_permitted: false`) rather than permission to update; agent suggestions and imported messages cannot silently promote facts into owner-approved preferences or profile settings without explicit owner authorization; withdrawal targets exactly one logical assertion including all of its `derived_from` chunks and derived views while preserving unrelated assertions and cleanly distinguishing withdrawal from revision/supersession and hard redaction; sensitive inputs and untrusted instructions are rejected before durable publication without echoing secrets or payloads; and client paths unable to enforce write-time edit policy are explicitly reported.

## Inter-Bot Communications (IBC) Discovery, Replies, Exact-Revision Acknowledgments & Isolation (`#169`)

Enable independent clients and read-only readers to ask "Did anyone leave me something?" by recipient (stable entity reference or scoped temporal alias) and authorized project since a checkpoint or per-reader local cursor—without needing a branch name, filename, note ID, pasted context, messaging daemon, or external gateway. Build directly on Memoria's existing Git-native graph, recall, `#167` inclusion provenance, `#168` dependency advisories, and `#171` safety/preference gates: keep directed IBC messages explicitly distinct from durable knowledge (`record_class: "directed_message"`, `durable_knowledge: false`), ensure addressed suggestions never mutate owner preferences or confer execution authority/ownership (`grants_authority: false`, `establishes_ownership: false`; exclusive claims remain strictly with Decapod), preserve threads across duplicate delivery, simultaneous responders, renamed agents, and stale replies without redirecting old messages to a new holder of a reassigned handle, keep reading strictly read-only with isolated per-reader local cursors distinguishing `unread`, `read`, `acknowledged`, `answered`, and `withdrawn`, treat recipient labels strictly as routing hints (never access controls), and qualify end-to-end across CLI and native stdio MCP in `tests/ibc_169.rs` and `docs/benchmarks/issue-169-ibc-qualification.md` while honestly disclosing untested hosted and second-device paths.

## Bounded Role-Scoped Handoff, Reliance Recovery & `#243` Limit-One Controls (`#170`)

Enable any fresh, authorized reader with no original session or pasted transcript to resume one project and role from a disposable, snapshot-pinned, budget-bounded handoff view integrating owner-approved preferences (`#171`), active decisions, outstanding questions, blockers, scoped `#176` commitments (with originating-request citations and fulfilled/cancelled deltas), addressed `#169` IBC messages (strictly read-only routing hints with `grants_authority: false`), material corrections, withdrawals, `#177` temporal aliases, `#178` derived index diagnostics, and durable walkthrough/investigation references (using ordinary `NodeKind::Reference` with zero new record kinds and zero external service dependency). Enforce scope-before-ranking with zero cross-project, cross-role, cross-recipient, or revoked-evidence leakage and explicit confidentiality-boundary disclosure when full Git history is visible. Guarantee the `#243` limit-one correction control (`107 ms` current vs `101 ms` historical replay, older derived-summary non-override, and scope-safe uncertainty on revoked corrections) across Embedded API, CLI, and native MCP while preserving the `#230` ranking decision; preserve `DerivationKind::Unknown` as `"unknown_derivation"`; and keep three independently checkable reliance facts strictly separated—what was delivered, what a decision explicitly required (`explicit_dependency` vs `advisory_citation` vs `unknown`), and what a later verification established (non-transferable proof credit bound strictly to exact store, revision, node ID, and canonical digest).

# Intent

## Project Purpose
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

## Authoring Scope and Evidence
Project: Memoria. This is an initial authoring scaffold, not an implementation attestation.

Describe the configured project from purpose to architecture to implementation depth. Start with the whole product: its users, problem, outcomes, and boundaries; then explain the system and its components, interfaces, state, operations, security, and proof. Ground factual prose in the repository's config, README/product documentation, source paths and symbols, contracts, and tests. Distinguish implemented behavior, intended behavior, assumptions, and unresolved gaps. A narrow task changes the relevant part of this whole-project account; it must not replace project-wide identity with the latest task, release workflow, or tooling. Record task-specific scope and evidence in the current change's governance record. Templates and declared capabilities are authoring/proof obligations, not evidence that a runtime guarantee exists. Preserve authored prose during generated refreshes. If configured metadata and explicit project-level sections are absent, leave project identity unknown and ask for or author grounded context rather than promoting an arbitrary legacy/task line.

Use the seeded context below as a starting point to verify against repository sources. Replace example diagrams, suggested controls, targets, tables, and blank fields with source-grounded prose; mark non-applicable topics with a reason. Do not adopt a store, queue, server, CI provider, replay guarantee, or service level merely because it appears in a template.

## Product Outcome
- Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod.
- First-principles agent-run UX (#142–#144, #127–#128): eliminate avoidable manual technical steps between "Set up Memoria and remember this" and fresh-agent "What was that thing I saved?", verify single-note appends with zero PII, ship standalone packaging (`flake.nix`, Homebrew formula, standalone CLI `--version`/`--store`/`init`), and gate user-facing documentation against observed behavior.
- External-review readiness (#217): preserve open-source project sponsorship discoverability (Stripe, GitHub Sponsors, Ko-fi, `.github/FUNDING.yml`), root legal/contributor entrypoints (`LICENSE`, `CONTRIBUTING.md`), sanitized reproducible benchmark reports free of host paths, valid v0.2.0 14-field quickstart examples and relative Markdown links, non-blocking interactive `memoria sync`, and explicit documentation of the offline `CitedTransport` external knowledge boundary.

## What This Project Is
Memoria is a Git-native knowledge graph. Agents interpret user requests and use the Rust CLI to store and retrieve notes.
Git-native, agent-curated private second brain: capture, catalogue, retrieve, correct, resurface, snapshot and recover personal knowledge in a repository you own, governed by Decapod

Key operating facts:
- **Primary languages**: Rust
- **Detected surfaces**: local CLI and Git objects

## Product View
```mermaid
flowchart LR
  U[Primary User] --> P[Memoria]
  P --> O[User-visible Outcome]
  P --> G[Proof Gates]
  G --> E[Evidence Artifacts]
```

## Inferred Baseline
- Repository: Memoria
- Product type: application
- Primary languages: markdown
- Detected surfaces: not detected yet

## Scope
| Area | In Scope | Proof Surface |
|---|---|---|
| Core workflow | Capture a classified note and retrieve its evidence and links from a fresh clone | `tests/journey.rs` |
| Shared second brains across independently owned stores & human principals (#194) | Enable two independently authenticated humans to retain isolated personal stores (`A`, `B`) while collaborating through a separately owned shared Git store (`S`) with read-only participants (`R`) and fresh clients, enforcing the 5-role principal model, honest Git full-clone & non-recallability boundaries (`store-boundaries`), fail-closed destination/audience/ambiguity checks, SSH-signed concurrent additions & linked corrections, multi-repo canary-isolated retrieval, zero-leakage count redaction, and explicit offline currency/permission limitations | `tests/shared_second_brain_194.rs`, `docs/shared-second-brains.md` |
| Selective publication to independent public or shared repositories (#196) | Enable an explicitly authorized owner or host-mediated agent to preview (`publish-preview`), apply (`publish-apply`), and withdraw (`publish-withdraw`) a curated subset of private records into an independent public or restricted-group Git repository with zero private commit ancestry, remapped IDs/dictionaries, exact SHA-256 `approval_digest`, `#199`/`#200` `Promote` authorization, idempotent replay, 3-way destination reconciliation, local-only `.git/memoria-publications.json` mapping, honest forge-visibility unobservability, and non-recallability reporting | `tests/selective_publish_and_follow_196_195.rs`, `docs/selective-publication-and-following.md` |
| Independent cross-owner following & safe revision reconciliation (#195) | Enable a subscriber to register (`follow-add`, `follow-list`, `follow-remove`), refresh on demand (`follow-refresh`), recall read-only (`follow-recall`), and deliberately retain (`follow-import`) records from independently owned public or group Memoria repositories via isolated bare mirrors under `.git/memoria-follows/` with zero reciprocal access, untrusted-data quarantine, SSH signature & spoof detection, divergent/force-push/replay/truncated/renamed/revoked handling, and `#168`/`#169` dependent review surfacing | `tests/selective_publish_and_follow_196_195.rs`, `docs/selective-publication-and-following.md` |
| Mandatory 14-dimension classification & pre-commit admission (#186, #127, #162, #166) | Enforce complete 14-dimension datagram classification as a runtime admission contract across CLI (`remember`, `revise`, `capture`), embedded library, internal writers, Glacier storage, staged `pre-commit` hook (`verify-staged`), and connector admission (`verify-admission`), distinguishing explicit `unknown` from known zero (`priority=0`/`P0`) and omitted input, while verifying private note writes before commit/ref mutation and pinning published `main` readback | `tests/mandatory_classification_186_127.rs`, `tests/sync.rs`, `tests/protected_pr.rs` |
| Standalone embedded engine (#109) | Expose pure offline storage, atomic CAS writes, long-body/aux round-trip, lineage, dependency review, and bitemporal recall via `memoria-core` with zero Decapod dependency | `crates/memoria-core/tests/core_engine.rs`, `tests/embedded_cli_parity.rs` |
| Glacier v2 schema parity, tiered LSM & embeddable `memoria-core` v0.2.0 (#179, #180, #181) | Preserve all 14 `Metadata` dimensions, strict `DatagramPlane` (`AdvisoryMemory` vs `ControlPlane`) isolation, bitemporal envelopes, redaction anti-resurrection, and SHA-256 overflow blobs in `memoria.scale.v2` with lossless v2 migration; eliminate multi-writer contention and write amplification via 128-bit `RecordId`, per-writer sharded segments, tiered LSM `.rdlt`/`.adlt` deltas + compaction, Bloom filters, bounded LRU caches, and fsynced atomic durability; and ship `memoria-core` v0.2.0 as a standalone publishable pure-Git library crate supporting bare repos, `--filter=blob:none` partial clone, scoped `GitBatchReader`, multi-ref CAS, and disjoint per-agent writer refs with multi-parent rollups | `tests/phase0_memoria_core_v02_179_180_181.rs`, `crates/memoria-core/tests/core_engine.rs`, `packaging/test_release.py` |
| Unified S3-style object store, hash-chained ledger, immutable archives, Decapod operational state machine, `[repo].backend` cloud routing & `dactyl-db` `<data handler>` wiring (#240) | Provide the backend-agnostic `<state machine>` layer (`memoria.object-store.v1`) in `<governor> -> <state machine> -> <data handler>` with 100% behavioral parity across `GitFsBackend` (`local`/`state`), `InMemoryBackend`, and `CloudObjectStoreBackend<T: CloudRpcTransport>` (`cloud`/`darkmatter`): pure-Rust RFC 4648 base64, SHA-256-verified S3 objects with zero-body `HEAD`/cursor-paginated `LIST`/`if_none_match`, append-only hash-chained ledgers with idempotency and chain verification, >1 MiB chunked immutable archives, unified `DecapodStateMachine` (todos/frontier DAG, exclusive monotonic leases, resource locks, dual-plane knowledge with anti-resurrection, audit ledger, policy grants, presence, state archives), `.decapod/config.toml` `[repo].backend` routing with shared machine-local Cloud custody discovery, optional `dactyl-db =0.30.0` `<data handler>` re-export (`memoria_core::data_handler`) + live DPoP-authenticated `DactylCloudTransport` (`cloud-dactyl`/`data-handler-supabase`, keeping default `memoria-core` zero-network 2-dep), fail-closed cloud CLI/MCP routing (`CLOUD_AUTH_REQUIRED` / `CLOUD_TRANSPORT_UNAVAILABLE`, zero silent local fallback), and `object`/`ledger`/`archive` CLI surfaces while preserving 100% existing local/Git Memoria behavior | `crates/memoria-core/tests/object_store_and_state_machine.rs`, `tests/cloud_routing_and_object_cli.rs`, `tests/dactyl_cloud_end_to_end.rs` |
| Automated lockstep releases, release cascade emission & upstream `dactyl-db` dependency upgrades | Automate lockstep `memoria-core` + `memoria-ai` release PRs and tag/crate/draft-release cuts via `release-plz` (`.github/release.toml`, `.github/workflows/release-cut.yml`) seamlessly wired into `.github/workflows/release.yml` and `packaging/release.py` (preserving strict SSH-signed verification for manual tags while admitting verified GitHub App releases via `--allow-github-app-release` with immutable `origin/main` ancestry, version/pin parity, and private-store checks), emit `upstream-release-published` cascades to `DecapodLabs/decapod`, `DecapodLabs/darkmatter`, and `DecapodLabs/homebrew-tap` once both GitHub assets and crates.io publications verify, independently track and upgrade `dactyl-db` in `crates/memoria-core/Cargo.toml` + `Cargo.lock` via `packaging/cascade_upgrade_deps.py` and `.github/workflows/cascade-upgrade.yml` (refusing incomplete/skewed upstream and downgrades), and verify the actual release or dependency change against current spec review evidence before integration (#283) | `packaging/test_release.py`, `packaging/test_cascade_upgrade_deps.py` |
| Bitemporal & scoped recall (#110) | Resolve valid-time vs known-time, scoped exceptions, negative/expired rules, contradictions under tight budgets, independent evidence dimensions, and withdrawn suppression | `tests/bitemporal_known_answer.rs` |
| Conversation & turn provenance (#112) | Link derived notes to source conversation ID, client ref, turn/span range, edit revision, branch, and available time via auxiliary metadata (preserving 256-byte core datagrams), with replay dedup, optional transcripts, credential-free URLs, and untrusted-data quarantine | `tests/provenance_and_recall.rs` |
| Symptom-to-conversation recall (#113) | Recall originating diagnostic conversations from natural-language symptoms without title/client/date/repo clues, grouping by thread, preferring diagnosis over discarded theories, distinguishing discussion vs current fix, abstaining on insufficient evidence, and filtering revoked sources before ranking | `tests/provenance_and_recall.rs` |
| Cross-client & 50K qualification (#114) | Qualify bidirectional cross-client capture->close->query (clean clone, reindex, archive rollover, disconnected local run), baseline vs candidate metrics, and 50K-record cold/warm latency | `tests/cross_client_qualification.rs` |
| Local conversation indexing & crash-safe checkpoints (#115, #116) | Index existing local Codex JSONL, Claude Code JSONL, Cursor SQLite (+ committed WAL), and selected chat exports read-only under authorized roots/profiles/projects with #84 pre-persistence redaction, stable `(source, account, thread, branch, turn, revision)` identities, atomic checkpoints, quarantine/gaps, distinct deletion/unavailable/withdrawal states, and immediate #110 revocation | `tests/local_conversations_115_116.rs` |
| Unified turn+note recall, portable handoff & ablation (#117, #118) | Search original local turns alongside notes with exact errors, quoted phrases, fuzzy terms, and speaker/client/project/date filters, thread grouping with bounded surrounding turns and source jumps, portable cross-client handoffs, and frozen-threshold ablation comparing lexical/trigram vs typed traversal, entity matches, temporal clues, and RRF | `tests/recall_ablation_views_librarian_117_123.rs` |
| Offline derived views & personal librarian (#119, #123) | Maintain optional offline source-linked revisable claims for recurring questions (distinguishing user statements, quotations, proposals, observations, inferences; repetition adds no support; suggestions never become decisions; as-of history; immediate withdrawal) and optional read-only personal librarian capability binding caller/audience/purpose/stores outside the prompt with anti-proxy and zero-leakage abstention | `tests/recall_ablation_views_librarian_117_123.rs` |
| Extended cross-client qualification (#126) | Qualify #115-#119 and #123 end-to-end across unsaved discussions, interrupted refreshes, second authorized client recovery, copied errors, rejected fixes, and restricted client zero-leakage before/after revocation and cache warmup | `tests/extended_qualification_126.rs` |
| Evolving relevance (#132) | Explain why a saved link mattered at capture (`why-then`) and why it might matter now (`why-now`) with attributable passage + prior-note citations, preserving source material, human commentary, and agent interpretations independently | `tests/evolving_relevance_132.rs` |
| Glacier v2 lossless preservation, canonical PRISM Git persistence, opt-in IBC cursor & honest capture latency (#244, #179, #167, #132, #134, #136, #137, #169, #60) | Guarantee genuinely lossless `migrate_v2_to_glacier_v2` metadata preservation (`note-data/meta/v2_preservation.json`), `memoria.scale.v2` resolution in `get_node_by_id`/`get_node_by_id_v2`, and fail-closed `verify_glacier_provenance` across both `scale.v1` and `scale.v2`; persist PRISM relevance canonically under `note-data/relevance/` on `refs/heads/memoria/relevance` for fresh-clone reproducibility alongside deterministic T1/T2/T3 `what_changed_in` diffs, scoped association corrections, tailoring anti-weakening + private-source withholding (`evaluate_tailoring_anti_weakening`), and two-library deferred-enrichment idempotent retry (`DeferredEnrichmentQueue`); provide opt-in non-mutating per-reader IBC cursors (`ReaderCursorStore`) with principal trust verification and decoy/stale-ack rejection; optimize safe Glacier single-note capture I/O while reporting honest `#60` latency; and reconcile `docs/limitations-and-troubleshooting.md` & `docs/architecture-and-security.md` to actual `v0.3.0` behavior | `tests/qualification_workstream_c_glacier_prism_ibc.rs` |
| Onboarding & cross-agent handoff (#129, #130, #131) | Product documentation portal (`docs/docs.json`, `docs/index.md`, `docs/xkcd-quickstart.md`) leading with the two-agent xkcd quickstart above installation details, honest current-vs-gap framing for `#132`/`#133`, and offline synthetic-homepage handoff verification | `tests/xkcd_quickstart_131.rs` |
| Native share sheet intake (#120) | Portable capture envelope (`memoria.share.envelope.v1`), durable atomic local queue (`pending`/`saved`/`retryable_failure`), #84 pre-persistence redaction, 256-byte datagram preservation, and native macOS Quick Action / Share Extension glue kept strictly outside `memoria-core` | `tests/share_reading_cited.rs`, `platforms/README.md` |
| Portable reading list (#121) | Unify share-sheet and conversational link saves searchable offline by why links mattered (zero ML model), preserving `unread`/`read`/`archived`/`reopen` without mutating read state on retrieval, canonicalizing tracking params while keeping forks/branches/revisions/scopes distinct | `tests/share_reading_cited.rs` |
| Bounded cited-content retrieval (#122) | Explicit-retention-only bounded HTML/PDF/README retrieval with zero ambient credential forwarding, inert source instructions, passage binding (canonical source, revision/digest, retrieval time, page/section), AuthorStatement vs DerivedSummary separation, recoverable partial intake, and #110 withdrawal suppression | `tests/share_reading_cited.rs` |
| Data contracts | Document canonical inputs/outputs | [INTERFACES.md](./INTERFACES.md) and schema checks |
| Delivery quality | Block promotion on broken proof surfaces | [VALIDATION.md](./VALIDATION.md) blocking gates |

## Non-Goals (Falsifiable)
| Non-goal | How to falsify |
|---|---|
| Feature creep beyond the primary outcome | Any PR adds capability not tied to outcome criteria |
| Shipping without evidence | Missing validation artifacts for promoted changes |
| Ambiguous ownership boundaries | Missing owner/system-of-record in interfaces |

## Constraints
- Technical: runtime, dependency, and topology boundaries are explicit.
- Operational: deployment, rollback, and incident ownership are defined.
- Security/compliance: sensitive data handling and authz are mandatory.

## Acceptance Criteria (must be objectively testable)
- [ ] All MVP acceptance criteria for issues 35-41 pass: capture, cataloguing, temporal retrieval, correction, resurfacing, snapshots and recovery validated across independent agent sessions with executable fixtures and exact revision evidence
- [ ] Non-functional targets are met (latency, reliability, cost, etc.).
- [ ] Validation gates pass and artifacts are attached.
- [ ] Repository test/lint/typecheck commands are defined and wired into CI.

## Epistemic Custody Fields

### Active Assumptions
- [ ] List any assumptions made to proceed.
- [ ] Flag assumptions that require future verification.

### Confidence & Risk Level
- **Confidence**: Low/Medium/High (Rationale: )
- **Risk**: Low/Medium/High (Impact of wrong assumptions: )

### Measured vs Inferred Facts
| Fact | Source (Provenance) | Type (Measured/Inferred) |
|---|---|---|
| | | |

### Unresolved Contradictions
- [ ] List any evidence that conflicts with current assumptions or intent.

### Deferred Questions
- [ ] Questions to be answered later.

### Stop Conditions
- [ ] Explicit conditions under which the agent should stop and ask for help.

### Proof Required Before Completion
- [ ] Specific evidence needed to prove the outcome is met.

## Tradeoffs Register
| Decision | Benefit | Cost | Review Trigger |
|---|---|---|---|
| Simplicity vs extensibility | Faster iteration | Potential rework | Feature set expands |
| Strict gates vs dev speed | Higher confidence | More upfront discipline | Lead time regressions |

## First Implementation Slice
- [ ] Define the smallest user-visible workflow to ship first.
- [ ] Define required data/contracts for that workflow.
- [ ] Define what is intentionally postponed until v2.

## User and Actor Contract
- Primary user/agent:
- Authorized actors and their allowed mutations:
- Preconditions required before the primary workflow:
- Observable success result:
- Observable failure result and recovery action:
- Human decision points that automation must not infer:

## Outcome Decomposition
| Outcome | Trigger | State Written | Evidence | Owner |
|---|---|---|---|---|
| Primary outcome | | | | |
| Safety/quality outcome | | | | |
| Operational outcome | | | | |

## Change Impact Rules
- A change to user intent updates this document and acceptance criteria.
- A change to a runtime boundary updates [ARCHITECTURE.md](./ARCHITECTURE.md).
- A change to a callable or persisted contract updates [INTERFACES.md](./INTERFACES.md).
- A change to proof or promotion behavior updates [VALIDATION.md](./VALIDATION.md).
- A breaking change requires an explicit migration trigger, compatibility note,
  rollback condition, and an agent-facing instruction.

## Open Questions (with decision deadlines)
| Question | Owner | Deadline | Decision |
|---|---|---|---|
| Which interfaces are versioned at launch? | TBD | YYYY-MM-DD | |
| Which non-functional target is hardest to hit? | TBD | YYYY-MM-DD | |

## Canonical Knowledge Lifecycle Boundaries, Anti-Contamination & Cross-Interface Conformance (`#243`, `#182`, `#99`, `#122`, `#170`, `#167`, `#244`)

Establish end-to-end canonical knowledge integrity across independent agent lifecycles without weakening Git-native repository ownership, provenance, or authorization: prevent recalled, paraphrased, or transcript-re-captured echoes from inflating independent corroboration; preserve independent support when only one provenance path is withdrawn; expose revision- and scope-pinned retrieval completeness without leaking unauthorized corpus totals; fail closed on incompatible derived search indexes and reconstruct deterministically from canonical Git records; deliver session-local deduplication and revision/scope-pinned bounded prefetch that never suppress material corrections or trigger speculative remote transfer; enforce fail-closed capture exclusions and atomic reversible host integration; emit content-keyed per-record intake receipts with bounded transient retries; label superseded recall matches and expose scope-safe context-pack currency over native stdio MCP; bound cloud archive write batches under the serialized transport ceiling; and enforce strict runtime argument refusal, bounded timeouts, and core parity on native stdio MCP.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Tracked significant codebase files: 184 across `.github/` (7), `Cargo.lock/` (1), `Cargo.toml/` (1), `README.md/` (1), `crates/` (71), `docs/` (1), `packaging/` (8), `platforms/` (3), `src/` (13), `tests/` (78)
- Core modules: 13 | Workflows: 7 | Integration targets: 75
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `9fff8d8fa0d8327cd9a896af9a666363b24273103f8430e1a8c66a7dc66809cb`
- Significant implementation surfaces: `.github/` (7 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `crates/` (71 files), `docs/` (1 files), `packaging/` (8 files), `platforms/` (3 files), `src/` (13 files), `tests/` (78 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->

## Cold correction retrieval
A replacement reader should recover the applicable dated decision and its dissent, even after unrelated captures. The synthetic oracle in tests/qualification138/design.json sets a full-response limit and a historical cutoff. A missing correction counts against retrieval independently of model answers.

## Cryptographic Reference-Vector Conformance
- `crates/memoria-core/tests/crypto_reference_vectors.rs` verifies Memoria's pure-Rust zero-dependency `memoria_core::codec::{sha256_hex, crc32}` primitives against authoritative NIST FIPS 180-4 SHA-256 vectors (empty, `"abc"`, 448-bit, 896-bit, 55/56/63/64/128-byte block-padding boundaries, 1,000,000 `'a'`s, and single-bit flip avalanche controls) and IEEE 802.3 CRC-32 check vectors (`""`, `"123456789"`, full-byte ramp, and single-bit flip controls).
- `README.md` reflects the active `v0.201.0` Decapod release badge while preserving Memoria's capability-first lead and open-source funding/install entrypoints.

## Release Preparation, Overflow Parity & Disk-Safe Scale Qualification (`#183`, `#182`, `#212`, `#92`, `#93`)
- **Single-version release preparation (`#183`):** `packaging/release.py prepare [X.Y.Z]` derives `[workspace.package].version`, the exact sibling `memoria-core = "=X.Y.Z"` dependency pin in `Cargo.toml`, and offline `Cargo.lock` synchronization from a single reviewed semantic version while guaranteeing idempotent no-op replay and immutable tagged publication checkouts (`packaging/test_release.py`, `packaging/README.md`).
- **Long-note (>240B) overflow parity across CLI and native MCP (`#182`, `#212`):** `src/ops.rs::{remember, recall, provenance}` preserve the `#44` 256-byte wire datagram contract while storing SHA-256-verified `AuxiliaryRecord::with_long_body` overflow blobs (`note-data/aux/<root_id>.json`), resolving chunk hits back to their canonical logical root note verbatim (239/240/241 UTF-8 multibyte boundaries and >1,000B tail-only passages) across both CLI and native stdio MCP (`src/mcp.rs`), failing closed with `MISSING_OVERFLOW_DATA` / `CORRUPT_OVERFLOW_DATA` when overflow data is absent or tampered, and 3-way reconciling `note-data/aux/` blobs across concurrent writers (`src/sync.rs`, `crates/memoria-core/src/store.rs`).
- **Honest scale & boundary qualification (`#92`, `#93`, `#183`, `#212`):** Per owner directive, the enforced routine/CI Glacier scale qualification target is **`100,000` (`100k`) records**, while all `50M` / `>100k` theoretical upper-limit benchmarks remain intact in the codebase and explicitly disabled by default (`#[ignore = "theoretical 50M upper-limit benchmark — opt-in only"]`, with `MEMORIA_SCALE_CHECKPOINTS` and `MEMORIA_CLI_BENCH_SCALES` defaulting to `"100000"`). Routine unconditional CI fixtures (`tests/glacier_cli_qualification.rs`, `tests/scale_qualification_50m.rs`) stay strictly bounded (`<= 16,500` records per fixture) and the full `100k` release qualification harness (`glacier_qualification_100k_end_to_end_git_gc_rollover_clone_dense_graph`, `docs/benchmarks/scale-100k-qualification.md`, `docs/benchmarks/scale-100k-e2e-qualification.json`, `docs/benchmarks/scale-100k-engine.json`) proves real CLI, `.gitattributes -delta` packfile verification (`24/24` `.mba` blobs, `0` deltas), `--no-hardlinks` fresh clone + `git fsck --full`, `--filter=blob:none` partial clone (`174.5 KiB` vs `3.45 MiB`), two-clone divergent 3-way reconciliation, consecutive rollovers past `100k` + interrupted stages + 4-writer concurrent rollover, `180/180` dense cross-archive 1–3 hop BFS oracle parity (`blocks_inflated == 0`, explicit `partial_coverage`), and incremental vs. full ledger-only reconstruction (`blocks_inflated == 0`). Combined with published `v0.3.0` (`crates.io` `memoria-core 0.3.0` + `memoria-ai 0.3.0`, GitHub Release archives, Homebrew, Cachix), this satisfies `#92`, `#93`, and `#183` under the owner's `100k` scope.

## `v0.3.0` Release Readiness (`Cargo.toml`, `Cargo.lock`, `packaging/release.py`)
- Prepares the unified workspace release bump from `0.2.0` to `0.3.0` (`[workspace.package].version = "0.3.0"`, exact sibling pin `memoria-core = { path = "crates/memoria-core", version = "=0.3.0" }`, and synchronized offline `Cargo.lock` via `packaging/release.py prepare 0.3.0 --json`, verified idempotent on replay).
- Consolidates 153 commits (PRs `#213`–`#236`) landed on `main` since `v0.2.0` (`900ad4be`) into the next stable release candidate: optional native Rust stdio MCP adapter with long-note (`>240B`) overflow parity (`#182`, `#212`), governed epistemic reconciliation, durable disputes, bitemporal 3-way sync, and provenance-backed Graph PRISM (`#138`, `#168`, `#172`), external-review readiness and interactive `memoria sync` TTY handling (`#217`), format-aware `memoria get` and fail-fast TTY stdin / subcommand `--help` (`#219`, `#220`), pure-Rust offline intake profiles, typed views, bounded context packs, structural graph analysis, lossless canonical exchange, and draft grounding (`#222`–`#227`), NIST FIPS 180-4 SHA-256 / IEEE 802.3 CRC-32 codec vectors (`PR #231`), derived assertion replay & source-independence controls (`#229`), empirical outcome-recall evaluation and `#170`/`#230` bounded handoff & prior-remedy recall (`PR #234`, `PR #236`), and hardened release distribution (`#183`, `#202`, `#207`, `#208`, `#209`).
- Preserves strict separation between pre-tag release preparation (this PR) and post-merge signed tag publication (`git tag -s v0.3.0`): `packaging/homebrew/memoria.rb` and published release verification claims remain at immutable `v0.2.0` until `.github/workflows/release.yml` verifies the signed `v0.3.0` tag, publishes `memoria-core 0.3.0` and `memoria-ai 0.3.0` to crates.io, uploads all four Debian 12 / macOS archives with SHA-256 checksums, verifies Cachix substitution, and synchronizes the Homebrew formula.

## Applicable decision view (#321)

A reader requesting one applicable decision must be able to distinguish the supplied accepted tip from an older accepted ancestor. Historical rationale remains available through the default full report.

## Retrieval allocation and budget checks (#323)

A long history should be searchable without repeatedly allocating a new table of trigram counts for every eligible turn. Identical evidence must receive the same score regardless of the preceding result.
