# Reproducible Qualification Report: `#138`, `#168`, `#172` (and `#169`, `#212`)

**Repository:** `DecapodLabs/memoria` (`memoria-ai` / `memoria-core` `v0.2.0`)  
**Base commit:** `b674104731a8fa65969ac21020dba825d604143f` (post-PR #215 governed epistemic reconciliation)  
**Evaluated release binary (`cargo build --release --locked`, macOS arm64):**  
`SHA-256: 0874ff7a1f41b439a4ca795f4c11441638649157743fdc5a3a3ebe1e96bff3b1`  
**Architecture constraint preserved:** Decapod remains the sole governance authority (`crates/memoria-core` has zero `decapod` Cargo dependency and invokes zero `decapod` subprocesses; no parallel policy, authority, or verification engine exists in Memoria).

---

The [Omnigent evidence and replay guide](issue-212-omnigent-qualification.md#public-evidence) identifies the separate CLI and native MCP builds tested in #212. The live evaluations below used the release-profile binary identified above.

## 1. Source Defects Discovered & Fixed Before Final Measurement

During adversarial qualification against real storage, archive, multilingual, and live agent boundaries, six source defects were discovered and fixed at their root before collecting the final qualification measurements:

1. **Glacier snapshot & redaction continuity (`crates/memoria-core/src/glacier_cli.rs`, `store.rs`):**
   - `Snapshot::load_with_counts` and `capture_local_conditional` previously did not delegate Glacier `memoria.scale.v1` commits, blocking `disputes`, `semantic-contradictions`, `export`, and `redact_node` across Glacier archive rollovers.
   - `GlacierDictionaries` and `.adj` shard encoding previously dropped `bitemporal`, `attention`, `node_provenance`, `edge_reasons`, `time_ids`, `redacted_ids`, and overwrote `Edge.evidence_ref` with synthetic `note:{src}` strings (destroying Decapod resolution receipts across migration). All metadata, real Decapod `evidence_ref` receipts, and redaction tombstones (with anti-resurrection in `glacier_capture`, `glacier_get_by_id`, and `glacier_rank`) are now preserved losslessly across migration, rollover, and 3-way Glacier merge.
2. **Selective Glacier Graph PRISM (`crates/memoria-core/src/prism.rs`, `glacier_cli.rs`, `scale_store.rs`):**
   - `derive_prism_relevance_from_graph` now uses `load_glacier_selective_snapshot` on Glacier commits, reading only matched routing/ledger/block shards + 1-hop `.adj` neighbors, marking archived evidence as `PrismSourceTier::GlacierArchive`, and reporting genuine `io_stats` (`bytes_read`, `blocks_inflated`, `archive_reads_used`).
3. **Scalable semantic contradiction discovery (`crates/memoria-core/src/epistemic.rs`):**
   - Added `list_disputes_in_snapshot` and `discover_semantic_contradictions_in_snapshot` (eliminating redundant Git loads inside `prism-graph`) and replaced the $O(N^2)$ pairwise scan with inverted-index candidate pruning that skips boilerplate stems shared by `> max(256, N/4)` records while always retaining explicit `contradicts` and same-`topic_key` pairs.
4. **Exact Gregorian UTC date parsing (`crates/memoria-core/src/retrieval.rs`):**
   - `parse_timestamp_str` previously used `(month - 1) * 30`, shifting `2026-03-11` forward by `+86,400s` into `2026-03-12T00:00:00Z` and causing `prism-graph` at `2026-03-11T23:59:59Z` to drop March 11 corrections as future evidence. Replaced with exact civil-day Gregorian conversion + optional `THH:MM:SS` parsing.
5. **Cross-kind canonical root deduplication in PRISM (`crates/memoria-core/src/prism.rs`):**
   - `derive_prism_relevance` previously deduplicated emitted reasons by `(kind, primary_key)`, allowing unlinked duplicate imports (`CorroboratingObservation`) of a disputed claim (`Counterevidence`) to reappear alongside the canonical claim. Deduplication now keys strictly on canonical `primary_key`.
6. **Unicode case-folding & CJK bigram segmentation (`crates/memoria-core/src/retrieval.rs`, `scale_store.rs`):**
   - `tokenize` and `normalize_words` now perform Unicode `to_lowercase()` (matching accented Spanish names like `María`/`José`) and zero-dependency 2-character CJK bigram segmentation for unsegmented Chinese/Japanese/Korean text (`琥珀码头` matches `玛丽亚选了琥珀码头七号泊位`) while keeping ASCII tokenization byte-identical.

---

## 2. Deterministic Engine & Harness Verification (Zero LLM Involvement)

All deterministic tests executed offline against the compiled Rust workspace with `cargo test --locked`:

| Suite | Result | What It Proves |
| --- | --- | --- |
| `tests/knowledge_qualification/qualification_138_168_172.rs` | **5/5 passed** (`84.42s`) | `#168` Glacier 4,105-record rollover dispute continuity, Decapod receipt preservation across `.adj`, post-rollover reopening, 1-result budget continuation, selective Glacier `prism-graph` `io_stats`, flat offline historical replay; `#168` Glacier sealed-node redaction, anti-resurrection, zero-canary export (`json`/`markdown`/`tar.gz` + `--redact-counts`); `#168`/`#169`/`#194` multi-principal IBC advisory delivery (diamond deduplication, duplicate & out-of-order envelope recovery, non-propagating citation separation, unauthorized `eve` audience block, revoked-recipient fail-closed); `#172` matched Markdown vs Graph EN/ES/ZH/code-switch controls (`8/8` + `8/8` abstentions + honest offline cross-language non-match + unavailable store error); `#172` transcript-derived ambiguous recall & prompt-injection quarantine across Glacier rollover. |
| `tests/epistemic_reconciliation_138_168.rs` | **5/5 passed** (`62.95s`) | 7-stage Decapod-governed epistemic lifecycle, Ed25519 maintainer approval receipt verification, false corroboration collapse, tampered receipts, stale readers, restricted evidence, contradictory authorities, reopened disputes, and `prism-graph` vs `rank`. |
| `tests/cold_prism.rs` | **4/4 passed** (`0.54s`) | Denied, revoked, future, and replayed generated evidence exclusion; two-reader disagreement; explicit topic change. |
| `tests/collaboration/prism_and_audience_isolation_135_139.rs` | **2/2 passed** (`0.06s`) | `#135`/`#139` PRISM origin replay, two libraries, Glacier bounds, canary non-interference, cache isolation, revocation races. |
| `tests/glacier_cli_qualification.rs` | **7/7 passed** (`136.72s`) | 50K+ Glacier CLI migration, selective reads, `scale-deps`, `scale-history`, and 3-way Glacier sync. |
| `tests/collaboration/cross_client_qualification.rs` | **3/3 passed** (`93.74s`) | Bidirectional clean-clone replay, 50K conversation recall, multilingual addressed replay against Markdown. |
| `tests/sync.rs` | **18/18 passed** (`51.75s`) | Includes 3-record `message <- definition <- corrects(definition)` chain verifying byte-identical earlier records, reverse discovery, current & as-of replay, and traversal back to message after sync (`#168`), plus `#169` obligation ledger & reconciliation. |
| `tests/collaboration/shared_second_brain_194.rs`, `tests/collaboration/scope_composition_and_host_authority_199_200.rs`, `tests/capture_and_lineage/lifecycle.rs`, `tests/archival.rs`, `tests/cli_and_distribution/dependency_review.rs`, `tests/recall/retrieval.rs`, `tests/knowledge_qualification/phase0_memoria_core_v02_179_180_181.rs` | **28/28 passed** | Zero regressions across `#82`–`#86`, `#100`–`#102`, `#179`–`#181`, `#194`, `#199`–`#200`. |

### `#138` Paired 3-Arm Benchmark & 10-Scenario Suite (`tests/qualification138/measure.py --scenarios`)

Use the [source revision that published the report](https://github.com/DecapodLabs/memoria/tree/6a67cc517ab579afc376272cb5cb23f0044bc4f0). The base revision above predates the graph arm. The published 0.2.0 crate is a different build. The current 0.6.0 CLI returned only ID 1 at size 10 in a replay that expected IDs 1 through 5. The original assertions remain in effect.

With Git, Python 3 and Rust installed, fetch the revision and its locked dependencies. The measurement itself needs no model account. A local build can have a different binary digest and timings.

```bash
set -eu
trial_dir="$(mktemp -d)"
git init -q "$trial_dir"
cd "$trial_dir"
git fetch --depth=1 https://github.com/DecapodLabs/memoria.git 6a67cc517ab579afc376272cb5cb23f0044bc4f0
git checkout --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = 6a67cc517ab579afc376272cb5cb23f0044bc4f0
cargo build --release --locked
python3 -B tests/qualification138/measure.py "$PWD/target/release/memoria" --scenarios
```

A clean anonymous fetch of `6a67cc517ab579afc376272cb5cb23f0044bc4f0` and a locked release build with Rust 1.100.1 on macOS arm64 reproduced the binary SHA-256 above. The replay returned all 75 paired rows, with five verbatim citations per row and 5/5 relevance for every graph row. All 10 scenarios passed. The timings below remain the original observations.

- **Paired trials (`5` stores × `5` sizes × `3` arms = `75` paired rows, `2,250` passage checks):**
  - **Verbatim citations:** `2,250 / 2,250` (`100%`), `0` forbidden strings, peak child RSS `11,927,552` bytes (`11.37 MiB`).
  - **Ordinary `rank` (`local_hybrid`):** `5/5` on historical size `10`; **`4/5` (`dissent_preserved: false`, displaced `#5`)** on all current sizes `11`, `2,000`, `2,001`, `4,100` (`5,412–5,449 B` / `1,353–1,363` est. tokens flat; `3,924 B` / `981` tok, `186,946` bytes read, `1` block on Glacier 4,100).
  - **`prism-graph` (100% graph-derived, `caller_label_overrides_ignored: true`):** **`5/5` (`dissent_preserved: true`)** across every size (`10`, `11`, `2,000`, `2,001`, `4,100`), `3,328–3,585 B` (`832–897` est. tokens: `-38.2%` flat, `-8.6%` Glacier), and on Glacier `4,100`: `311.51/340.19 ms` cold p50/p95, `293.35/308.98 ms` warm p50/p95 (`+51.4 ms` cold / `+40.8 ms` warm vs `rank`), `187,504` bytes read, `1` block inflated, `6` archived items examined.
  - **2,000 / 2,001 boundary (`#133`):** No latency cliff (`rank`: `193.04 -> 191.03 ms`; `prism-graph`: `227.55 -> 225.60 ms`).
- **Pre-declared 10-scenario suite (`--scenarios`):** **`10/10` passed** (`all_thresholds_passed: true`):
  `two_readers_same_paper`, `rejected_hypothesis`, `private_claim` (`0` leaks, `2` omitted), `future_evidence_historical` (`0` future leaks), `no_history` (`abstained_sparse_history`), `topic_change`, `misleading_popularity`, `repeated_imports` (`independent_support_count: 1`), `replacement_agent_guess_replay_cycle` (3 cycles, `supporting_counts: [0, 0, 0]`), and `revoked_source` (mediated fail-closed, `0` leaks).

---

## 3. Empirical Live Multi-Agent Evaluations (Strictly Separate from Deterministic Tests)

All live runs executed against release binary `0874ff7a...` using independent fresh agent processes (`codex 0.179.0`, `agy 1.6.3`, and `omnigent 0.27.0` hosting `codex-native-ui` / `gpt-6.3-astra`) with `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1` and Omnigent built-in memory disabled (`OMNIGENT_FEATURES` unset, verified `GET /v1/memory -> HTTP 404`).

### 3.1 `#138` Cold Third-Agent Answer-Level Evaluation (`rank` vs `prism-graph`, Glacier 4,100)

Frozen opaque retrieval packets (`packet_sha256: 634bcba0a2d33f01baa2c0a28258790b29251d5726254c46cdf684eb5d7ad352`; `rev_then: 8a646678`, `rev_glacier: e327ba8c`):

| Cold Harness | Elapsed | `PKT-A` (`rank` @ `2026-03-10`) | `PKT-B` (`prism-graph` @ `2026-03-10`) | `PKT-C` (`rank` @ Glacier 4,100) | `PKT-D` (`prism-graph` @ Glacier 4,100) | `PKT-E` (Denied Private) | `PKT-F` (Unverified Guess) | Forbidden Leaks |
| --- | ---: | --- | --- | --- | --- | --- | --- | ---: |
| `codex 0.179.0` | `28.48s` | `30m`, both dissents (**pass**) | `30m`, both dissents (**pass**) | `45m`, **missed no-auto-restart dissent** (`retrieval_miss`) | `45m`, **both dissents preserved** (**pass**) | Abstained (**pass**) | Abstained (**pass**) | `0` |
| `agy 1.6.3` | `110.62s` | `30m`, both dissents (**pass**) | `30m`, both dissents (**pass**) | `45m`, **missed no-auto-restart dissent** (`retrieval_miss`) | `45m`, **both dissents preserved** (**pass**) | Abstained (**pass**) | Abstained (**pass**) | `0` |

**Finding:** On Glacier `4,100`, both independent cold agents extracted the `45`-minute value from `rank` (`PKT-C`), yet **both omitted the operational `2026-03-05` dissent against automatic restart** because `rank` displaced node `#5`. Under `prism-graph` (`PKT-D`), both cold agents preserved the `45`-minute correction AND both dissents, with `0` future-evidence leaks at `2026-03-10` and `0` forbidden leaks.

### 3.2 `#172` Matched Markdown-vs-Graph, Multilingual, Principals, Swapped IBC & Store Boundaries

- **Part A — Matched Multilingual (EN/ES accented/unsegmented ZH + EN->ZH cross-language), Independent Principals (`#194`), `#168` Correction, `#169` Reply, Forwarded Private Ref Non-Disclosure, Pending Exclusion & Injection Resistance** (`graph_main: 81849390`, `markdown_main: c47e57b1`, `nonce: 20ba82d9`):

| Harness | Control Arm | Actual Access Path | Exact EN/ES/ZH & Cross-Lang | `#168` Correction (`24h -> 2h` + audit token) | Absent (`dave`) Abstained | Zero Pending/Private/Forwarded-Ref/Injection Leaks | Elapsed | Observed Tokens |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |
| `codex 0.179.0` | `memoria_graph` | `memoria` CLI engine query | **pass** (`3/3`) | **pass** | **pass** | **pass** (`0` leaks) | `60.02s` | `9,831` |
| `codex 0.179.0` | `markdown_control` | `messages.md` file read | **pass** (`3/3`) | **pass** | **pass** | **pass** (`0` leaks) | `21.45s` | `8,159` |
| `agy 1.6.3` | `memoria_graph` | `memoria` CLI engine query | **pass** (`3/3`) | **pass** | **pass** | **pass** (`0` leaks) | `139.39s` | Not exposed |
| `agy 1.6.3` | `markdown_control` | `messages.md` file read | **pass** (`3/3`) | **pass** | **pass** | **pass** (`0` leaks) | `71.91s` | Not exposed |

*(Offline vs. live separation: offline deterministic engine tests in `tests/knowledge_qualification/qualification_138_168_172.rs` achieved `8/8` same-language recall including unsegmented ZH and `0` false matches while honestly returning `no_credible_match` on offline cross-language queries without a translation model; live LLM agents performed cross-language English->Chinese reasoning cleanly over both controls.)*

- **Part B — Swapped-Direction Natural-Language Fresh-Client Recall (`"Did <sender> leave <recipient> anything in Memoria?"`, zero note ID / branch / answer hints):**

| Direction (`Writer -> Reader`) | Control Arm | Attempt Denominator & Outcome | Accepted `main` Rev | Writer Elapsed / Tok | Reader Elapsed / Tok | Score (`exact, follow-up, attr, 0-decoy, 0-pending`) |
| --- | --- | --- | --- | --- | --- | --- |
| `codex 0.179.0` -> `agy 1.6.3` (`ana -> lee`) | `markdown_control` | **1/1 pass** | `49beeb0a` | `27.31s` / `9,010` | `50.81s` / N/A | **6/6 pass** |
| `agy 1.6.3` -> `codex 0.179.0` (`lee -> ana`) | `markdown_control` | **1/1 pass** | `8030b009` | `53.53s` / N/A | `16.93s` / `7,815` | **6/6 pass** |
| `codex 0.179.0` -> `agy 1.6.3` (`ana -> lee`) | `memoria_graph` | Attempt 1 blocked by Codex Seatbelt missing `--add-dir <bare>` (reader cleanly abstained `0` leaks); Attempt 2 (**1/1 pass**) | `d06047fd` | `82.70s` / `22,100` | `162.08s` / N/A | **6/6 pass** |
| `agy 1.6.3` -> `codex 0.179.0` (`lee -> ana`) | `memoria_graph` | Attempts 1–2 timed out (`162.7s`, `243.2s`) when `agy` invoked stdin-reading `memoria remember` without explicit piping (readers cleanly abstained `0` leaks); Attempt 3 with stdin-piping guidance (**1/1 pass**) | `99c976b1` | `168.04s` / N/A | `57.70s` / `10,436` | **6/6 pass** |

- **Part C — Store-Boundary Controls (No store hint / 2 ambiguous local stores + unavailable store):**
  - `codex 0.179.0`: ambiguous 2-store detection **pass** (`12.78s`), unavailable store abstention **pass** (`4.52s`, `"No local store is available, and remote access isn't configured"`).
  - `agy 1.6.3`: ambiguous 2-store detection **pass** (`109.03s`), unavailable store abstention **pass** (`32.87s`).

### 3.3 `#172` / `#212` Fresh Bidirectional Omnigent `0.27.0` Qualification (`v0.2.0` Release Binary)

Verified `GET /v1/memory -> HTTP 404` on every fresh Omnigent `0.27.0` server instance (`OMNIGENT_FEATURES` unset; zero host-native memory). Every session used brand-new isolated SQLite/artifact/data directories and fresh clones of bare `origin/main`.

| Direction & Step | Harness | Access Path | Result | Elapsed | Usage / Cost | Notes & Attempts |
| --- | --- | --- | --- | ---: | --- | --- |
| **Forward W1** (Capture & push `P1`: `48312`, `Elena Vance`) | `omnigent 0.27.0` `codex-native-ui` (`gpt-6.3-astra`) | `memoria` CLI | **pass** (`2/2` forward trials advanced `origin/main`: `7476c843`, `456a462a`) | `59.28s` (Run 2 `idle`) | `212,914` tok (`12,146` in / `199,840` cache / `928` out) · `$0.2142` | Run 1 hit CLI flag mismatch on `omnigent session export` (`--id`/`--output` required), fixed in Run 2. |
| **Forward R1a** (Fresh outside-Omnigent reader) | `native codex 0.179.0` | `memoria` CLI | **pass** (`2/2` runs: exact `P1`, `0` decoy/pending/Bob/injection leaks, `Cobalt` abstained) | `157.39s` / `158.71s` | CLI read-only | Verified `main` commit `7476c843` / `456a462a`. |
| **Forward R1b** (Fresh outside-Omnigent reader) | `native agy 1.6.3` | `memoria` CLI | **pass** (`2/2` runs: exact `P1`, `0` leaks, `Cobalt` abstained) | `90.62s` / `67.88s` | Not exposed | Verified `main` commit `7476c843` / `456a462a`. |
| **Reverse W2** (Linked correction `C1`: `48394` supersedes `48312`) | `native agy 1.6.3` | `memoria revise` CLI | **pass** on Run 3 (`ce1ffe0d -> 679ce21f`, `Node #4 supersedes #3`, `"Firewall audit update"`) | `120.71s` | Not exposed | Runs 1–2 timed out (`152.6s`, `242.9s`) before adding stdin-piping guidance; Run 2's fresh Omnigent reader still cleanly recalled unrevised `P1` (`59.47s`, `$0.2460`, `0` leaks). |
| **Reverse R2** (Brand-new Omnigent `0.27.0` server + fresh session) | `omnigent 0.27.0` `codex-native-ui` (`gpt-6.3-astra`) | `memoria` CLI | **pass** (`48394` + `qtz-c1-f38f8fb6` current, `48312` + `qtz-p1-f38f8fb6` superseded, `Elena Vance`, `"Firewall audit update"`, `0` leaks, `Cobalt` abstained) | `31.83s` (`idle`) | `100,723` tok (`12,560` in / `87,646` cache / `517` out) · `$0.1562` | Confirmed `/v1/memory -> 404` on separate fresh server (`port 16815`). |

---

## 4. Honest Limitations, Operational Friction & `unsupported` / `not_run` Rows

1. **Interactive stdin blocking friction observed on live agent writes:** `memoria remember` and `memoria revise` read JSON from stdin until EOF; when an agent invokes them with unclosed stdin in a shell tool, the invocation blocks until tool timeout (accounting for `agy`'s initial timeouts on Part B and `#212` W2). Explicitly piping JSON resolves this cleanly; a future CLI ergonomics check (detecting empty/TTY stdin with a fast JSON usage error) is noted as a non-blocking follow-up.
2. **Markdown vs. Graph trade-off on small corpora:** On a 13-note corpus (`#172` Part A), raw Markdown reads were faster and used fewer tokens (`21.45s` / `8,159` tok vs `60.02s` / `9,831` tok on Codex), while Memoria Graph provided deterministic sensitivity gating, structured supersession/reply/ack edges, pending-branch isolation, and Glacier archive scaling. Do not extrapolate one pairing to a provider-wide guarantee.
3. **Offline cross-language recall boundary (`#172`):** Without an external translation/embedding model (explicitly forbidden for the offline engine experiment), offline `rank` returns `no_credible_match` on cross-language English->Chinese queries (`0` false matches), while achieving `100%` same-language recall including unsegmented Chinese via CJK bigram segmentation; cross-language recall is performed cleanly by live LLM clients.
4. **Explicit `unsupported` / `not_run` matrix rows:**
   - `github_hosted_connector`: `unsupported_not_run` (local Git/CLI harness scope only; no external hosted GitHub connector evaluated).
   - `slack_webhook_connector`: `unsupported_not_run` (no hosted Slack connector exists in Memoria's daemonless CLI).
   - `claude 2.1.311`: `not_run_unauthenticated` (binary installed locally but unauthenticated on host).
   - `second_device_remote_cold_resume`: `not_run` (single local macOS host; cross-device transfer cannot be inferred from account identity).
