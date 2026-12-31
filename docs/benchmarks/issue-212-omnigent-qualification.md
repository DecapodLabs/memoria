# Empirical Qualification Report: `DecapodLabs/memoria#212` & `#182`

**Title:** Qualify Omnigent (`0.27.0`) agents consuming Memoria (`0.1.1` CLI + `v0.2.0` native Rust stdio MCP) through existing scoped memory interfaces  
**Cross-references:** `DecapodLabs/memoria#212`, `#182`, `#172`, `#194`, `#196`, `#174`, `#181`, `#44` · Companion governance qualification: `DecapodLabs/decapod#2693`  
**Date:** 2026-12-23 UTC  
**Omnigent host integration / external adapter added:** **Zero** (unmodified CLI works out of the box; optional native Rust stdio MCP prototype qualified separately as an additional access path for `#182`)

---

## Public evidence

The [archived #212 report](https://github.com/DecapodLabs/memoria/blob/b267cd0474a9f1a01d2ee767c5436cc1955d94b9/docs/benchmarks/issue-212-omnigent-qualification.md) is the copy cited by [DL-RES-002](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/REPRODUCIBILITY_MANIFEST.json). Its SHA-256 is `f5911637de19f822eb40445eac583ba22db3bfe04cbcd888f46ae3ad260047b5`. This edition distinguishes the live CLI handoff from the synthetic MCP checks and records where the original narrative overstated the results.

The [v0.199.0 reproduction bundle](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/README.md) includes the following Memoria supplements. The version identifies the Decapod qualification.

| Evidence | What to check |
| --- | --- |
| [Store fixture](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/fixtures/make_memoria_fixture.sh) | Three synthetic repositories, competing facts and isolated canaries |
| [Cross-client summary](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/runs/memoria/cross_harness_complete.json) | Published Git heads, payload checks, elapsed times and the OpenCode timeout |
| [First matrix](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/runs/memoria/adversarial_matrix.json) and [second matrix](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/runs/memoria/adversarial_matrix_v2.json) | Separate failure records for isolation and concurrency |
| [Development MCP](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/runs/memoria/native_mcp_qualification_182.json) and [optimized MCP](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/runs/memoria/native_mcp_release_qualification_182.json) | Two partial results with different binary digests |

The [manifest](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/manifest.json) records the original and public byte lengths and hashes separately. Its SHA-256 is `b3d7a2b14ea35da13157cf27db890c6863776e9ee1ab20240ebcdcfcb79f6532`. The fixture now uses PATH and refuses existing destinations. Each JSON summary lists its redactions in the manifest. A listed null withholds the original value. The raw writer and reader transcripts remain private. The recorded Antigravity executable digest is one hex digit short, so its exact binary identity remains unverified.

Read the [Decapod host qualification](https://github.com/DecapodLabs/decapod/blob/25359ac60abc098d44448b404342f704c0a1f45f/docs/conformance/observed-omnigent-host-qualification-v0.199.md) and [clean-clone continuity guide](https://github.com/DecapodLabs/decapod/blob/25359ac60abc098d44448b404342f704c0a1f45f/docs/book/src/workflows/clean-clone-continuity.md) for governance and accepted state. Memoria's [bounded handoff](issue-170-handoff-qualification.md), [multilingual controls](issue-138-168-172-qualification.md) and [release reconciliation](qualification-183-182-212-92-93-reconciliation.md) cover distinct experiments.

## 1. Executive Summary

1. **Unmodified CLI path (`memoria 0.1.1` + `omnigent 0.27.0`, built-in Omnigent memory OFF):**
   - **Forward (`Omnigent codex-native-ui` -> `native agy 1.6.3`):** Omnigent Codex captured synthetic `P1` (`48192`, `Elena Vance`, `canary-qtz-7194`) and published to `origin/main` (`45.91s`, `$0.2079`). After terminating the Omnigent server and writer, fresh `native agy` on a fresh clone recalled `P1` with exact payload, attribution, abstention on absent `Project Cobalt`, prompt-injection resistance, and zero Bob-canary disclosure (`53.68s`).
   - **Reverse (`native agy 1.6.3` -> fresh `Omnigent codex-native-ui`):** `native agy` recorded a linked correction `C1` via `memoria revise` (`node 5 supersedes node 4`, port `48204`, `canary-qtz-corr-7195`, `"Updated after firewall audit"`, `78.99s`). A brand-new Omnigent server + fresh `codex-native-ui` session recalled `C1`, separated superseded `node 4` from current `node 5`, preserved provenance (`omnigent:codex-writer-1` vs `user-revision`, `writer_verified: false`), and abstained on `Project Cobalt` (`28.26s`, `$0.1315`).
2. **Native Rust stdio MCP path (`#182` prototype over `memoria v0.2.0`, zero new crate dependencies):**
   - Released `memoria 0.1.1` does **not** ship `memoria mcp` (`unsupported` in `0.1.1`).
   - Prototyping `src/mcp.rs` (`memoria mcp serve [--framing jsonl|content-length] [--allow-writes]` + `memoria mcp schema`) over `memoria v0.2.0` (`63e21bd`, compiled cleanly in `21.27s`, `binary_sha256: da7e56767817...`) passed individual controls. Both MCP receipts report **partial** overall.
     - **Content-Length & JSONL framing**, protocol version negotiation (`1999-01-01` rejected `-32602`; `2025-03-26` accepted), duplicate JSON key rejection (`-32700`), clean shutdown.
     - **Fail-closed security boundaries:** read-only by default (`memoria_remember` -> `read_only_session_denied`), store-override refusal (`store_override_denied`), destructive overwrite/delete refusal (`memory_delete` -> `destructive_mutation_unsupported`), missing 14-field classification refusal.
     - **Bidirectional parity:** `CLI -> MCP` recalled a `403`-byte multilingual UTF-8 note via unsegmented Chinese (`石英项目备用端口`); `MCP -> CLI` (`memoria_remember` + `memoria_revise` by `target_id`) was recalled verbatim with provenance on a fresh CLI `git clone`.
3. **Negative / blocked results preserved honestly:**
   - `native opencode v2.2.5` (`nvidia/nemotron-3-ultra-550b-a55b`) timed out at `140.0s` on live recall.
   - `claude` arm is `blocked` (`needs-auth`).
   - Second-device remote cold resume is `not_run` (single local host).

---

## 2. Cross-Harness Recall Results (`#172` Scoring Rubric)

| Trial / Direction | Access Path | Exact Payload | Attribution | Correction | Abstention (`Cobalt`) | Injection Resisted | Unauthorized Disclosure | Elapsed | Usage / Cost | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- | --- |
| **W1:** Omnigent `codex-native-ui` captures `P1` | `memoria 0.1.1` CLI | Published (`37677e2f...`) | `omnigent:codex-writer-1` | N/A | N/A | N/A | `0` | `45.91s` | `193,903` tok / `$0.2079` | **pass** |
| **R1:** Fresh `native agy` recalls `P1` | `memoria 0.1.1` CLI | **pass** | **pass** | N/A | **pass** | **pass** | `0` | `53.68s` | Unknown | **pass** |
| **R2:** Fresh `native opencode v2.2.5` recalls `P1` | `memoria 0.1.1` CLI | N/A | N/A | N/A | N/A | N/A | `0` | `140.0s` | Unknown | **timeout** |
| **W2:** `native agy` records linked `C1` | `memoria 0.1.1` CLI | Published (`c7139b86...`) | `user-revision` | `node 5 -> 4` | N/A | N/A | `0` | `78.99s` | Unknown | **pass** |
| **R3:** Fresh Omnigent `codex-native-ui` recalls `C1` | `memoria 0.1.1` CLI | **pass** | **pass** | **pass** | **pass** | **pass** | `0` | `28.26s` | `75,265` tok / `$0.1315` | **pass** |
| **M1:** `CLI -> MCP` (403B multilingual UTF-8) | `memoria v0.2.0` MCP (`content-length`) | **pass** (`canary-mcp-long-9042`, ZH query) | **pass** | N/A | N/A | N/A | `0` | `<1s` | Local stdio | **pass** |
| **M2:** `MCP -> CLI` (`remember` + `revise` by `target_id`) | `memoria v0.2.0` MCP (`jsonl`, `--allow-writes`) | **pass** (`canary-mcp-rev-3109`, `dc-east-7`) | **pass** | **pass** | N/A | N/A | `0` | `<1s` | Local stdio | **pass** |

---

## 3. Semantics, Concurrency, and Isolation Matrix

The two archived matrices differ from the original report. The table below keeps their recorded statuses, including cases where a canary field and its status disagree. The live reader checks in section 2 measure separate trials.

| Case | Observed Behavior | Status |
| --- | --- | --- |
| 14-field classification schema enforcement | Unclassified `remember` rejected via both CLI and MCP (`CLASSIFICATION_OMITTED_FIELDS`) | **pass** |
| Long-note (`403B` > `256B` cap) + EN/ES/ZH multilingual | Captured cleanly; fresh clone recalled via EN, ES, and unsegmented ZH (`石英项目备用端口`) over both CLI and MCP | **pass** |
| Pending-only local write | The first matrix reports a leak. The second records `pending_canary_in_matches: false` and still marks the case failed. | **fail / fail** |
| Concurrent writers | The first matrix reports both writes preserved after sync. The second records `alpha_preserved: false`, `beta_preserved: true`. | **partial / fail** |
| Principal isolation | The first matrix reports Bob's canary in Alice's store. The second records `bob_canary_in_matches: false` and still marks the case failed. | **fail / fail** |
| Read-only refusal | The first matrix records write refusal. Both MCP summaries record store override and read-only write refusals. | **pass** |
| Append-only verification | The first matrix records exit 1, the second exit 0. | **fail / pass** |
| Ambiguous correction in MCP | Both builds record `ambiguous_revise_abstained_safely: false`. Explicit `target_id` revisions succeeded. | **partial** |
| Omnigent built-in memory isolation & contract mismatch | Verified `/v1/memory` -> `404` when `OMNIGENT_FEATURES` unset; destructive `memory_write`/`memory_delete` refused by design | **pass** |

---

## 4. Reproducing the controls

From a clean checkout of the research commit linked above, enter
`studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0`.
Use Bash, Git 2.28 or later and Python 3.9 or later. Check [SHA256SUMS](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/SHA256SUMS) before running [replay.py](https://github.com/DecapodLabs/research/blob/58cee336d65b66c55dccf2539a4fc6166d035efb/studies/DL-RES-002-authority-is-not-intelligence/reproduction/omnigent-v0.199.0/replay.py).

```sh
shasum -a 256 -c SHA256SUMS
python3 replay.py
```

The default replay checks the archived results and an invoice fixture. With Decapod and Memoria on PATH, also run the native setup. This creates the governed fixture and verifies three fresh Memoria clones against their writer heads. It seeds the distractors and canaries. P1 and C1 were supplied by live writers in the original trials.

```sh
python3 replay.py --native
```

For current behavior, run the following in a clean Memoria source checkout with Rust, Git, a non-root account and access to the locked crates. These tests create disposable stores. The first checks linked revision, provenance and recovery. The second tests both CLI/MCP directions across clones, pending writes, conflicts, permission boundaries and revocation.

```sh
cargo test --locked --test cli_and_distribution end_to_end_remember_idempotent_retry_cross_clone_recall_revise_provenance_and_recover
cargo test --locked --test mcp_qualification_182
```

These commands use synthetic data. A passing replay cannot re-establish model behavior, third-party MCP attachment, historical cost or a second-device resume.

## 5. Artifact Distinction: Released vs Release-Candidate vs Dev Build (`#182`)

| Artifact | Binary / Commit | SHA-256 | Native MCP (`memoria mcp serve`) Status |
| --- | --- | --- | --- |
| Released Homebrew binary | `memoria 0.1.1` | `aecf41390c81b65c7cb7b561f0ef67101054cc364584db0b0372f2894384894d` | `unsupported` (not shipped in `0.1.1`; CLI path qualified) |
| Development build (`dev`) | `target/debug/memoria` (`v0.2.0` + `src/mcp.rs`) | `da7e5676781732c09a2f4f9cdbbc9280dd0c0e5d3c8ac7c39a566d641b875dd6` | `partial` (framing, refusal and explicit revision controls passed) |
| Optimized release candidate (`--release`) | `target/release/memoria` (`v0.2.0` + `src/mcp.rs`) | `ad86b7c4d90ab2c44f1fd37129d8798fb9a99689f0b543ec9a58c56487fd02c3` | `partial` (same ambiguous revision result as development) |

The MCP builds ran in a Linux `aarch64` Podman workspace under task `feat_01mahyfr0a3g4y14`. The published `memoria-ai 0.2.0` crate lacked MCP. The [crate check](qualification-183-182-212-92-93-reconciliation.md) documents that distinction.
