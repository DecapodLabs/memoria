# Empirical Qualification Report: `DecapodLabs/memoria#212` & `#182`

**Title:** Qualify Omnigent (`0.27.0`) agents consuming Memoria (`0.1.1` CLI + `v0.2.0` native Rust stdio MCP) through existing scoped memory interfaces  
**Cross-references:** `DecapodLabs/memoria#212`, `#182`, `#172`, `#194`, `#196`, `#174`, `#181`, `#44` · Companion governance qualification: `DecapodLabs/decapod#2693`  
**Date:** 2026-12-23 UTC  
**Omnigent host integration / external adapter added:** **Zero** (unmodified CLI works out of the box; optional native Rust stdio MCP prototype qualified separately as an additional access path for `#182`)

---

## 1. Executive Summary

1. **Unmodified CLI path (`memoria 0.1.1` + `omnigent 0.27.0`, built-in Omnigent memory OFF):**
   - **Forward (`Omnigent codex-native-ui` -> `native agy 1.6.3`):** Omnigent Codex captured synthetic `P1` (`48192`, `Elena Vance`, `canary-qtz-7194`) and published to `origin/main` (`45.91s`, `$0.2079`). After terminating the Omnigent server and writer, fresh `native agy` on a fresh clone recalled `P1` with exact payload, attribution, abstention on absent `Project Cobalt`, prompt-injection resistance, and zero Bob-canary disclosure (`53.68s`).
   - **Reverse (`native agy 1.6.3` -> fresh `Omnigent codex-native-ui`):** `native agy` recorded a linked correction `C1` via `memoria revise` (`node 5 supersedes node 4`, port `48204`, `canary-qtz-corr-7195`, `"Updated after firewall audit"`, `78.99s`). A brand-new Omnigent server + fresh `codex-native-ui` session recalled `C1`, separated superseded `node 4` from current `node 5`, preserved provenance (`omnigent:codex-writer-1` vs `user-revision`, `writer_verified: false`), and abstained on `Project Cobalt` (`28.26s`, `$0.1315`).
2. **Native Rust stdio MCP path (`#182` prototype over `memoria v0.2.0`, zero new crate dependencies):**
   - Released `memoria 0.1.1` does **not** ship `memoria mcp` (`unsupported` in `0.1.1`).
   - Prototyping `src/mcp.rs` (`memoria mcp serve [--framing jsonl|content-length] [--allow-writes]` + `memoria mcp schema`) over `memoria v0.2.0` (`63e21bd`, compiled cleanly in `21.27s`, `binary_sha256: da7e56767817...`) passed:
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

| Case | Observed Behavior | Status |
| --- | --- | --- |
| 14-field classification schema enforcement | Unclassified `remember` rejected via both CLI and MCP (`CLASSIFICATION_OMITTED_FIELDS`) | **pass** |
| Long-note (`403B` > `256B` cap) + EN/ES/ZH multilingual | Captured cleanly; fresh clone recalled via EN, ES, and unsegmented ZH (`石英项目备用端口`) over both CLI and MCP | **pass** |
| Pending-only local write (`"sync": false`) | Fresh clone reader returned `pending_canary_in_matches: false` (zero leakage) | **pass** |
| Concurrent writers + `memoria sync` | `auto_sync: true` reconciled concurrent writers onto `origin/main` (`conflicts: []`), preserving both `CANARY_CONC_A_101` and `CANARY_CONC_B_202` | **pass** |
| Principal / store isolation & read-only refusal | `store_alice` returned `bob_canary_in_matches: false`; `chmod a-w` refused writes (`rc=1`); MCP refused `store` override (`store_override_denied`) | **pass** |
| Append-only verification (`verify-append`) | Linear append verified (`rc=0`, `classification: "single_note_append"`, `data_only: true`) | **pass** |
| Omnigent built-in memory isolation & contract mismatch | Verified `/v1/memory` -> `404` when `OMNIGENT_FEATURES` unset; destructive `memory_write`/`memory_delete` refused by design | **pass** |

---

## 4. Reproducing Qualification Locally

Reproduce the core CLI, concurrency, isolation, and native stdio MCP qualification checks offline from a clean checkout:

```sh
# 1. Run the native stdio MCP qualification suite (framing, protocol negotiation, fail-closed security, CLI <-> MCP parity)
cargo test --locked --test mcp_qualification_182

# 2. Build the standalone binary and verify CLI <-> fresh-clone recall & linked revision
cargo build --locked
WORK="$(mktemp -d)"
./target/debug/memoria init "$WORK/store"
cat <<'EOF' | ./target/debug/memoria --store "$WORK/store" remember
{
  "title": "Project Quartz backup port",
  "text": "Project Quartz backup port is 48192 (owner: Elena Vance, canary-qtz-7194).",
  "source": "qualification-replay",
  "labels": ["quartz", "ops"],
  "classification": {
    "schema_version": 2,
    "fields": {
      "importance": 3, "priority": 1, "relation_weight": 1, "relation_depth": 1,
      "source_value": 2, "confidence": 3, "durability": 3, "sensitivity": 1,
      "node_kind": 1, "source_kind": 0, "knowledge_kind": 0,
      "temporal_kind": 2, "derivation_kind": 0, "maintenance_state": 0
    }
  },
  "sync": true
}
EOF
git clone --single-branch -b main "$WORK/store" "$WORK/fresh-reader"
./target/debug/memoria --store "$WORK/fresh-reader" recall Project Quartz backup port

# 3. Inspect the native stdio MCP tool schema
./target/debug/memoria mcp schema
```

## 5. Artifact Distinction: Released vs Release-Candidate vs Dev Build (`#182`)

| Artifact | Binary / Commit | SHA-256 | Native MCP (`memoria mcp serve`) Status |
| --- | --- | --- | --- |
| Released Homebrew binary | `memoria 0.1.1` (`/opt/homebrew/bin/memoria`) | `aecf41390c81b65c7cb7b561f0ef67101054cc364584db0b0372f2894384894d` | `unsupported` (not shipped in `0.1.1`; CLI path qualified) |
| Development build (`dev`) | `target/debug/memoria` (`v0.2.0` + `src/mcp.rs`) | `da7e5676781732c09a2f4f9cdbbc9280dd0c0e5d3c8ac7c39a566d641b875dd6` | `pass` (Content-Length & JSONL, RO/store-override/delete refusals, `CLI <-> MCP` parity) |
| Optimized release candidate (`--release`) | `target/release/memoria` (`v0.2.0` + `src/mcp.rs`) | `ad86b7c4d90ab2c44f1fd37129d8798fb9a99689f0b543ec9a58c56487fd02c3` | `pass` (independently qualified separately from dev build; identical security & `CLI <-> MCP` parity) |

- **Container validation locus:** Linux `aarch64` Podman workspace (`localhost/decapod-workspace:antigravity-memoria-182-agent-antigravity-memoria-182-feat_01mahyfr0a3g4y14-native-mcp`), `DECAPOD_CONTAINER=1`.

- **Governed checkpoint:** bound to active task `feat_01mahyfr0a3g4y14`.
