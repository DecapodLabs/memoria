# Architecture & Security

Memoria is engineered as a **pure-Rust, zero-daemon, Git-native knowledge graph** (`#![forbid(unsafe_code)]`). The standalone `memoria-core` crate keeps only two direct dependencies (`serde` and `serde_json`) under default features, while the `memoria-ai` CLI optionally enables the `cloud-dactyl` feature for authenticated object-store transport when configured.

---

## Core Data Model

### 256-Byte Atomic Datagrams (`crates/memoria-core/src/lib.rs`)
Every canonical record in Memoria is a fixed-bound **schema v2 datagram**:
- **16-byte binary header** (including the 6-byte bit-packed metadata descriptor)
- **1–240 UTF-8 bytes of payload** (256 bytes total maximum)

Keeping notes atomic allows fine-grained graph links, targeted supersession, compact compression, and fast partial reads—while large attachments (up to 64 MiB) and long-body Glacier v2 overflow payloads live as content-addressed SHA-256 blobs.

### 14-Dimension Bit-Packed Metadata
Six bytes per record encode **14 orthogonal dimensions** (`u32` descriptor + `u16` presence mask, so *unknown* is explicitly distinct from *zero*):
- **8 ordinal dimensions:** `importance` (1–3), `priority` (P0–P2), `relation_weight` (0–3), `relation_depth` (0–3), `source_value` (0–3), `confidence` (0–3), `durability` (logical 1–4), `sensitivity` (0–3).
- **6 categorical dimensions:** `node_kind` (16 variants), `source_kind` (8), `knowledge_kind` (8), `temporal_kind` (4), `derivation_kind` (4), `maintenance_state` (4).

---

## Storage Engines: v2 Flat, Glacier (`memoria.scale.v1` / `v2`), & Object-Store Backend

All canonical personal Git data lives under `note-data/` inside Git commits.

### 1. Schema v2 Flat Layout (`crates/memoria-core/src/store.rs`)
- Stores `note-data/graph` + `note-data/<u32>` datagrams.
- Uses `git cat-file --batch` and `git -c pack.compression=1 fast-import` with key-order-independent JSON fast-append splicing.
- Supports 3-way field-level semantic metadata reconciliation (`Metadata::merge`).
- Measured single-note CLI capture latency is tens of milliseconds on 500-node repos and `141.34 ms` p50 / `158.48 ms` p95 at 52k nodes (durable commit-per-capture with zero silent deferral).

### 2. Glacier Scale Engine (`memoria.scale.v1` & `memoria.scale.v2`, `crates/memoria-core/src/scale_store.rs` & `crates/memoria-core/src/glacier_cli.rs`)
Built for lifetime personal and organizational libraries—**storage engine qualified up to 50 million records** (with full `git gc` pack-size measurements verified up to 1 million records in the progressive scaling curve):
- **Bounded active segment:** `note-data/active/segment.bin` (max 4,096 records; automatic rollover) with batched Git blob reads and dirty-tracked dictionary commits during `glacier_capture`.
- **Immutable block archives:** `note-data/archives/<xx>/<id>.mba` (`MMBA0001` for `v1`, `MMBA0002` for `v2`; 16 × 256-record gzip-1 blocks) + per-archive local ledgers (`*.led`).
- **256-shard routing:** `note-data/routing/terms/<xx>.rtg` and `note-data/routing/id_directory.bin`.
- **4,096-shard adjacency indexes:** `note-data/edges/<xx>/<xxx>.adj` for zero-block-inflation reverse-dependency traversal (`scale-deps`).
- **Lossless `memoria.scale.v2` metadata & provenance verification:** `migrate_v2_to_glacier_v2` preserves `GlacierDictionaries`, full 14D `AuxiliaryRecord.metadata`, rich `BitemporalRecord` windows/assertions, `Attention`, attachments, typed edges, and SHA-256 verified overflow blobs inside `note-data/meta/dictionaries.json` and `note-data/meta/v2_preservation.json` (protected by `dictionaries_sha256` and `preservation_sha256`). Both `get_node_by_id` / `get_node_by_id_v2` and `verify_glacier_provenance` support `memoria.scale.v1` and `memoria.scale.v2` with fail-closed rejection of corrupt derived caches, tampered archives, missing objects, and tampered preservation metadata.
- **Verified scale benchmarks:** `503 MB` peak RSS and `0.71 ms` p95 exact-ID lookup at 50M records; `125–128 ms` CLI capture across 50K–5M records (sub-50 ms single-note CLI capture remains an open latency objective rather than an assumed guarantee).

### 3. Canonical PRISM Relevance & Opt-In Per-Reader Cursors
- **Canonical relevance persistence (`src/relevance.rs`, `crates/memoria-core/src/prism.rs`):** Saved relevance links and evolution snapshots commit canonically under `note-data/relevance/<link_id>.json` on `refs/heads/memoria/relevance` (with read fallback to `<git-common-dir>/memoria/relevance/` for local compatibility), so fresh clones reproduce identical "Why then?", "Why now?", and "What changed?" reasoning without copying derived caches.
- **Opt-in non-mutating per-reader IBC cursors (`crates/memoria-core/src/exchange.rs`):** `ReaderCursorStore` keeps per-reader progress strictly outside `note-data/` so read-only readers never mutate shared Git state, binds cursors to stable principal IDs (surviving display-name renames while rejecting forged display names/keys), enforces accepted-branch ancestry against decoy branches, and rejects stale cursor acknowledgments.

### 4. Pluggable S3-Style Storage Backend (`crates/memoria-core/src/storage_backend.rs`, `config_routing.rs`)
- `MemoriaStorageBackend` (`memoria.object-store.v1`) unifies atomic objects, CAS refs, hash-chained append-only ledgers, and immutable chunked archives across `GitFsBackend`, `InMemoryBackend`, and `CloudObjectStoreBackend`.
- `.decapod/config.toml` `[repo].backend` routes `"local"`/`"state"`/`"sidecar"` to local Git storage and `"cloud"`/`"darkmatter"` to authenticated cloud object storage (fail-closed with `CLOUD_AUTH_REQUIRED` / `CLOUD_TRANSPORT_UNAVAILABLE` and zero silent fallback to local Git).

### 5. Native Stdio MCP Server (`src/mcp.rs`)
- `memoria mcp serve` and `memoria mcp schema` expose Memoria directly to MCP clients over stdio (Content-Length and JSONL framing), read-only by default unless `--allow-writes` is explicitly set.

### Disposable Derived Caches (`<git-common-dir>/memoria/`)
Search indexes (`index/<tree>/*.json.gz`, `rank.bin`), age archives (`.tar.gz`), inbox staging (`inbox/`), local per-reader cursor files, and OS cross-worktree locks (`archive.lock`) live strictly **outside** `note-data/` under `<git-common-dir>/memoria/`. They can be deleted and regenerated at any time from canonical Git history.

---

## Security Model

1. **Memory safety & minimal attack surface:** `#![forbid(unsafe_code)]`, pure-Rust gzip/tar/SHA-256/base64 (`crates/memoria-core/src/codec.rs`), no embedded web server, no background daemon, and zero network dependencies in default `memoria-core`.
2. **Prompt-injection confinement (`memoria scan-injection`):** Untrusted note payloads are scanned for injection patterns and wrapped in explicit `untrusted_data=true, executable=false` envelopes before agents reason over them.
3. **SSRF-safe URL validation (`memoria check-url`):** Allows `http`/`https` only, rejects embedded credentials, `localhost`, RFC 1918 private ranges, and link-local/cloud metadata IPs—and never opens a network connection (`fetched: false`).
4. **Public-repository push protection:** Hard-coded refusal to push personal notes to `DecapodLabs/memoria`, plus `gh repo view --json isPrivate` verification before creating protected-branch PRs.
5. **External SSH trust anchor for unattended updates:** `auto_apply = true` requires `memoria.updateAllowedSigners` to point to a file **outside** the replaceable repository tree so a compromised upstream commit cannot replace its own trust anchor, paired with anti-rollback verification.
6. **Fail-closed sensitivity & tailoring controls:** `memoria export` enforces `PermittedExportView` against `max_sensitivity` (`0..=3`), and `evaluate_tailoring_anti_weakening` blocks private-source leaks, dropped verified claims, weakened ownership, or fabricated metrics.

---

## External Knowledge Acquisition Boundary (`CitedTransport` & `ShareEnvelope`)

`memoria-core` intentionally contains zero HTTP clients or network dependencies. External knowledge providers—such as web search and retrieval APIs (for example, Exa), browser extensions, or native share sheets—integrate through two provider-independent boundaries:

- **Bounded cited retrieval (`crates/memoria-core/src/cited_retrieval.rs`):** Host adapters implement the `CitedTransport` trait and pass a `RetrievalPolicy` requiring explicit opt-in (`explicit_retention_requested: true`), bounded size/time/redirect/depth limits (`max_bytes`, `max_duration_ms`, `max_redirects`, `max_depth: 0`), `allow_ambient_credentials: false`, and SSRF-safe URL validation on every initial URL and redirect hop. Every extracted passage is bound to `canonical_source`, `resolved_revision` / `content_sha256`, and `retrieved_at`, marked `untrusted_data: true` with prompt-injection scanning, and redacted before commit.
- **Durable local intake (`crates/memoria-core/src/share_intake.rs`):** External clients and OS share surfaces hand off URLs, selected text, or non-executable documents via `ShareEnvelope` and explicit `ShareDestination` bindings into a crash-safe local queue under `<git-common-dir>/memoria/share-queue/`, applying pre-commit credential/token redaction and re-checking destination authorization before writing to `note-data/`.

This separation lets external retrieval providers supply fresh evidence without coupling `memoria-core` to any vendor SDK, weakening offline provenance, or leaking ambient credentials.
