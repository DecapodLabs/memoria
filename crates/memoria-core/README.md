# `memoria-core`

Pure-Rust, `#![forbid(unsafe_code)]`, Git-native knowledge and operational-state engine for embedded Rust consumers (including Decapod `<repo>.decapod` sidecar state repositories) and standalone Memoria CLI workflows.

## Highlights

- **Dependencies:** The default build uses only `serde` and `serde_json`. Linux and macOS provide publication and staging identifiers through the system random device. Attempts fail before writing if that device is unavailable. Hosted connectors are optional.
- **256-byte wire datagram contract:** Fixed 16-byte header (14-dimension bit-packed `Metadata` + source/time refs + version/len) plus `<= 240`-byte UTF-8 payload, with content-addressed SHA-256 overflow blobs for larger bodies.
- **Glacier v2 (`memoria.scale.v2`):** Immutable block archives (`MMBA0002`), per-archive Bloom-filtered ledgers (`MLED0002`), collision-free 128-bit `RecordId`, strict `DatagramPlane` (`AdvisoryMemory` vs `ControlPlane`) isolation, `Sensitivity` fail-closed filtering, bitemporal envelopes, redaction anti-resurrection, per-writer sharded active segments, and tiered LSM routing (`.rdlt`) and adjacency (`.adlt`) deltas.
- **Embeddable pure-Git transport:** Standard worktrees, linked worktrees, and bare Git repositories; scoped daemonless `git cat-file --batch` sessions (`GitBatchReader`); `--filter=blob:none` partial clone and targeted ref fetch; atomic single-ref and multi-ref CAS (`git update-ref --stdin` and `git push --atomic --force-with-lease`); disjoint per-agent writer refs with true multi-parent rollup merge commits.
- **Zero external orchestrator coupling:** No Decapod Cargo dependencies and no external CLI subprocesses beyond `git`.
