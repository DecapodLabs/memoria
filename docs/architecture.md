# Architecture

This document describes the intended MVP, not a released implementation. The [MVP epic](https://github.com/DecapodLabs/memoria/issues/35) tracks qualification.

## System boundary

Memoria is a Git-native temporal graph database operated by agents. Git owns canonical records and revisions; Rust owns encoding, storage, validation and query execution; Decapod governs agent custody and transactions. No mandatory database server, inference provider, or user-facing application.

## Storage model

Everything required to recover canonical personal knowledge lives in `note-data/`: atomic datagrams, stable node identities, source and temporal dictionaries, label dictionary and assignments, inverted postings, typed relationships and authorized original evidence. Disposable indexes may accelerate queries but never become the source of truth. Historical reads use the selected revision's dictionaries and graph.

A capture can produce several connected [datagrams](datagrams.md). Each carries a compact [metadata descriptor](metadata.md). Label names and aliases resolve to stable numeric IDs, then postings resolve IDs to nodes. Graph traversal follows typed edges independently of label membership.

One-file-per-node and bounded sharding remain physical storage alternatives; compare Git pack behavior, rewrite amplification, conflict granularity and query performance before choosing.

## Governed transactions

A data mutation commits all affected records and mappings together. Validate identifiers, references, evidence retention and postings against the combined candidate before publishing. Reject stale writes and unresolved divergent edits; preserve pending commits for reconciliation. A clean textual Git merge does not establish graph integrity.

Data-only transactions must leave managed Decapod specifications byte-for-byte unchanged. Mixed changes to data and product/specification paths are rejected by the data-only workflow. The reviewed-unchanged mechanism is subject to end-to-end qualification.

## Qualification

- [Storage and recovery](https://github.com/DecapodLabs/memoria/issues/43)
- [Benchmarks](https://github.com/DecapodLabs/memoria/issues/33)
- [Independent release qualification](https://github.com/DecapodLabs/memoria/issues/41)
