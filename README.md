# Memoria

*memoria... memoria... memoria... (come as you are)*

Memoria is an agent-native, Git-backed temporal knowledge graph written in Rust and governed by [Decapod](https://github.com/DecapodLabs/decapod).

It provides persistent, repository-owned memory across agents, models, harnesses, sessions and machines. Agents capture, compress, classify, relate and retrieve knowledge on behalf of the repository owner.

The repository is the database. Git provides versioned state and history; Rust provides the storage, indexing, query and validation machinery.

## Architecture

- **Knowledge datagrams:** atomic, variable-length records with a strict 256-byte ceiling.
- **Metadata:** a packed 32-bit integer descriptor covering 14 dimensions of weighting, classification and maintenance, with a separate presence mask.
- **Graph:** typed relationships, stable node identities, numeric label dictionaries and inverted indexes.
- **Provenance:** shared source references, original evidence and temporal contexts.
- **Transactions:** governed Git mutations with integrity validation, conflict detection and historical retrieval.
- **Interoperability:** a structured local interface independent of any particular agent or inference provider.

### Datagram format

| Field | Bytes |
|---|---:|
| Descriptor | 4 |
| Presence mask | 2 |
| Source ID | 4 |
| Temporal context ID | 4 |
| Schema version | 1 |
| Payload length | 1 |
| UTF-8 knowledge payload | 0–240 |
| **Maximum** | **256** |

Agents perform semantic compression. Compound knowledge is decomposed into connected datagrams rather than truncated. Labels, relationships, source records and temporal contexts are stored separately within the Git-managed graph.

### Capacity

At 200 datagrams per working day, the graph grows by approximately 52,000 nodes annually.

An illustrative storage model of 438 bytes per node, including shared graph metadata, yields approximately 22 MiB per year. This excludes Git history, filesystem overhead and retained original artifacts. Actual repository footprint and retrieval performance are subject to [benchmark qualification](https://github.com/DecapodLabs/memoria/issues/33).

## Usage model

Memoria is distributed as an open-source repository template. Each user instantiates an independent private repository or initializes a local instance.

The user interacts with their existing agent. The agent performs capture, classification, graph traversal, correction and retrieval through Memoria's machine-facing interface. No separate human-facing application is required.

Canonical knowledge resides under `note-data/`. Routine memory mutations do not modify the inherited Decapod specifications. Local acceleration structures are disposable and recoverable from Git.

No mandatory hosted service, subscription, external database, embedding provider or vendor-specific harness.

## Status

Under active development. The architecture describes the intended implementation; v0.1.0 and private-template distribution are not yet qualified.

- [MVP](https://github.com/DecapodLabs/memoria/issues/35)
- [Datagram contract](https://github.com/DecapodLabs/memoria/issues/44)
- [Metadata descriptor](https://github.com/DecapodLabs/memoria/issues/45)
- [Storage and transactions](https://github.com/DecapodLabs/memoria/issues/43)
