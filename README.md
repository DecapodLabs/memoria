# Memoria

**Your knowledge database through agents.**

Memoria is an open-source, Git-native temporal graph database designed for persistent agent memory. Built in Rust, governed by [Decapod](https://github.com/DecapodLabs/decapod), and independent of any model or agent provider.

*memoria... memoria... memoria... (come as you are)*

## A database built for agent workloads

Agents generate, consume and contextualize knowledge across sessions, models and execution environments. Memoria provides a persistent data layer for that knowledge.

- **Compact storage.** Atomic knowledge datagrams with a maximum size of 256 bytes.
- **Structured retrieval.** Integer metadata, inverted indexes, typed relationships and bounded graph traversal.
- **Versioned knowledge.** Git-native history, temporal queries, corrections and source provenance.
- **Concurrent access.** Governed transactions, conflict detection and integrity validation.
- **Portable state.** Recover the canonical graph from a Git clone, independent of the originating agent.

## Storage architecture

The repository is the database. Git owns canonical state; Rust provides the storage engine and query interface.

Each datagram consists of a fixed 16-byte header and up to 240 bytes of semantically compressed UTF-8 knowledge. A 32-bit descriptor encodes 14 dimensions of weighting, classification and maintenance.

Labels, relationships, sources and temporal contexts are stored in shared Git-managed structures. Agents decompose complex inputs into connected datagrams rather than truncating them. Original evidence is retained separately where available and authorized.

| | |
|---|---:|
| Maximum datagram size | 256 B |
| Fixed header | 16 B |
| Metadata descriptor | 32 bits |
| Metadata dimensions | 14 |
| Fully assigned descriptor combinations | 2.4 billion |

See the [datagram contract](https://github.com/DecapodLabs/memoria/issues/44) and [metadata specification](https://github.com/DecapodLabs/memoria/issues/45).

## Capacity

A workload of 200 datagrams per working day produces 52,000 nodes annually.

| Workload | Nodes | Estimated logical storage |
|---|---:|---:|
| One year | 52,000 | 22 MiB |
| Ten years | 520,000 | 217 MiB |
| Thirty years | 1,560,000 | 652 MiB |

Estimates assume 438 bytes per node, including illustrative graph and dictionary overhead. Git history, filesystem allocation and original source artifacts are additional. These are capacity projections, not measured benchmarks. See [performance qualification](https://github.com/DecapodLabs/memoria/issues/33).

## Deployment

Memoria is designed to run locally in an independently owned Git repository. Create a private instance from the public template or initialize a provider-independent local instance.

Bring your existing agent. Capture, classification, maintenance and retrieval are agent-operated through a structured machine interface.

No database server. No mandatory hosted service. No required embedding provider. No proprietary memory format.

## Development

Memoria is under active development. The architecture above describes the intended implementation, not a production availability claim.

- [v0.1.0 release scope](https://github.com/DecapodLabs/memoria/issues/35)
- [Storage and transaction architecture](https://github.com/DecapodLabs/memoria/issues/43)
- [Private instance qualification](https://github.com/DecapodLabs/memoria/issues/4)
- [Engineering issues](https://github.com/DecapodLabs/memoria/issues)
