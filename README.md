# Memoria

**Personal knowledge, accessible to any agent.**

Memoria is an open-source, Git-native knowledge graph for collecting, organizing and retrieving information through the AI agents you already use.

Save an article, a conversation, an idea or a decision. Your agent handles the classification, relationships and retrieval. Your knowledge stays in a private repository you own.

*memoria... memoria... memoria... (come as you are)*

## Designed for continuity

**Bring your own agent.** Access the same knowledge across models, harnesses, sessions and devices.

**Capture without organizing.** Agents compress and catalogue information, establish relationships and maintain context as your knowledge grows.

**Retrieve with context.** Find knowledge by subject, classification, relevance, relationships and time, with references to its original sources.

**Own your data.** Your repository contains the canonical knowledge graph and its versioned history. No mandatory hosted service or subscription.

## Built to scale

Memoria represents knowledge as compact, interconnected datagrams rather than documents.

| | |
|---|---:|
| Maximum datagram size | 256 bytes |
| Fixed header | 16 bytes |
| Metadata dimensions | 14 |
| Packed descriptor | 32 bits |
| Annual nodes at 200 per working day | 52,000 |
| Estimated annual logical storage | ~22 MiB |

Agents perform semantic compression. Complex information becomes multiple connected datagrams, with source evidence retained separately.

Storage estimates include illustrative graph and dictionary overhead, but exclude Git history, filesystem overhead and original artifacts. See the [benchmark plan](https://github.com/DecapodLabs/memoria/issues/33).

## Architecture

The repository is the database.

- **Git** — canonical knowledge, typed relationships, dictionaries and revision history.
- **Rust** — compact storage, indexing, retrieval and transaction validation.
- **[Decapod](https://github.com/DecapodLabs/decapod)** — governance across agents and sessions.

All canonical knowledge resides under `note-data/`. Local acceleration structures are rebuildable. No external database, mandatory embedding provider or proprietary memory format.

See the [datagram](https://github.com/DecapodLabs/memoria/issues/44), [metadata](https://github.com/DecapodLabs/memoria/issues/45) and [storage](https://github.com/DecapodLabs/memoria/issues/43) specifications.

## Getting started

The intended workflow is to create an independent private repository from the Memoria template, or initialize a local instance, and connect your existing agent. Capture and retrieval happen through the agent itself; there is no separate application to learn.

Memoria is currently in active development. Follow the [v0.1.0 milestone issue](https://github.com/DecapodLabs/memoria/issues/35) for implementation and release progress. Private-template distribution and the complete workflow are not yet qualified.
