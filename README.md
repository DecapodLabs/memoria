# Memoria

**Your knowledge database. Your choice of agent.**

Memoria is an open-source personal knowledge database operated entirely through AI agents. It turns the information you encounter into a persistent, interconnected body of knowledge that you can access across models, sessions and devices.

Built in Rust. Stored in Git. Governed by [Decapod](https://github.com/DecapodLabs/decapod).

## Capture anything. Query everything.

Give your agent an article, a conversation, a bookmark, an observation or an idea. The agent reduces it to meaningful units of knowledge, classifies them and establishes relationships with what you already know.

Memoria provides the infrastructure to persist and retrieve that knowledge. You interact with your agent as you normally would.

Change agents, models or machines without starting over.

## A database of your own

Memoria is the repository itself. Your private Git repository contains your knowledge, its relationships, its sources and its history.

There is no separate database service to provision, no application to manage and no required inference provider. Your agent operates the database on your behalf.

## Engineered for continuous capture

The fundamental unit of storage is a knowledge datagram: a maximum of 256 bytes, comprising a 16-byte header and up to 240 bytes of semantically compressed knowledge.

Each datagram carries a 32-bit descriptor spanning 14 dimensions of importance, priority, classification, context and maintenance. Shared dictionaries and typed relationships connect datagrams into a temporal knowledge graph.

Complex knowledge is represented by connected datagrams rather than truncated. Original evidence can be retained separately.

| Capture volume | Knowledge datagrams | Estimated logical storage |
|---|---:|---:|
| One working day | 200 | 85.5 KiB |
| One year | 52,000 | 21.7 MiB |
| Ten years | 520,000 | 217 MiB |
| Thirty years | 1,560,000 | 652 MiB |

Capacity projections assume 260 working days annually and 438 bytes per datagram including illustrative shared graph overhead. Git history, filesystem allocation and retained original artifacts are additional. Actual performance and repository footprint remain subject to [qualification](https://github.com/DecapodLabs/memoria/issues/33).

## Infrastructure

- **Git-native persistence:** versioned knowledge, stable identities, historical retrieval and recoverable state.
- **Rust-native execution:** compact binary records, integer metadata, indexed queries and graph traversal.
- **Decapod governance:** custody, transaction integrity and coordination across independent agents.
- **Open distribution:** an independent private repository or local instance, without a mandatory hosted service or subscription.

## Availability

Memoria is under active development. The architecture and usage model described here are the intended design; the complete private-instance workflow and v0.1.0 have not yet been qualified.

[Development roadmap](https://github.com/DecapodLabs/memoria/issues/35) · [Datagram specification](https://github.com/DecapodLabs/memoria/issues/44) · [Metadata specification](https://github.com/DecapodLabs/memoria/issues/45)

*memoria... memoria... memoria... (come as you are)*
