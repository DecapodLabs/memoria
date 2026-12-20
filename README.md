# Memoria

[![🦀 Decapod](https://img.shields.io/badge/🦀%20Decapod-v0.196.1-dc2626)](https://github.com/DecapodLabs/decapod)

**A personal knowledge database for the agentic era.**

Memoria gives you a persistent knowledge base through the AI agents you already use. Collect information from anywhere, establish connections across sources, and retrieve it in context.

Your knowledge is independent of your agent, model, device and provider. It lives in a Git repository you own.

## Overview

Memoria is an open-source temporal graph database written in Rust. Agents handle the capture, semantic compression, classification and retrieval of knowledge through a structured local interface.

- **Capture** — articles, conversations, observations, ideas, decisions and references.
- **Connect** — discover related knowledge through labels, classifications and typed relationships.
- **Query** — retrieve relevant knowledge with temporal context and source provenance.
- **Evolve** — correct, extend and revisit knowledge without losing its history.

No separate application, mandatory cloud service or subscription.

## Architecture

The repository is the database.

Memoria stores knowledge as atomic datagrams of up to 256 bytes, each carrying a 32-bit descriptor across 14 metadata dimensions. Shared dictionaries, inverted indexes and typed edges form a compact, queryable graph.

The architecture is designed to accommodate millions of interconnected knowledge records in a single repository.

Git provides canonical persistence and revision history. Rust provides the storage and query machinery. Decapod governs transactions and coordination across agents.

## Distribution

Memoria is designed for independent private instantiation from a public repository template, with an equivalent local-only deployment path. Bring your own agent and inference provider.

## Development

Memoria is under active development. The complete workflow and v0.1.0 are not yet qualified.

[MVP](https://github.com/DecapodLabs/memoria/issues/35) · [Storage architecture](https://github.com/DecapodLabs/memoria/issues/43) · [Datagrams](https://github.com/DecapodLabs/memoria/issues/44) · [Metadata](https://github.com/DecapodLabs/memoria/issues/45) · [Benchmarks](https://github.com/DecapodLabs/memoria/issues/33)

*memoria... memoria... memoria... (come as you are)*
