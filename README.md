# Memoria

[![🦀 Decapod](https://img.shields.io/badge/🦀%20Decapod-Governed-dc2626)](https://github.com/DecapodLabs/decapod)

*memoria... memoria... memoria... (come as you are)*

**Remember everything worth remembering. Bring your own agent.**

Memoria is an open-source, Git-native personal knowledge graph built for agents, not humans.

Open tabs. Bookmarks. Unread emails. Saved posts. Conversations. Ideas you had three months ago. We collect information faster than we can organize it, and forget what we intended to revisit.

What if you could simply give it all to your agent?

> Remember this.
>
> What do I know about this?
>
> Have I come across anything related before?
>
> What has changed since then?

No folders to organize. No tagging ritual. No new interface to learn. Your agent does the work.

## Your repository is your memory

Memoria is a repository template for creating an independently owned, private knowledge graph. Git holds the knowledge and its history. Rust provides the machinery to capture, classify, connect, query and recover it. [Decapod](https://github.com/DecapodLabs/decapod) governs the work across agents and sessions.

The agent is replaceable. Your memory persists.

## Knowledge, not documents

Rather than accumulating an endless collection of unstructured notes, Memoria is designed around atomic **knowledge datagrams**.

Each datagram occupies at most 256 bytes: a 16-byte header and up to 240 bytes of semantically compressed UTF-8 knowledge. Agents decompose complex material into connected units, retaining material context and references to original evidence.

A 32-bit integer descriptor encodes 14 dimensions of weighting, semantic classification and maintenance. A separate presence mask distinguishes unknown values from known zeroes.

Shared numeric label dictionaries, inverted indexes, typed relationships, source references and temporal contexts live outside the datagram, in the same Git-owned graph. Knowledge can be retrieved by meaning, classification, relationship, provenance and time—not merely by matching words.

## A lifetime of knowledge

At 200 datagrams per working day, you would accumulate 52,000 nodes a year.

An illustrative logical storage model, including shared metadata and graph structures, estimates approximately 22 MiB per year, or 652 MiB over thirty years. Actual Git history, filesystem overhead and retained source artifacts add to that footprint. These are design estimates, not measured repository sizes.

The point is not to remember less. It is to make remembering inexpensive enough that you need not organize everything yourself.

## Come as you are

- Bring your existing agent, model and harness.
- Create an independent private repository from the public template, or initialize locally.
- Tell your agent what to remember.
- Return with another agent, on another machine, and recover the same knowledge.

No mandatory hosted service, account, subscription, embedding provider or external database. No human-facing application. No Markdown memory persistence. The implementation and tests are Rust.

## Development status

Memoria is in early development. The architecture above describes the intended product; the private-template workflow and v0.1.0 are not yet qualified or released.

Follow the [MVP](https://github.com/DecapodLabs/memoria/issues/35), [datagram contract](https://github.com/DecapodLabs/memoria/issues/44), [descriptor](https://github.com/DecapodLabs/memoria/issues/45) and [engineering issues](https://github.com/DecapodLabs/memoria/issues).
