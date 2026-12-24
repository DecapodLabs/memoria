# Memoria Documentation

This directory is the canonical source for the Memoria product documentation published at **[decapodlabs.ai/docs/memoria/](https://decapodlabs.ai/docs/memoria/)**.

## Guides

### Start Here
- [Overview](index.md) — What Memoria is, whether it lives in your agent, and how to start
- [First Task: Save & Recall an xkcd Comic](xkcd-quickstart.md) — Save your first xkcd comic with one agent and recall it from another
- [5-Minute Getting Started](getting-started.md) — Private template setup, first capture, and months-later recall
- [Installation & Setup](installation.md) — Available installation paths today and planned package distributions

### Core Concepts
- [The Interchangeable Librarian](interchangeable-librarian.md) — You own the library; agents provide the interface
- [Capturing, Searching & Recalling](capturing-and-recalling.md) — Notes, conversations, bookmarks, messages, hybrid search, and resurfacing
- [Time, Provenance & Dependencies](time-provenance-and-truth.md) — Temporal context, provenance, revision history, truth resolution, and reverse dependencies
- [Isolation, Privacy & Git Repos](isolation-and-privacy.md) — Private GitHub templates, local-only repos, sensitivity filters, and redaction

### Everyday Workflows
- [Practical Examples](examples.md) — Conversational workflows for researchers, engineers, and everyday users
- [Sync, Backup, Recovery & Migration](sync-backup-and-migration.md) — Multi-device sync, protected-branch PRs, snapshots, recovery, Glacier migration, and upgrades
- [Shared Second Brains](shared-second-brains.md) — Collaborate across independently owned personal and shared Git stores with SSH provenance and strict boundaries
- [Selective Publication & Following](selective-publication-and-following.md) — Publish curated notes to independent stores and follow other owners without private ancestry leaks
- [Independent Operation & Decapod](decapod-integration.md) — Standalone operation vs. optional Decapod integration

### Reference & Engineering
- [CLI Reference](cli-reference.md) — Verified commands, stdin payloads, exit codes, environment variables, and `config.toml`
- [Architecture & Security](architecture-and-security.md) — 256-byte datagrams, 14-dimension metadata, Glacier scale engine, and prompt-injection confinement
- [Limitations & Troubleshooting](limitations-and-troubleshooting.md) — Available vs. planned capabilities, known limits, and fixes

## Benchmarks

Executable qualification reports live under [benchmarks/](benchmarks/):
- [Offline recall and local LLM qualification](benchmarks/issue-99-report.md)
- [First useful recall and RRF ranking qualification](benchmarks/issue-160-first-useful-recall-and-rrf.md)
- [Epistemic reconciliation, Glacier Graph PRISM, and multilingual qualification (#138, #168, #172)](benchmarks/issue-138-168-172-qualification.md)
- [50M-record Glacier architecture and scale curves](benchmarks/scale-50m-architecture-and-curves.md)
- [Glacier CLI and 100-assumption dependency qualification](benchmarks/glacier-cli-and-50m-qualification.md)
- [Omnigent cross-harness & native MCP qualification](benchmarks/issue-212-omnigent-qualification.md)
