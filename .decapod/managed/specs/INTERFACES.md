# Interfaces

## Local pilot

From the [Rust source tree](../../../Cargo.toml), an agent with Rust and Git can run the synthetic journey in an isolated temporary repository.

```sh
cargo test --locked --test journey
```

The [journey test](../../../tests/journey.rs) captures two connected records, clones the pending branch, disconnects the remote, and checks the original and corrected revisions. Its assertions cover the 256-byte boundary, all 14 classifications and weights, labels, temporal context, evidence and the link to the earlier schedule.

### Capture

For an interactive trial, use the `memoria` executable from the Rust package in a separate, private Git repository with an initial commit and configured author identity. Use synthetic records while evaluating the pilot. Follow the [private instance checklist](OPERATIONS.md) before recording personal knowledge.

From the repository root, send this JSON to `memoria capture` on standard input. Replace the placeholder with the full output of `git rev-parse HEAD`. The agent chooses stable numeric IDs, supplies classifications, and keeps authorized evidence separate from its summary.

```json
{
  "version": 2,
  "base": "<full HEAD commit ID>",
  "branch": "atlas",
  "sources": {"81": "The engineering review moves to Thursday on 2027-01-07."},
  "times": {"57": "2027-01-07"},
  "labels": {"42": "Atlas"},
  "nodes": [{
    "id": 4102, "payload": "The engineering review moves to Thursday.",
    "source": 81, "time": 57,
    "metadata": {"priority": 0, "node_kind": 8, "durability": 3},
    "context": {"provenance": "Synthetic schedule", "labels": [42], "edges": []}
  }]
}
```

Success returns `status`, `base`, `commit` and `branch`. The new branch is `refs/heads/memoria/atlas` with status `pending`. HEAD, the index and the working tree stay unchanged. Retain the branch for validation and review. Capture never pushes or merges it. Errors return JSON on standard error and a nonzero exit.

### Lookup and correction

Run `memoria lookup refs/heads/memoria/atlas Atlas 1` in the same repository. In a clone, use the fetched branch or the returned commit ID. The final argument selects zero to three outgoing hops. To reproduce a historical answer, pin the full commit ID.

For a narrower search, send this JSON to `memoria query`.

```json
{"revision":"refs/heads/memoria/atlas","label":"Atlas","hops":1,"time":57,
 "filter":{"all":[{"equal":["node_kind",8]},{"between":["priority",0,1]}]}}
```

Time is an optional dictionary ID. Combine `all`, `any`, `equal`, `unknown` and inclusive `between` filters. Only [weighting dimensions](SEMANTICS.md) accept ranges. The pilot checks a complete revision in memory, accepts requests up to 1 MiB and returns up to 256 matching nodes.

To correct a reviewed record, start from its accepted revision and use a fresh branch name, the original node ID and `"replaces": true` with a complete replacement record. New evidence needs a new source ID. For a separate assertion, use a new node and a typed link such as `{"kind":"supersedes","target":4102}`.

## Inbound Contracts

### Attention and label changes

Use the same schema 2 capture envelope for a batch of new records, an attention update, a label rename or any combination. The following request defers node 7 until a Unix timestamp in seconds and renames label 42 while retaining its previous name as an alias.

```json
{"version":2,"base":"<full HEAD commit ID>","branch":"follow-up",
 "attention":{"7":{"deferred":1800000000}},"rename_labels":{"42":"Project Atlas"}}
```

Other attention values are `"active"`, `"dormant"`, `"dismissed"` and `"resolved"`. Use `memoria resurface REV LABEL UNIX_SECONDS` to request up to ten related dormant or due assertions, each with a match reason. Explicit lookup still returns every state. Neither operation changes a record.

### Snapshot and recovery

At the end of a task or session, run `memoria snapshot REV NAME` for the reviewed revision. This creates a new local Git tag under `refs/tags/memoria/` and returns the pinned commit and the Git tree ID of `note-data/`. Save the IDs separately. Back up that tag and its full reachable history to authorized private storage. A local tag alone is not a backup.

In a fresh clone containing the tag, run `memoria recover refs/tags/memoria/NAME TREE_ID`. Compare the returned commit with the saved commit before accepting recovery. This read-only check decodes the records, rebuilds the label postings in memory, compares them to the tracked postings and verifies the tree ID. It never rewinds the working branch. Decapod sessions and runtime databases require independent recovery.

`memoria verify BASE CANDIDATE` checks one pending capture against its exact parent. It reads Git objects without checkout and returns both commit IDs and the number of nodes. It rejects mixed changes, invalid graph references and loss of previous identities or evidence. Rerun against the current target before integration. Verification never advances a ref or grants publication authority.

The [CLI](../../../src/main.rs) accepts schema 2 capture requests, named lookup arguments and structured queries. Each node has a nonzero ID, payload, metadata map and context with provenance. Omission of an optional metadata field means unknown. Use the logical value for durability. The encoder handles its offset.

## Outbound Dependencies

Git provides object storage, refs and commit signing when enabled. Reads use local Git objects. The executable never fetches a supplied URL.

## Data Ownership

The agent supplies the authorized source, time, label IDs and relationship meanings. The Rust store derives postings from label assignments. A graph link has a kind and a target node ID.

## Failure Semantics

Reject a stale base, reused pending branch, invalid ID, oversized assertion or missing reference. Preserve the original request securely. Inspect the pending ref before retrying after an interruption. Resolve conflicts explicitly before resubmission.

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- CLI/RPC/protocol surfaces (2): `src/lib.rs`, `src/main.rs`
- Manifest authority path: `.decapod/managed/.manifest.json`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `698247f2af4b48f3d0abd0819699637ffa378863348a4148785e56d129ed888d`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `docs/` (1 files), `src/` (3 files), `tests/` (4 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
