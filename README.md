# Memoria

[![🦀 Decapod](https://img.shields.io/badge/🦀%20Decapod-v0.196.1-dc2626)](https://github.com/DecapodLabs/decapod)

*memoria... memoria... memoria... (come as you are)*

A Git-native, agent-curated second brain, governed by [Decapod](https://github.com/DecapodLabs/decapod).

Open tabs, bookmarks, unread emails, saved posts, Slack messages, notes. We keep collecting information we intend to revisit, only to lose it in the collection itself.

Memoria is an open-source repository template for your own private knowledge base. Bring your existing agent and feed it the things you come across. Let it catalogue, connect, index and retrieve them when they matter.

## The idea

- Your knowledge lives in a repository you own, with versioned history and periodic snapshots.
- Your agent handles capture, cataloguing and retrieval, with source provenance and temporal search.
- Information moves between active and dormant attention without being forgotten merely because it is old.
- Decapod governs the work across agents and sessions; Memoria owns the personal knowledge experience.
- Search indexes are rebuildable. No mandatory hosted service, model provider or subscription.

The intended workflow is simple: use the public template to create your own private repository, initialize Decapod, and start talking to your preferred agent.

**The agent is replaceable. Your memory persists.**

## Local schema 2 pilot

Use a private repository. Public template generation and release validation remain pending. The Rust executable reads one JSON request on stdin for `capture` or `query`. Errors return JSON on stderr and a nonzero exit. Agents supply classifications, source permissions and stable nonzero numeric identifiers. Memoria validates the result. It does not infer meaning from text or fetch sources.

Run `memoria capture` from the repository root with the exact current HEAD commit ID as `base`. The following example is synthetic.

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

The command creates a **pending** local branch named `memoria/atlas` and returns its commit ID. It leaves HEAD, the working tree and index alone. No push or merge occurs. Keep the branch for review under the repository's normal custody, validation and merge rules. A correction uses the reviewed base, a fresh branch name, the original node ID and `"replaces": true` with a complete replacement record. Use a new dictionary ID for changed source evidence. Use edges such as `{"kind":"supersedes","target":4101}` to link another existing node or a node in the same batch.

From a clone containing that branch, use `memoria lookup origin/memoria/atlas Atlas 1` to resolve the numeric label and follow one outgoing hop. Substitute an exact Git commit for a historical read. The final argument accepts 0–3 hops. For additional predicates, send JSON to `memoria query`.

```json
{"revision":"HEAD","label":"Atlas","hops":1,"time":57,
 "filter":{"all":[{"equal":["node_kind",8]},{"between":["priority",0,1]}]}}
```

Filters also accept `any` and `{"unknown":"confidence"}`. Time is an optional dictionary ID. Ranges are inclusive on weighting dimensions. See [the field table](.decapod/managed/specs/SEMANTICS.md) for logical values. The pilot validates a full revision in memory and returns at most 256 matching nodes. It targets small repositories. Run the Rust journey fixture in `tests/journey.rs` for the complete capture and recovery example.
