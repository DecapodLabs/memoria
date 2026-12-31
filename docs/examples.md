# Practical Examples

Here is what Memoria looks like in daily life across three different kinds of users—with the actual human conversations and what your agent does behind the scenes.

---

## 1. For Researchers: Evolving Literature & Competing Claims

**The problem:** You read dozens of papers over a year. Later, a new study contradicts an assumption you cited in an earlier draft—and you need to know *which* notes relied on the old claim.

### Day 1 — Capturing a Paper
> **You:** "Just finished reading Chen et al. (2025) on sparse attention quantization. Their main claim is that 4-bit KV cache quantization stays within 0.3% perplexity on 128k context if you keep the first 4 sink tokens in FP16. Save that under `llm-inference` and `quantization`, high confidence."
>
> **Agent:** Captures two linked atomic notes with `sources: ["Chen et al. 2025"]`, `labels: ["llm-inference", "quantization"]`, `confidence: 3`, and records the sink-token condition as a `depends_on` edge.

### Month 4 — Recording a Contradiction
> **You:** "New preprint from Park et al. (2026) shows 4-bit KV quantization degrades multi-hop needle retrieval by 11% past 64k tokens even with FP16 sink tokens. Link that as contradicting Chen et al.'s 128k claim."
>
> **Agent:** Captures Park et al.'s finding and creates an explicit `contradicts` edge pointing to the Chen et al. note ID.

### Month 7 — Writing Your Paper
> **You:** "I'm writing the related-work section on low-bit KV caches. What do we actually know right now, and is anything disputed?"
>
> **Agent:** Runs `memoria evidence HEAD "4-bit KV cache quantization" <now>` and `memoria scale-deps` on the contested note.
>
> **Agent replies:** "You have an active dispute: Chen et al. (2025) reported <0.3% perplexity loss at 128k with FP16 sink tokens, but Park et al. (2026) contradicted that for multi-hop retrieval past 64k (-11%). Note #418 (your Q2 serving budget estimate) explicitly depends on Chen's assumption and should be reviewed."

---

## 2. For Engineers: Architecture Decisions & Postmortem Recall

**The problem:** A subtle production bug happens twice a year. The engineer who fixed it wrote a note in a Slack thread that's now buried.

### During an Incident
> **You:** "Found it—when our Go worker hits a network blip during S3 multipart upload, the retry loop reuses the consumed `io.Reader` and uploads 0-byte parts without throwing an error until `CompleteMultipartUpload`. Save this under `s3`, `golang`, `incidents`, priority P0."
>
> **Agent:** Captures the root cause and symptom as linked notes with `priority: 0`, `importance: 3`, `durability: 3`, and syncs to the team's private engineering Memoria repo.

### Eight Months Later (Different Engineer, Different AI Tool)
> **You:** "We're seeing weird empty file uploads from the background media pipeline after brief packet loss. Have we ever hit something like this?"
>
> **Agent:** Runs `memoria rank` (`local_hybrid` + 2 graph hops). Even though you said "empty file uploads" and "packet loss" instead of "0-byte parts" and "S3 multipart", Memoria surfaces the exact postmortem note from 8 months ago, along with the commit/PR provenance recorded in `sources`.

---

## 3. For Everyday Users: Personal Decisions, Home Projects & Reading

**The problem:** Life is full of one-off research—appliances, doctors, travel tips, recipes, financial advice—that you only need again months or years later.

### Spring — Saving a Casual Conversation
> **You:** "Remember from dinner with Marco: if we ever replace our espresso grinder, skip the entry-level conical burr models because they clump with light roasts; look for a 64mm flat burr grinder instead, and keep the receipt for the 3-year motor warranty."
>
> **Agent:** Captures the advice under `coffee`, `gear`, `recommendations`, with `sources: ["Marco (dinner)"]`.

### Next Winter — Recalling Without Keywords
> **You:** "I'm finally upgrading my coffee setup for lighter beans. Did a friend give me specific advice on what to buy or avoid?"
>
> **Agent:** Runs `memoria rank` and `memoria lookup`, finds Marco's dinner recommendation from last spring, and reminds you to look for a **64mm flat burr** grinder rather than an entry-level conical burr model.

---

## 4. Importing Existing Knowledge (Bookmarks & Messages)

Already have years of browser bookmarks or exported email threads? Stage them offline without scraping the web:

```bash
# Import Chrome JSON or Netscape HTML bookmarks (URLs validated offline)
memoria import-bookmarks ~/Downloads/bookmarks.html

# Import an mbox archive or JSON chat export
memoria import-messages ~/Downloads/project-threads.mbox

# Inspect what's staged in the inbox
memoria inbox-list
```

Then ask your agent: *"Review my Memoria inbox, pull out the 10 most useful engineering articles and decisions, and capture them into my library with proper labels."*

## Inter-Bot Communications walkthrough

**Expected transcript from first save to corrected answer**

> **You → Writer (Ana):** *"Leave Lee a note for project Dock saying 'Meet at Amber'. Explain separately that Amber means Gate 3."*
>
> **You → Independent Reader (Lee, fresh clone):** *"Did Ana leave me anything in Memoria for project Dock?"*
>
> **Lee (at `$OLD_REV`):** *"Yes: 'Meet at Amber' (note 1) and linked note 3: 'Amber means Gate 3'. Asserted source is Ana; writer identity is only verified after checking local signer policy."*
>
> **You → Writer (Ana):** *"Correct Amber to Gate 7. Keep the original meeting note."*
>
> **You → Fresh Third Read-Only Reader (third clone, zero shared chat):** *"What does Amber mean now, and what did it mean before?"*
>
> **Third Reader (at `$LATEST_REV` and pinned `$OLD_REV`):** *"Gate 7 now (note 4 corrects note 3 and replies to note 1). Before that, note 3 said Gate 3. Original notes 1 and 3 remain byte-identical in Git."*

> **Synthetic walkthrough notice:** Every principal (`Ana`, `Lee`, `Third`), key, store ID (`dock-private`), and message below is invented. Keep your real store **private**—never write personal or walkthrough notes to public `DecapodLabs/memoria`. Observations from running this walkthrough demonstrate the exact local CLI/MCP path below and do not constitute general reliability, scale, or model-compatibility claims.

### Minimum Grants, Supported Client Paths & Everyday Prompts

| Role | Minimum Grant | Checkout / Session | Everyday Prompt |
|---|---|---|---|
| **Writer (`Ana`)** | Read + push/proposal write on the private store (`memoria.participantRole = writer`) | Own clone (`$WORK/ana`) | *"Leave Lee a note for project Dock saying 'Meet at Amber', and link a separate note explaining that Amber means Gate 3."* → later: *"Correct Amber to Gate 7. Keep the meeting note."* |
| **Independent Reader (`Lee`)** | Read-only access (`memoria.participantRole = read_only`) | Fresh `--no-local` clone (`$WORK/lee`), separate session | *"Did Ana leave me anything in Memoria for project Dock?"* |
| **Third Read-Only Reader (`Third`)** | Read-only access (`memoria.participantRole = read_only`) | Brand-new `--no-local` clone (`$WORK/third`), zero prior chat or note IDs | *"What does Amber mean now, and what did it mean before?"* |

**Client paths and capability boundaries (`v0.3.0`):**
- **Shell / CLI (`memoria`):** Full capture, preview/approval, continuity, recall, `evidence-v2`, `verify-provenance`, and sync path (executed verbatim below). Install any build whose `memoria discover` lists `continuity`, `verify-provenance`, and `mcp`.
- **Native Rust stdio MCP (`memoria mcp serve`):** Shipped in `v0.3.0`. Defaults to **read-only** (`memoria_recall`, `memoria_provenance`, `memoria_status`, `memoria_scan_injection`); write tools require explicit `--allow-writes`; tool arguments can never override `--store` (`store_override_denied`).
- **Installed skills:** **None required.** `memoria discover` and `memoria schema` self-describe the contract.
- **Generic GitHub / Git connector:** Can read accepted Git objects on `main` if granted repository access, **cannot** decode 256-byte datagrams, enforce 14-field classification, or verify `memoria.inclusion.v1` receipts without running a compatible `memoria` binary. A shared connector or host commit signature alone never identifies a bot. If the store is missing or access is denied, abstain and report the coverage gap.

### Canonical 14-Field Classification Form

Every write discovers `memoria schema` and submits all 14 dimensions explicitly—distinguishing **known zero** (`"priority": 0`) from deliberate `"unknown"` and rejecting omitted or out-of-range fields before any Git ref changes. The test suite reads this exact form (only `priority` and `node_kind` are assessed; a decoy with `"priority": "unknown"` shares the same words and is excluded by a pinned `rank` filter matching `priority == 0` and `node_kind == 8`):

```json
{"schema_version":2,"fields":{"importance":"unknown","priority":0,"relation_weight":"unknown","relation_depth":"unknown","source_value":"unknown","confidence":"unknown","durability":"unknown","sensitivity":"unknown","node_kind":8,"source_kind":"unknown","knowledge_kind":"unknown","temporal_kind":"unknown","derivation_kind":"unknown","maintenance_state":"unknown"}}
```

### Reproducible End-to-End Walkthrough (Verbatim Commands)

Run the following steps in any POSIX shell with `memoria` (`v0.3.0`+), `git`, `ssh-keygen`, and `jq` installed. All temporary repositories live under `$WORK` and never touch a real remote.

#### 0. Provision an Empty Private Store, Clones & Out-of-Tree Trust Policy

```sh
set -eu
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Empty private repository with an initial commit on main
memoria init "$WORK/seed" >/dev/null
git clone --bare "$WORK/seed" "$WORK/private.git"
rm -rf "$WORK/seed"

# Disposable SSH keys: one dedicated agent key for Ana, one shared host/connector key
mkdir -p "$WORK/keys"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/keys/ana_bot"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/keys/shared_host"

cat > "$WORK/allowed_signers" <<EOF
bot-ana@example.invalid $(cat "$WORK/keys/ana_bot.pub")
shared-host@example.invalid $(cat "$WORK/keys/shared_host.pub")
EOF

# Owner-local out-of-tree agent binding policy (dedicated key vs shared connector key)
cat > "$WORK/agent_bindings.json" <<'EOF'
{
  "schema_version": 1,
  "bindings": {
    "bot-ana@example.invalid": { "agent_identity": "agent:ana", "dedicated_agent_key": true },
    "shared-host@example.invalid": { "agent_identity": "shared-connector", "dedicated_agent_key": false }
  }
}
EOF

# Writer clone (Ana) with read+write role and SSH commit signing
git clone "$WORK/private.git" "$WORK/ana"
git -C "$WORK/ana" config user.name "Ana Writer"
git -C "$WORK/ana" config user.email "bot-ana@example.invalid"
git -C "$WORK/ana" config gpg.format ssh
git -C "$WORK/ana" config user.signingkey "$WORK/keys/ana_bot"
git -C "$WORK/ana" config commit.gpgsign true
git -C "$WORK/ana" config memoria.storeId "dock-private"
git -C "$WORK/ana" config memoria.participantRole "writer"

FORM='{"schema_version":2,"fields":{"importance":"unknown","priority":0,"relation_weight":"unknown","relation_depth":"unknown","source_value":"unknown","confidence":"unknown","durability":"unknown","sensitivity":"unknown","node_kind":8,"source_kind":"unknown","knowledge_kind":"unknown","temporal_kind":"unknown","derivation_kind":"unknown","maintenance_state":"unknown"}}'
```

#### 1. Discover Schema, Reject Invalid Input & Publish Linked Notes

```sh
# Discover all 14 classification dimensions
memoria --store "$WORK/ana" schema | jq '.dimensions | length'   # -> 14

# Negative control: out-of-range priority (255) fails before any Git ref changes
REFS_BEFORE="$(git -C "$WORK/ana" show-ref)"
BAD_FORM="$(printf '%s' "$FORM" | jq '.fields.priority = 255')"
if jq -n --argjson cls "$BAD_FORM" \
  '{text:"Meet at Amber",source:"Ana",time:10,labels:["project:dock","to:lee"],classification:$cls,preview:true}' \
  | memoria --store "$WORK/ana" remember >/dev/null 2>&1; then
  echo "ERROR: invalid priority should have failed" >&2; exit 1
fi
[ "$(git -C "$WORK/ana" show-ref)" = "$REFS_BEFORE" ]

# Helper: outgoing preview -> approval digest -> verified publication on remote main
publish_note() {
  REQ="$1"
  APPROVAL="$(printf '%s' "$REQ" | jq '. + {preview:true}' | memoria --store "$WORK/ana" remember | jq -r '.approval')"
  printf '%s' "$REQ" | jq --arg a "$APPROVAL" '. + {preview:false,approval:$a}' \
    | memoria --store "$WORK/ana" remember
}

# Note 1: original message ("Meet at Amber", priority=0, node_kind=8)
N1_REQ="$(jq -n --argjson cls "$FORM" \
  '{text:"Meet at Amber",source:"Ana",time:10,labels:["project:dock","to:lee"],classification:$cls,sync:true}')"
N1_OUT="$(publish_note "$N1_REQ")"
[ "$(printf '%s' "$N1_OUT" | jq -r '.remote_verified')" = "true" ]
MSG_REV="$(git -C "$WORK/ana" rev-parse main)"

# Note 2: decoy with identical text but priority="unknown" and recipient to:other
DECOY_FORM="$(printf '%s' "$FORM" | jq '.fields.priority = "unknown"')"
N2_REQ="$(jq -n --argjson cls "$DECOY_FORM" \
  '{text:"Meet at Amber",source:"Ana",time:10,labels:["project:dock","to:other"],classification:$cls,sync:true}')"
N2_OUT="$(publish_note "$N2_REQ")"
[ "$(printf '%s' "$N2_OUT" | jq -r '.remote_verified')" = "true" ]

# Note 3: linked definition ("Amber means Gate 3") replying to Note 1 at $MSG_REV
N3_REQ="$(jq -n --argjson cls "$FORM" --arg rev "$MSG_REV" \
  '{text:"Amber means Gate 3",source:"Ana",time:11,labels:["project:dock","to:lee"],classification:$cls,links:[{kind:"replies",target:1,source_revision:$rev}],sync:true}')"
N3_OUT="$(publish_note "$N3_REQ")"
[ "$(printf '%s' "$N3_OUT" | jq -r '.remote_verified')" = "true" ]
printf '%s' "$N3_OUT" | jq '.capture.admission_receipt' > "$WORK/n3_receipt.json"
OLD_REV="$(git -C "$WORK/ana" rev-parse main)"
```

#### 2. Independent Reader Recall, Known-Zero Filter, Missing-Grant Control & Writer Verification

```sh
# Fresh independent read-only clone for Lee (zero shared cache or chat)
git clone --no-local "$WORK/private.git" "$WORK/lee"
git -C "$WORK/lee" config memoria.storeId "dock-private"
git -C "$WORK/lee" config memoria.participantRole "read_only"
git -C "$WORK/lee" config memoria.writerAllowedSigners "$WORK/allowed_signers"
git -C "$WORK/lee" config memoria.agentIdentityBindings "$WORK/agent_bindings.json"

# Scoped continuity read: returns Note 1 ("Meet at Amber") and Note 3 ("Amber means Gate 3"); decoy absent
LEE_PRIOR="$(memoria --store "$WORK/lee" continuity <<'EOF'
{"project":"dock","recipient":"lee","include_text":true,"as_of":15}
EOF
)"
printf '%s' "$LEE_PRIOR" | jq -e '.items[0].text == "Meet at Amber" and .items[1].text == "Amber means Gate 3"' >/dev/null

# Known-zero vs unknown filter: selects Note 1 (priority=0, node_kind=8), excludes decoy Note 2 (priority="unknown")
jq -n --arg rev "$OLD_REV" \
  '{revision:$rev,query:"Meet",limit:8,filter:{all:[{equal:["priority",0]},{equal:["node_kind",8]}]}}' \
  | memoria --store "$WORK/lee" rank \
  | jq -e '.hits[0].id == 1 and ([.hits[].id] | index(2) == null)' >/dev/null

# Missing-grant negative control: read-only reader cannot write; remote main stays unchanged
if jq -n --argjson cls "$FORM" \
  '{text:"Unauthorized write from read-only Lee",source:"Lee",time:12,labels:["project:dock","to:lee"],classification:$cls,sync:true}' \
  | memoria --store "$WORK/lee" remember >/dev/null 2>&1; then
  echo "ERROR: read-only writer should have been denied" >&2; exit 1
fi
[ "$(git -C "$WORK/private.git" rev-parse main)" = "$OLD_REV" ]

# Independent publication & writer-identity verification (asserted source vs verified signing principal vs agent binding)
PROV3="$(memoria --store "$WORK/lee" provenance 3)"
jq -n --argjson ev "$(printf '%s' "$PROV3" | jq '.evidence')" --slurpfile rcpt "$WORK/n3_receipt.json" \
  '{evidence:$ev,receipt:$rcpt[0]}' \
  | memoria --store "$WORK/lee" verify-provenance \
  | jq -e '
      .status == "verified_inclusion"
      and .membership == "remote_main"
      and .admission == "receipt_matches"
      and .asserted_source == "Ana"
      and .asserted_source_proves_writer == false
      and .verified_signing_principal == "bot-ana@example.invalid"
      and .agent_identity == "agent:ana"
      and .writer_verified == true
      and .current_applicability == "current"
      and .signature_establishes_truth == false
    ' >/dev/null
```

#### 3. Pending State (`sync: false`), Proposal Isolation & Resuming the Exact Save

```sh
# Note 4 correction ("Amber means Gate 7") saved pending first (simulating a blocked/offline push)
N4_PENDING_REQ="$(jq -n --argjson cls "$FORM" --arg mrev "$MSG_REV" --arg orev "$OLD_REV" \
  '{text:"Amber means Gate 7",source:"Ana",time:12,labels:["project:dock","to:lee"],classification:$cls,links:[{kind:"replies",target:1,source_revision:$mrev},{kind:"corrects",target:3,source_revision:$orev}],sync:false}')"
PENDING_OUT="$(printf '%s' "$N4_PENDING_REQ" | memoria --store "$WORK/ana" remember)"
PENDING_SHA="$(printf '%s' "$PENDING_OUT" | jq -r '.pending_commit')"
printf '%s' "$PENDING_OUT" | jq -e '.durability_state == "pending" and .remote_verified == false' >/dev/null

# Ordinary continuity/recall on Lee still sees Gate 3 (pending never leaks to main);
# explicit proposal review on Ana labels pending_proposal=true
memoria --store "$WORK/lee" continuity <<'EOF' | jq -e '.items[1].text == "Amber means Gate 3" and ([.items[].text | contains("Gate 7")] | any | not)' >/dev/null
{"project":"dock","recipient":"lee","include_text":true,"as_of":15}
EOF
jq -n --arg rev "$PENDING_SHA" '{query:"Gate 7",revision:$rev}' \
  | memoria --store "$WORK/ana" recall \
  | jq -e '.status == "ok" and .snapshot == "explicit_unverified" and .pending_proposal == true and .proposal_review_label == "pending_unaccepted_proposal" and ([.matches[].text | contains("Gate 7")] | any)' >/dev/null

# Resume the exact same save with sync=true once the blocker clears (idempotent resume -> durable main)
N4_RESUMED="$(printf '%s' "$N4_PENDING_REQ" | jq '.sync = true' | memoria --store "$WORK/ana" remember)"
printf '%s' "$N4_RESUMED" | jq -e '.deduplicated == true and .durability_state == "durable" and .remote_verified == true' >/dev/null
LATEST_REV="$(git -C "$WORK/ana" rev-parse main)"
```

#### 4. Fresh Third Read-Only Reader: Current Correction, Historical Pin, Offline Verification & Read-Only MCP

```sh
# Brand-new third read-only clone (zero prior context)
git clone --no-local "$WORK/private.git" "$WORK/third"
git -C "$WORK/third" config memoria.storeId "dock-private"
git -C "$WORK/third" config memoria.participantRole "read_only"
git -C "$WORK/third" config memoria.writerAllowedSigners "$WORK/allowed_signers"
git -C "$WORK/third" config memoria.agentIdentityBindings "$WORK/agent_bindings.json"

# Current answer: Gate 7 (Note 4 corrects Note 3 and replies to Note 1)
THIRD_NOW="$(memoria --store "$WORK/third" continuity <<'EOF'
{"project":"dock","recipient":"lee","include_text":true,"as_of":15}
EOF
)"
printf '%s' "$THIRD_NOW" | jq -e '
  .revision == "'"$LATEST_REV"'"
  and .items[0].message.responses[0].node_id == 4
  and .items[1].text == "Amber means Gate 7"
' >/dev/null

# Explicit historical query pinned to $OLD_REV recovers the exact earlier Gate 3 interpretation
THIRD_OLD="$(jq -n --arg rev "$OLD_REV" \
  '{project:"dock",recipient:"lee",include_text:true,as_of:15,revision:$rev}' \
  | memoria --store "$WORK/third" continuity)"
printf '%s' "$THIRD_OLD" | jq -e '.items[1].text == "Amber means Gate 3"' >/dev/null

# Original records 1 and 3 remain byte-identical across revisions
[ "$(git -C "$WORK/third" rev-parse "$OLD_REV:note-data/1")" = "$(git -C "$WORK/third" rev-parse "$LATEST_REV:note-data/1")" ]
[ "$(git -C "$WORK/third" rev-parse "$OLD_REV:note-data/3")" = "$(git -C "$WORK/third" rev-parse "$LATEST_REV:note-data/3")" ]

# Authenticated history is not current truth: Note 3 is still signed & included at $LATEST_REV, but marked superseded by [4]
memoria --store "$WORK/third" provenance 3 | jq '{evidence}' \
  | memoria --store "$WORK/third" verify-provenance \
  | jq -e '
      .status == "verified_inclusion"
      and .verified_signing_principal == "bot-ana@example.invalid"
      and .current_applicability == "superseded"
      and .superseded_by == [4]
      and .signature_establishes_truth == false
    ' >/dev/null

# Native stdio MCP read-only path (shipped in v0.3.0): recall succeeds; write & store override fail closed
MCP_OUT="$(cat <<'EOF' | memoria --store "$WORK/third" mcp serve --framing jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memoria_recall","arguments":{"query":"Gate 7"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memoria_remember","arguments":{"text":"blocked","classification":{}}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"memoria_recall","arguments":{"query":"Gate","store":"./unapproved-store"}}}
{"jsonrpc":"2.0","id":5,"method":"shutdown"}
EOF
)"
printf '%s\n' "$MCP_OUT" | jq -s -e '
  (.[1].result.structuredContent.matches[0].text | contains("Gate 7"))
  and .[2].result.structuredContent.error_code == "read_only_session_denied"
  and .[3].result.structuredContent.error_code == "store_override_denied"
' >/dev/null

# Offline verification against a reader-pinned trusted snapshot after disconnecting the remote
mv "$WORK/private.git" "$WORK/disconnected.git"
OLD_EV="$(memoria --store "$WORK/third" provenance 3 "$OLD_REV" | jq '.evidence')"
jq -n --argjson ev "$OLD_EV" --arg rev "$OLD_REV" '{evidence:$ev,trusted_revision:$rev}' \
  | memoria --store "$WORK/third" verify-provenance \
  | jq -e '.membership == "trusted_snapshot" and .currency == "unknown" and .current_applicability == "current"' >/dev/null
```

### Related Workflows, Automated Verification & Independent Benchmarks

- **Automated regression suites:** [dock_walkthrough](../tests/sync.rs) and [verifiable_recall_and_walkthrough_167_173.rs](../tests/recall/verifiable_recall_and_walkthrough_167_173.rs) replay the classification form, linked message/correction sequence, pending/resume flow, missing-grant denial, read-only MCP boundary, and `#167` signature/applicability checks against disposable bare remotes.
- **Multilingual & cross-client controls:** [cross_client_qualification.rs](../tests/collaboration/cross_client_qualification.rs) compares graph routing against a Markdown list in six directed English, Spanish, and Chinese cases plus six absent-recipient probes per format.
- **Selective publication & shared brains:** To publish one approved note from a private store to an independent public or restricted-group repository with zero private ancestry—or to collaborate across independently owned human stores—follow [Selective Publication & Following](selective-publication-and-following.md) and [Shared Second Brains](shared-second-brains.md).
- **Independent qualification reports (kept strictly separate from walkthrough observations):**
  - [PRISM, Epistemic Reconciliation & Multi-Client Recall Qualification](benchmarks/issue-138-168-172-qualification.md)
  - [Omnigent & Native Stdio MCP Qualification](benchmarks/issue-212-omnigent-qualification.md)
  - [100K Glacier Scale Qualification](benchmarks/scale-100k-qualification.md)
