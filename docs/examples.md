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
