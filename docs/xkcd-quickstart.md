# First Task: Save the Latest xkcd & Recall It From Another Agent

This walkthrough demonstrates Memoria's core promise from a clean state: **one natural-language request sets up your store and saves what you care about, and a completely different agent recalls it later with zero shared chat history, cache, or web access.**

---

## Step 1: One Request to Save

In your first agent session (with web access and either a local shell or write permission to your private GitHub repository), send:

```text
Set up Memoria for me and save the latest xkcd.
```

### What Your Agent Does Automatically
1. **Checks environment and store (`memoria setup`):** Detects whether you already have a Memoria store, verifies privacy (blocking writes to public `DecapodLabs/memoria`), and reports any missing authorization.
2. **Initializes or provisions your private store:**
   - **Local-only:** Runs `memoria init <path>` (preserves any existing files, requires no GitHub account).
   - **Private GitHub repository:** Runs `memoria setup --provision-private` when `gh` is authenticated, or hands you the one-click [private template link](https://github.com/new?template_owner=DecapodLabs&template_name=memoria&visibility=private&name=memoria&owner=%40me) if browser consent is required.
3. **Saves grounded evidence (`memoria --store <path> remember`):** Stores the numbered comic permalink (`https://xkcd.com/<num>/`), title, readable text/alt-text, timestamp, and labels (`xkcd`, `comic`). Text longer than 240 UTF-8 bytes is automatically split into linked atomic records, and retries are deduplicated.
4. **Reports exact durability state:**
   - **`durable`** — verified on your private remote default branch (`main`); fresh readers can see it immediately.
   - **`local`** — committed to local `HEAD` with no remote push (fully readable locally and in offline clones).
   - **`pending`** — committed to a pending branch or open PR; not yet visible on remote `main` until merged.

### Observed Clean-Room Output (`v0.1.0`)

Captured from a standalone `memoria` binary running with `PATH=/usr/bin:/bin` (no Cargo, no Decapod, no sibling checkout) against live **xkcd #3339 ("Monthly")**:

```json
{
  "status": "ok",
  "durability_state": "local",
  "node_ids": [1],
  "chunks": 1,
  "provenance": "https://xkcd.com/3339/",
  "source": "xkcd #3339 (https://xkcd.com/3339/)",
  "retry_safe": true,
  "human_decision_required": false
}
```

---

## Step 2: Independent Recall From a Fresh Agent

Later—after xkcd's homepage has moved on to newer comics—open a completely different agent session with **no shared chat history, no local cache, and no live web access**, and ask:

```text
What was that comic I saved?
```

### What the Second Agent Does
Runs `memoria --store <path> recall What was that comic I saved` against the committed revision.

### Observed Clean-Room Output (`v0.1.0`)

From a brand-new `git clone` in an isolated directory with `PATH=/usr/bin:/bin` and zero network access:

```json
{
  "status": "ok",
  "offline": true,
  "matches": [
    {
      "node_id": 1,
      "provenance": "https://xkcd.com/3339/",
      "source": "xkcd #3339 (https://xkcd.com/3339/)",
      "labels": ["xkcd", "comic"],
      "text": "xkcd #3339: Monthly: I don't see why they say to do a test restore from backup so often. A lot of the time it doesn't work and we lose everything!"
    }
  ]
}
```

---

## Client Capabilities & Honest Boundaries

| Client Capability | What Works | What Happens If Missing |
|---|---|---|
| **Shell + standalone `memoria` binary** | Full offline `init`, `setup`, `remember`, `recall`, `revise`, `provenance`, `recover-store`, `sync` | If `memoria` is not installed yet, see [Installation & Setup](installation.md). |
| **Authenticated `gh` CLI** | Automatic private repo provisioning (`memoria setup --provision-private`) and protected-branch PR fallback | Agent provides the one-click private GitHub template URL or initializes a local-only store. |
| **Web access (writer only)** | Fetches the numbered comic URL and readable alt-text | Writer abstains and states it cannot read the URL instead of inventing a summary. |
| **Read-only fresh client (reader)** | Clones or reads committed `main` and runs offline `memoria recall` | If access is revoked or the store has no matching note, Memoria returns `"status": "abstained"` and never guesses. |
