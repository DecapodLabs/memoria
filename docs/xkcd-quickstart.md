# First Task: Save Your First xkcd Comic & Recall It From Another Agent

Try Memoria in two minutes before installing anything locally. This walkthrough proves the core promise of Memoria: **one agent saves something you care about into your private Git repository, and a completely different agent recalls it later—even after the web page changes.**

---

## The 3-Step Walkthrough

1. Click the green **Install Memoria** button in the README. Create your own repository from the template and confirm **Private** before saving anything.
2. Tell an agent with web access and permission to write to that repository, “Fetch the latest xkcd comic and save it to `<github-org>/memoria`.”
3. In a fresh conversation with a different agent that can read the repository, ask, “Check `<github-org>/memoria`. What was that xkcd comic I saved about?”

`<github-org>` is your GitHub username or organization. You own the library. Either agent can act as librarian. Both Memoria and Decapod are daemonless tools invoked by agents. Memoria works independently—no background service, cloud account, or Decapod setup is required to run this workflow.

---

## What Good Output Looks Like (Fixed Example)

Because xkcd's homepage changes every few days, the example below uses a fixed classic comic (**xkcd #327**) so you can see the exact fields to expect without depending on today's comic.

### Step 2 — First Agent (Writer) Response

Your first agent should return:
- A **durable note reference** (the Memoria note ID and the committed Git SHA or branch/PR reference)
- The **numbered comic permalink** (not just `https://xkcd.com/`, which moves when a new comic is published)
- The **title** and a **concise description** grounded in the comic's readable text/alt-text
- The **publish state**—clearly stating whether the save is already visible on the default branch (`main`) or waiting in a **pending PR**

Example reply when committed directly to `main`:

```text
Saved xkcd #327 ("Exploits of a Mom") to `<github-org>/memoria` on `main`.

- Note ID: 327
- Commit: 9f3c2a1b... (default branch `main` — visible to fresh readers now)
- Permalink: https://xkcd.com/327/
- Captured: 2026-12-20T18:00:00Z
- Summary: A parent names their child "Robert'); DROP TABLE Students;--"
  to illustrate SQL injection against unsanitized school database inputs.
```

> **Pending PR vs. Default Branch (`main`):**
> If `<github-org>/memoria` has branch protection enabled (or your agent writes to a feature/pending branch such as `refs/heads/memoria/...`), the agent should report a **pending PR** (for example, `pr_awaiting_review` or `pr_awaiting_checks`). A pending PR is **not yet visible** to a fresh reader checking the default branch (`main`) until the PR is merged. See [DecapodLabs/memoria#127](https://github.com/DecapodLabs/memoria/issues/127) for protected-branch and private PR publication tracking.

### Step 3 — Second Agent (Fresh Reader) Response

In a brand-new conversation with a different agent (no shared chat history, no web lookup needed), the second agent reads `<github-org>/memoria` on `main`, cites the saved entry, and answers from it—even if xkcd's homepage has moved on to newer comics:

```text
From `<github-org>/memoria` (`main`, commit `9f3c2a1b...`, note ID `327`):

- Comic: xkcd #327 — "Exploits of a Mom" (https://xkcd.com/327/)
- Captured: 2026-12-20T18:00:00Z
- About: A joke about SQL injection in which a student's name contains
  a `DROP TABLE Students` payload that wipes the school's database when
  inputs are not sanitized.
```

---

## Capabilities, Permissions & Edge Cases in Plain Language

Different AI clients (mobile apps, web chat, desktop IDEs, terminal agents) have different permissions. Here is what each step actually needs:

| Action | Required Capability | What Happens If It Is Missing |
|---|---|---|
| **Fetch the latest xkcd comic** | **Web access** in the writing agent | The agent cannot fetch the page. It must tell you it cannot read the URL rather than guessing or inventing a summary. |
| **Save to `<github-org>/memoria`** | **Write permission** to your private GitHub repo (or a local checkout with push access) | A read-only client or denied write cannot publish to `main`. The agent must report the denied write and never claim the note was saved. |
| **Publish on protected `main`** | **PR merge permission** (or manual merge by you) | The write stays on a pending branch / open PR. A fresh reader on `main` will not see it until merged. |
| **Recall in a fresh conversation** | **Read permission** to the exact `<github-org>/memoria` repo | If pointed at the wrong repo, the agent finds no matching note and abstains. If read access is revoked, it fails cleanly and never discloses inaccessible data. |

### Five Edge Cases You Should Expect Memoria and Your Agent to Handle Honestly

1. **Bookmark without readable content:** If a page is paywalled, offline, or returns no readable body, save only the URL and note that content was unreadable. **Never invent a summary.**
2. **Denied write:** If the agent lacks push/write access (or tries to push to public `DecapodLabs/memoria`), the write is refused and the remote default branch remains unchanged.
3. **Pending PR:** A comic saved on a pending branch or open PR is isolated from `main`. A fresh reader checking `main` will not see it until the PR merges.
4. **Wrong repository:** Pointing the second agent at another repository returns no matching comic (`abstain` / `insufficient_evidence`) instead of guessing.
5. **Revoked read access:** If read access to `<github-org>/memoria` is revoked, recall fails cleanly without disclosing cached or inaccessible contents.

---

## What Is Automatically Verified vs. Real Client Capabilities

We separate deterministic automated verification from device-specific client behavior:

- **Verified automatically in CI (`tests/xkcd_quickstart_131.rs`):**
  Every commit runs an offline Rust integration suite ([DecapodLabs/memoria#131](https://github.com/DecapodLabs/memoria/issues/131)) using a synthetic xkcd feed whose `"latest"` comic advances from comic `N` to `N+1`:
  - Reader A saves comic `N` into an isolated template-like store, verifies idempotent retries do not create duplicate nodes, and publishes to `main`.
  - The synthetic homepage switches to comic `N+1`.
  - Fresh Reader B receives only a clean offline checkout of `main` (no network, no shared chat history) and recalls comic `N` with exact citation (note ID, commit SHA, canonical URL, title, timestamp).
  - Saving comic `N+1` afterwards remains distinct from comic `N`.
  - All five edge cases above (unreadable bookmark without fabricated summary, denied write, pending PR invisible on `main` until merged, wrong repository, and revoked read access) are asserted directly.
- **Not claimed as verified by this fixture:**
  This automated suite does **not** run on a physical iOS/Android phone or proprietary mobile app UI. Whether a specific mobile or web AI client can execute shell commands, fetch URLs, or push to a private GitHub repository depends on that client's own tool and GitHub connector permissions.

---

## Tested Local CLI Fallback

If your chat client cannot run tools or push to `<github-org>/memoria` directly, you can run the exact same workflow locally with the Memoria CLI after building once (`cargo build --release --locked`):

```bash
# 1. Validate the canonical comic URL offline (SSRF safety check; no network fetch)
memoria check-url "https://xkcd.com/327/"

# 2. Capture the comic into a pending branch
BASE=$(git rev-parse HEAD)
memoria capture <<EOF
{
  "version": 2,
  "base": "${BASE}",
  "branch": "xkcd-327",
  "sources": { "1": "https://xkcd.com/327/" },
  "times": { "1": "2026-12-20T18:00:00Z" },
  "labels": { "1": "xkcd" },
  "nodes": [{
    "id": 327,
    "payload": "xkcd #327: Exploits of a Mom — SQL injection joke about unsanitized student name input.",
    "source": 1,
    "time": 1,
    "metadata": { "importance": 2, "confidence": 3, "durability": 3 },
    "context": {
      "provenance": "Captured from xkcd #327 canonical page",
      "labels": [1],
      "edges": []
    }
  }]
}
EOF

# 3. Sync and publish to your private remote's default branch
memoria sync

# 4. In a fresh clone (second agent, offline), recall with grounded citations
memoria evidence HEAD "xkcd comic" 1797825600
memoria lookup HEAD xkcd 0
```

---

## Next Steps

- Ready to set up your local checkout and agent instructions? Continue to the [5-Minute Getting Started Guide](getting-started/) or [Installation & Setup](installation/).
- Curious how Memoria keeps your library independent of any single AI vendor? Read [The Interchangeable Librarian](interchangeable-librarian/).
- Want to see how Memoria handles private repos, redaction, and branch protection? See [Isolation, Privacy & Git Repos](isolation-and-privacy/).
