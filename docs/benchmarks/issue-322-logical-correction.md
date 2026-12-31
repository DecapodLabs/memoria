# Long-note correction controls for #322

On macOS arm64, released Memoria 0.6.0 returned an obsolete value as current
when a query matched a continuation of a corrected note. The same failure
reproduced on accepted source `602156c` with a different note and value.
The [results](issue-322-logical-correction.json) identify the distributions,
accepted trees, sources, digests and regression counts.

## What the reader received

A writer saved a multilingual note to a disposable local Git origin. A fresh
clone read its first accepted revision, then published a linked correction.
Another clean clone queried the old value with a limit of one. The verifier
read `main` directly, checked the parent, graph edge and auxiliary bytes,
recomputed the record digests and ran `git fsck --full`. All observations
used one OS account. The writers remained unverified.

| Value position in the original | Raw match | Current fact before repair | Current fact after repair |
| --- | --- | --- | --- |
| First chunk | Historical root 1 | Corrected root 3 | Covered by the existing #243 control |
| Second chunk | Historical root 1 via chunk 2 | Obsolete chunk 2 | Corrected root 3 |
| Third chunk, both notes long | Historical root 1 via chunk 3 | Obsolete chunk 3 | Complete corrected root 4 |

The second-chunk failure persisted after rebuilding the index. On both
second-chunk stores the repair returned the complete correction through
`recall` and `resurface-context`. The portable regression also queries
the new value at byte offset 495 and compares all bytes of the replacement.
A historical read keeps the original. Dismissal, a small token budget and
restricted access each withhold the corrected value. Removing only its
auxiliary body makes an old-value query fail explicitly.

The first revision attempt on the first-chunk control omitted the required
record digest. The CLI refused it with `EXPECTED_PIN_INCOMPLETE` and the
accepted ref stayed fixed. Retrying with the digest from the pinned read
produced one correction. Neither a local pending draft nor a second store’s
note appeared in the accepted clone. An absent query and a fresh empty
store both returned `abstained`.

## Reproduce

Run the following from a checkout with Rust and Git. To reproduce the failure,
apply only the new test to `602156c`. The first assertion about the current
node receives 3 instead of 4. The same test passes on the repaired source.

```sh
cargo test --locked --test mcp_qualification_182 issue_322
cargo test --locked --test mcp_qualification_182 issue_182
cargo test --locked --test handoff_170 handoff_170_243_limit_one
```

Each command ran one test with zero failures or ignored tests on the
repaired source. Separately, six baseline tests ran across the four filters
in #322 on accepted source. This evidence concerns ordinary Git operations.
No IBM Bob Shell or Codex client participated in these controls. Both live
directions remain unqualified with zero of eight cold reads attempted.
