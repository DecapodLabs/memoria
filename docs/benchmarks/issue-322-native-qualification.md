# IBM Bob Shell and Codex CLI qualification controls (#322)

**Both directions remain unqualified.** No live host attempted any of the
eight planned cold reads. A required IBM Bob Shell login was unavailable.
The [machine-readable report](issue-322-native-qualification.json) keeps all
eight reads and 34 separate control slots at `not_run`. First-answer
correctness, interventions, source reads, elapsed time and cost for the
host trials are unknown.

A native CLI control exposed a release defect. When a search term occurs
only in the last chunk of a corrected note, both `recall` and
`resurface-context` can present the obsolete chunk as current. The index
rebuild reproduced the error. A query matching the first chunk returned
the expected correction.

## Reproduction results

These disposable, public test values are unrelated to the withheld agent
fixtures. The writer saved a multilingual note (P1) and a linked correction
(C1). Each term starts at byte offset 495. A fresh, single-branch clone of
the writer's local `main` supplied all reads. The expected current root came
from the correction receipt.

| Query | Raw match / matched chunk | Expected current root | Memoria 0.6.0 fact / item | Unmerged candidate fact / item |
| --- | --- | --- | --- | --- |
| Old term | 1 / 3 | 4 | 3 / 3, obsolete fragment | 4 / 4, full correction |
| New term | 4 / 6 | 4 | 6 / 6, truncated correction | 4 / 4, full correction |

Both runs of the reproduction on each binary gave the same result. The
JSON includes the second run's receipt digests and Git revisions. New
stores will have different commit IDs. Compare the relationships, node IDs
from each store's own receipts and complete UTF-8 contents.

The installed macOS arm64 executable matched the payload of the
[v0.6.0 release](https://github.com/DecapodLabs/memoria/releases/tag/v0.6.0).
The archive SHA-256 was
`957fc183ee58a958e55328b79ff5745776f9ba9477c3bd44d8214160608251b3`.
The release executable SHA-256 was
`67a816a1fd28ecc96354f9180aa8611c0b8221c0f1182a440df4fcba03f7921b`.

The failure also reproduced from [accepted source 602156c](https://github.com/DecapodLabs/memoria/commit/602156ccf18b89cb0e642ae047941de7ee3deb9f).
The [signed repair 9fb93e1](https://github.com/DecapodLabs/memoria/commit/9fb93e196889f60483c44de597fb4f816fed8d0d)
was on `agent/codex-bob322-eval/bugs_01mb5bth4606m8xw-mem322` at the time
of the observations. The two changed product files and the regression
test match the tested debug source byte for byte. The repair remained
unmerged. In the first Decapod 0.207.1 checks on that commit, the managed
container could not authenticate to the private coordination repository.
Host validation reported `MISSING_REQUIRED_PROOF_ADAPTER` for both required
tool directories and `publication_ready=false`. Neither check certified
the candidate for publication.

## Repeat with the installed CLI

Run in a subshell from `docs/benchmarks` with Git, jq and the desired
`memoria` executable on PATH. The commands create a disposable directory
and leave the local receipts there for inspection. This check requires
no account or shared remote.

```sh
(
set -eu
fixture="$PWD/issue-322-native-qualification.json"
work=$(mktemp -d "${TMPDIR:-/tmp}/memoria322.XXXXXXXX")
export HOME="$work" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=Control GIT_COMMITTER_NAME=Control
export GIT_AUTHOR_EMAIL=fixture@example.invalid GIT_COMMITTER_EMAIL=fixture@example.invalid
writer="$work/writer"
reader="$work/reader"
memoria init "$writer" > "$work/init.json"
jq .fixture.remember "$fixture" | memoria --store "$writer" remember > "$work/p1.json"
p1=$(jq -er '.node_ids[0]' "$work/p1.json")
jq --argjson id "$p1" '.fixture.revise + {target_id:$id}' "$fixture" |
  memoria --store "$writer" revise > "$work/c1.json"
c1=$(jq -er '.result.node_ids[0]' "$work/c1.json")
git clone --quiet --no-local --single-branch --branch main "$writer" "$reader"
test "$(git -C "$reader" rev-parse HEAD)" = "$(git -C "$writer" rev-parse main)"
git -C "$reader" fsck --full
for term in $(jq -r '.fixture.terms[]' "$fixture")
do
  jq -n --arg q "$term" '{query:$q,limit:1}' |
    memoria --store "$reader" recall > "$work/recall-$term.json"
  jq --arg q "$term" '.fixture.resurface + {query:$q}' "$fixture" |
    memoria --store "$reader" resurface-context > "$work/surface-$term.json"
  jq -n --arg q "$term" --argjson expected "$c1" --slurpfile f "$fixture" \
    --slurpfile r "$work/recall-$term.json" --slurpfile s "$work/surface-$term.json" '
      $r[0].evidence.remembered_facts[0] as $fact |
      $s[0].items[0] as $item |
      $f[0].fixture.revise.new_text as $text |
      {query:$q,expected:$expected,match:$r[0].matches[0].node_id,
       fact:$fact.node_id,item:$item.id,
       complete:($fact.payload==$text and $item.payload==$text)}'
done
printf 'Receipts in %s\n' "$work"
)
```

## Independent checks and limits

Three other stores used disposable local Git origins. The verifier checked
the accepted commits, parentage, supersession edge, source locators and
auxiliary bytes, recomputed record digests, and ran `git fsck --full`.
Omitting a required revision digest was rejected with
`EXPECTED_PIN_INCOMPLETE` before the accepted ref changed. Retrying with
the digest produced one correction. An empty store and an absent fact both yielded abstention.
A pending draft and a foreign store's record were absent from accepted
history. Neither an actor label nor a local commit verified writer identity.

An independent verifier compared both binaries on two identical accepted
stores and exercised three fresh variants on the candidate. The candidate
returned the full current text on both routes for long and short
corrections, including a store whose actual corrected root was 3. Both
dismissal and a zero token budget returned no items. Removing only the
corrected note's accepted auxiliary body caused both routes to exit 1
with `MISSING_OVERFLOW_DATA`. The report separates a local-only omission
from an omission that reached a disposable origin.

All six tests selected by [#322](https://github.com/DecapodLabs/memoria/issues/322)
passed on accepted source with Rust 1.100.1 on macOS arm64. None were
ignored. Counts, times and exact filters appear under
`accepted_source.regressions`. The matched Markdown and empty-store
comparisons in #172 remain separate from this native CLI control.
The [candidate regression](https://github.com/DecapodLabs/memoria/blob/9fb93e196889f60483c44de597fb4f816fed8d0d/tests/mcp_qualification_182.rs#L259)
first failed on accepted source and then passed with the repair.

The controls used one OS account on one device. The live Bob → Codex →
Bob and Codex → Bob → Codex cycles, host MCP, principal separation, and
two-device transfer still need their own evidence. This cohort contributes
no outcomes to the [Omnigent series](issue-212-omnigent-qualification.md).
