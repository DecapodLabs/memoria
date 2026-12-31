# Cold correction pilot (#138)

**Keep ordinary retrieval available.** It recovered the correction but put the superseded decision first on every current query. The old decision displaced the dissent against automatic restart. Retrieval of a relevant passage does not establish that an answer reflects the latest decision.

## Design

The frozen design (SHA-256 fed10f9bf9f6639d239f065ff3a19d95817dc6570b621a3b4d90ae24b7093654) sets the expected sources, forbidden text, k=5 and 8,192-byte response ceiling. A writer captures ten synthetic dated documents and later appends one correction. A separate CLI process sees the query and Git revision, without target record IDs. For each trial the historical snapshot precedes correction. The larger corpora add botanical records. The last fixture migrates to Glacier with 4,096 sealed and four active records. Fixed Git identity, dates and order replace randomness.

For the current capture contract each synthetic record supplies all 14 dimensions as explicit `unknown` values. The earlier baseline used the legacy capture format at [42e96fd](https://github.com/DecapodLabs/memoria/tree/42e96fda69c01b2d5ffbbaa5111e1fee02ef6b22/tests/qualification138).

Follow the [source checkout and build steps](../../docs/benchmarks/issue-138-168-172-qualification.md) for the archived pilot. In that checkout, run `python3 -B tests/qualification138/measure.py "$PWD/target/release/memoria" --baseline-only` with the resulting CLI. Remove the flag to include the candidate transformation. This is a retrieval probe, with no LLM answer or user attribution assessment. PRISM takes a supplied history with validity intervals and reason kinds. Its transformation cost excludes assembling that input and cannot establish faster storage or ranking. The negative test in tests/cold_prism.rs independently supplies denied, revoked, future and replayed generated evidence without the target question containing an ID.

## Historical baseline

Five new local stores on macOS arm64, local hybrid CLI 0.1.0 executable SHA-256 2d46d265ec4a8ac492e4b2303e6c040c26f48739e3708caacf5074a7661fa433. The installed binary's source commit was unverified. These are baseline observations only. Every returned passage matched the cited ID and dated text verbatim. All 30 historical requests reached 5/5. All 120 current requests reached 4/5 in the same order (1, 2, 3, 11, 4). Adding records neither repaired nor worsened the miss.

|Size|Revision prefix|First ms p50/p95|Repeat ms p50/p95|Capture delta ms|Full bytes|Estimated tokens|
|---:|---|---:|---:|---:|---:|---:|
|10|0347e682|118/131|114/120|83|3397|850|
|11|1d192f7e|114/123|118/130|71|3423|856|
|2000|740c970c|130/156|131/136|276|3434|859|
|2001|6d07afbe|131/150|130/141|81|3434|859|
|4100|9f753656|202/333|199/213|395|1909|478|

First denotes the first call per store revision. Repeat columns are medians across stores of within-store nearest-rank percentiles for five subsequent calls. Each call starts a fresh process, without flushing OS caches. Capture delta is median total capture time since the previous size, excluding migration. Peak child RSS across the entire Git and CLI run was 10,190,848 bytes. Glacier reported 146,869 bytes read and one inflated block per query. The flat path exposed no comparable I/O counters. Estimated tokens use ceiling(bytes / 4), including the entire serialized response.

These historical baseline measurements alone establish no personalization effect. The comparison reports retrieval behavior and excludes model-generated answers.

## Paired classification pilot

At commit `362503d`, the Linux arm64 debug CLI from the Decapod proof had SHA-256
`b3a9be70fd436033fdfe881bf3e1636789f8d2297935368ecddf17a2bdf5eb92`.
Run the command above without the baseline flag. Five new offline stores used
Git 2.56.1 and Python 3.12.3. Each arm made six calls per revision per store.

Both arms returned all five historical targets in all 30 historical calls.
After correction, rank recovered four of five in all 120 calls (1, 2, 3, 11, 4).
PRISM returned all five in all 120 calls (11, 2, 3, 4, 5). Each of 1,500
citations matched the dated source verbatim. No forbidden strings appeared.
The source validity cutoff and evidence kinds were supplied explicitly to PRISM.
The test measures the use of those labels, without establishing that Memoria can
infer them. In particular, no model generated an answer or attributed a belief.

|Size|Revision|Rank first / repeat ms|PRISM first / repeat ms|Capture ms|Peak response bytes rank / PRISM|Estimated tokens rank / PRISM|
|---:|---|---|---|---:|---|---|
|10|c561b4a7|21/22 · 21/22|14/15 · 14/14|33|5412 / 2713|1353 / 679|
|11|997c9e23|21/23 · 21/23|14/16 · 13/14|31|5438 / 2733|1360 / 684|
|2000|63f9b816|93/106 · 93/97|56/63 · 56/58|457|5449 / 2733|1363 / 684|
|2001|de43af24|92/117 · 95/100|55/61 · 57/59|65|5449 / 2733|1363 / 684|
|4100|f500d0b4|30/41 · 30/34|75/84 · 74/76|702|3924 / 2754|981 / 689|

Timing pairs use the p50/p95 convention above. Peak child RSS across all calls,
including Git, was 106,976 KiB. At 4,100 records rank read 146,869 bytes and
inflated one block. PRISM examined 32 archived items in caller-supplied history
and exposed no disk read count. Its median first call took 75 ms versus 30 ms
for rank there. The supplied history and fixed execution order limit comparisons.
The ordinary retrieval path stays available and remains the default.

## Graph-derived PRISM (`prism-graph`) & 10-scenario qualification (#138)

At the pinned revision, `measure.py` executes three paired arms by default (`rank`, `prism-relevance`,
and `prism-graph`) and exposes `--scenarios` for all 10 required `#138` scenarios
with pre-declared acceptance thresholds (`THRESHOLDS`):

```bash
python3 -B tests/qualification138/measure.py "$PWD/target/release/memoria" --scenarios
```

Unlike `prism-relevance`, `prism-graph` reads accepted Git graph state directly
(using selective Glacier routing and block inflation at 4,100 records), derives
supersession (`11 supersedes 1`) and operational dissent (`4, 5 contradicts 1`)
from graph edges rather than caller-supplied history, and explicitly ignores
adversarial `caller_supplied_labels` (`{"1":"settled","11":"superseded","5":"superseded"}`
with `caller_label_overrides_ignored: true`, `ignored_caller_label_count: 3`).

### Release-profile 3-arm results (macOS arm64, 5 trials × 5 sizes × 6 calls = 75 paired rows)

Release binary (`memoria-ai v0.2.0`, `cargo build --release --locked`),
SHA-256 `0874ff7a1f41b439a4ca795f4c11441638649157743fdc5a3a3ebe1e96bff3b1`.
Peak child RSS across all 75 paired rows and Git subprocesses: `11,927,552` bytes (`11.37 MiB`).
All 2,250 returned passages matched their dated source text verbatim with zero forbidden strings.

| Size | Revision | `rank` hit@5 / dissent / cold p50·p95 / warm p50·p95 / tok | `prism-relevance` hit@5 / cold p50·p95 / tok | `prism-graph` hit@5 / dissent / cold p50·p95 / warm p50·p95 / tok / Glacier I/O | Capture delta ms |
| ---: | --- | --- | --- | --- | ---: |
| 10 | `12ec9086` | 5/5 · yes · 160.7/268.2 · 185.1/216.1 ms · 1,353 tok | 5/5 · 7.4/11.1 ms · 679 tok | 5/5 · yes · 176.3/218.9 · 183.0/209.3 ms · 832 tok (`-38.5%`) · flat | 505.4 |
| 11 | `8e2a99ce` | 4/5 · **no** (missed `#5`) · 174.7/224.9 · 181.5/187.2 ms · 1,360 tok | 5/5 · 7.0/11.7 ms · 684 tok | 5/5 · **yes** · 189.3/237.4 · 179.0/206.3 ms · 841 tok (`-38.2%`) · flat | 438.9 |
| 2000 | `76f82630` | 4/5 · **no** (missed `#5`) · 193.0/226.3 · 195.1/247.3 ms · 1,363 tok | 5/5 · 26.1/29.7 ms · 684 tok | 5/5 · **yes** · 227.6/238.0 · 223.6/251.6 ms · 841 tok (`-38.3%`) · flat | 1,838.0 |
| 2001 | `471cb93a` | 4/5 · **no** (missed `#5`) · 191.0/206.7 · 194.7/201.1 ms · 1,363 tok | 5/5 · 26.7/30.5 ms · 684 tok | 5/5 · **yes** · 225.6/300.1 · 229.5/250.5 ms · 841 tok (`-38.3%`) · flat | 422.6 |
| 4100 (Glacier) | `9a829177` | 4/5 · **no** (missed `#5`) · 260.1/296.6 · 252.6/277.5 ms · 981 tok (`186,946 B`, `1` blk) | 5/5 · 28.8/30.2 ms · 689 tok (`32` items) | 5/5 · **yes** · 311.5/340.2 · 293.4/309.0 ms · 897 tok (`-8.6%`) · `187,504 B`, `1` blk, `6` arch items | 2,426.8 |

- **2,000 / 2,001 boundary (`#133`):** No latency cliff or recall drop (`rank`: `193.0 -> 191.0 ms`; `prism-graph`: `227.6 -> 225.6 ms`).
- **Measured overhead vs benefit on Glacier 4,100:** `prism-graph` adds `+51.4 ms` cold / `+40.8 ms` warm p50 latency over `rank` for live graph dispute + semantic contradiction checks while recovering the displaced dissent (`#5`), reducing output tokens (`897` vs `981`), and inspecting only `1` Glacier archive block (`187,504` bytes read, `6` archived items). Ordinary `rank` remains available and unchanged as the default retrieval path.
- **10/10 required scenarios (`--scenarios`):** `two_readers_same_paper`, `no_history` (`abstained_sparse_history`), `topic_change`, `misleading_popularity`, `repeated_imports` (`independent_support_count == 1`), `rejected_hypothesis`, `private_claim` (`0` leaks, `2` restricted omitted), `revoked_source` (mediated fail-closed, `0` leaks), `future_evidence_historical` (`0` future leaks), and `replacement_agent_guess_replay_cycle` (3 cycles, `supporting_counts == [0, 0, 0]`).
- **Separate live cold-agent answer evaluation (`codex 0.179.0` & `agy 1.6.3`):** On frozen Glacier 4,100 packets (`packet_sha256: 634bcba0...`), both cold agents omitted the `2026-03-05` no-auto-restart dissent under `rank` (`dissent_preserved_in_answer: false`, retrieval miss even though delay `45` was extracted), whereas both preserved the `45`-minute correction AND both dissents under `prism-graph`, with zero future-evidence leaks at `2026-03-10` and clean abstention on denied private and unverified guess packets. See `docs/benchmarks/issue-138-168-172-qualification.md` for full receipts and limitations.
