# Cold correction pilot (#138)

**Keep ordinary retrieval available.** It recovered the correction but put the superseded decision first on every current query. The old decision displaced the dissent against automatic restart. Retrieval of a relevant passage does not establish that an answer reflects the latest decision.

## Design

The frozen design (SHA-256 fed10f9bf9f6639d239f065ff3a19d95817dc6570b621a3b4d90ae24b7093654) sets the expected sources, forbidden text, k=5 and 8,192-byte response ceiling. A writer captures ten synthetic dated documents and later appends one correction. A separate CLI process sees the query and Git revision, without target record IDs. For each trial the historical snapshot precedes correction. The larger corpora add botanical records. The last fixture migrates to Glacier with 4,096 sealed and four active records. Fixed Git identity, dates and order replace randomness.

For the current capture contract each synthetic record supplies all 14 dimensions as explicit `unknown` values. The earlier baseline used the legacy capture format at [42e96fd](https://github.com/DecapodLabs/memoria/tree/42e96fd/tests/qualification138).

Use `python3 -B tests/qualification138/measure.py /absolute/path/to/memoria --baseline-only` with a CLI that implements the mandatory classification contract. Remove the flag to include the candidate transformation. This is a retrieval probe, with no LLM answer or user attribution assessment. PRISM takes a supplied history with validity intervals and reason kinds. Its transformation cost excludes assembling that input and cannot establish faster storage or ranking. The negative test in tests/cold_prism.rs independently supplies denied, revoked, future and replayed generated evidence without the target question containing an ID.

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
