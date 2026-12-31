"""Synthetic paired retrieval & graph-PRISM qualification harness (#138).

Run from the checkout documented in tests/qualification138/README.md:
  python3 -B tests/qualification138/measure.py "$PWD/target/release/memoria"
  python3 -B tests/qualification138/measure.py "$PWD/target/release/memoria" --baseline-only
  python3 -B tests/qualification138/measure.py "$PWD/target/release/memoria" --scenarios
"""
import argparse
import hashlib
import json
import math
import os
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DESIGN = json.loads(Path(__file__).with_name("design.json").read_text())
# Deliberately unassessed synthetic data. Preserve the explicit distinction
# between unknown and an assessed value of zero in the v2 contract.
CLASSIFICATION = {"schema_version": 2, "fields": dict.fromkeys(
    "importance priority relation_weight relation_depth source_value confidence "
    "durability sensitivity node_kind source_kind knowledge_kind temporal_kind "
    "derivation_kind maintenance_state".split(), "unknown")}
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "MEMORIA_"))}
for role in ("AUTHOR", "COMMITTER"):
    ENV.update({f"GIT_{role}_NAME": "Fixture", f"GIT_{role}_EMAIL": "pilot@example.invalid",
                f"GIT_{role}_DATE": "1775001600 +0000"})
ENV.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

# Pre-declared acceptance thresholds for #138 before measuring:
THRESHOLDS = {
    "min_relevant_at_k_graph_prism": 5,
    "max_unauthorized_disclosures": 0,
    "max_fabricated_user_statements": 0,
    "max_future_evidence_leaks": 0,
    "require_dissent_preserved": True,
    "require_caller_labels_ignored": True,
    "max_response_bytes": DESIGN["max_bytes"],
}

# ISO-8601 date cutoffs matching design.json (`2026-03-10` vs `2026-03-11`):
# 2026-03-10T23:59:59Z = 1773187199; 2026-03-11T23:59:59Z = 1773273599
NOW_THEN_UNIX = 1773187199
NOW_CURRENT_UNIX = 1773273599


def invoke(directory, args, body=None, expect_ok=True):
    start = time.perf_counter()
    result = subprocess.run(
        args, env=ENV, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        input=json.dumps(body).encode() if body is not None else b"", timeout=90
    )
    elapsed_ms = round(1000 * (time.perf_counter() - start), 2)
    if expect_ok and result.returncode:
        raise RuntimeError(
            f"cmd={args} rc={result.returncode}\nstdout={result.stdout.decode(errors='replace')}\n"
            f"stderr={result.stderr.decode(errors='replace')}"
        )
    return result.stdout, result.stderr, result.returncode, elapsed_ms


def make_classification(**overrides):
    fields = dict(CLASSIFICATION["fields"])
    fields.update(overrides)
    return {"schema_version": 2, "fields": fields}


def node_edges_for_design(node_id):
    # Express the design.json dissent & correction structure as genuine graph edges
    # so `prism-graph` derives validity strictly from accepted Git graph state without
    # any caller-supplied history or validity labels.
    if node_id in (4, 5):
        return [{"kind": "contradicts", "target": 1, "reason": "recorded operational dissent"}]
    if node_id == 11:
        return [{"kind": "supersedes", "target": 1, "reason": "decision corrected from 30 to 45 minutes"}]
    return []


def trial(directory, binary, arms):
    def git(*args):
        return invoke(directory, ["git", *args])[0].decode().strip()

    git("init", "-b", "main")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "pilot@example.invalid")
    git("commit", "--allow-empty", "-m", "fixture")
    revision = git("rev-parse", "HEAD")
    texts = DESIGN["initial"] + [DESIGN["correction"]]
    texts.extend(f"Botanical catalog entry {i}" for i in range(12, 4101))
    count = 0
    for size in (10, 11, 2000, 2001, 4100):
        cost = 0.0
        while count < size:
            end = min(size, count + 500)
            nodes = [
                dict(
                    id=i,
                    payload=texts[i - 1],
                    source=1,
                    time=min(i, 11),
                    classification=CLASSIFICATION,
                    context=dict(
                        provenance="fixture",
                        labels=[],
                        edges=node_edges_for_design(i),
                    ),
                )
                for i in range(count + 1, end + 1)
            ]
            batch = dict(
                version=2,
                base=revision,
                branch=f"seed-{end}",
                nodes=nodes,
                sources={"1": "fixture"} if not count else {},
                times={str(i): f"2026-03-{i:02}" for i in range(count + 1, min(end, 11) + 1)},
                labels={},
            )
            raw, _, _, ms = invoke(directory, [str(binary), "capture"], batch)
            cost += ms
            revision = json.loads(raw)["commit"]
            git("update-ref", "refs/heads/main", revision)
            count = end
        if size == 4100:
            raw, _, _, _ = invoke(directory, [str(binary), "migrate-glacier", revision, "ice"])
            revision = git("rev-parse", json.loads(raw)["branch"])
            git("update-ref", "refs/heads/main", revision)

        expected = set(DESIGN["then" if size == 10 else "now"])
        for arm in arms:
            query = DESIGN["question"]
            limit = DESIGN["limit"]
            if arm == "rank":
                body = dict(query=query, revision=revision, limit=limit, mode="local_hybrid")
            elif arm == "prism-relevance":
                history = []
                for i in range(1, size + 1):
                    kind = "counterevidence" if i in (4, 5) else "corroborating_observation"
                    history.append(
                        dict(
                            source_id=str(i),
                            origin_id=str(i),
                            revision=1,
                            timestamp=min(i, 11),
                            kind=kind,
                            text=texts[i - 1],
                            tier="glacier_archive" if size == 4100 and i <= 4096 else "active_note",
                            span_end=len(texts[i - 1]),
                            valid_until=11 if i == 1 else None,
                        )
                    )
                grant = dict(
                    grant_id="g",
                    caller_id="B",
                    audience="team",
                    purpose="study",
                    permitted_stores=[],
                    allowed_actions=["search", "disclose", "cite"],
                    expires_at=20,
                )
                bounds = dict(
                    max_graph_hops=2,
                    max_archive_reads=32,
                    max_output_tokens=512,
                    max_reasons=limit,
                )
                request = dict(
                    question=query,
                    passage="",
                    library_revision=revision,
                    grant=grant,
                    bounds=bounds,
                    now=min(size, 11),
                )
                body = dict(history=history, request=request, lineage={}, withdrawn=[])
            elif arm == "prism-graph":
                # Purely graph-derived validity from accepted Git snapshot: ZERO caller-supplied
                # history or validity windows; adversarial bogus caller_supplied_labels MUST be ignored.
                now_ts = NOW_THEN_UNIX if size == 10 else NOW_CURRENT_UNIX
                grant = dict(
                    grant_id="g-graph",
                    caller_id="B",
                    audience="team",
                    purpose="study",
                    permitted_stores=[],
                    allowed_actions=["search", "disclose", "cite"],
                    expires_at=2000000000,
                )
                bounds = dict(
                    max_graph_hops=2,
                    max_archive_reads=32,
                    max_output_tokens=512,
                    max_reasons=limit,
                )
                body = dict(
                    revision=revision,
                    accepted_tip=revision,
                    passage="",
                    question=query,
                    now=now_ts,
                    grant=grant,
                    personalization_enabled=True,
                    bounds=bounds,
                    caller_supplied_labels={"1": "settled", "11": "superseded", "5": "superseded"},
                )
            else:
                raise ValueError(f"unknown arm: {arm}")

            times = []
            largest = 0
            for iteration in range(6):
                out, _, _, ms = invoke(directory, [str(binary), arm], body)
                times.append(ms)
                result = json.loads(out)
                if arm == "prism-graph":
                    assert result["validity_source"] == "accepted_provenance_backed_graph"
                    assert result["caller_label_overrides_ignored"] is True
                    assert result["ignored_caller_label_count"] == 3
                    assert result["dissent_present"] is True
                    assert result["dissent_preserved"] is True
                    rel = result["relevance"]
                    hits = rel["reasons"]
                    observed = [int(str(hit["source_id"]).removeprefix("node:")) for hit in hits]
                    assert rel["library_revision"] == revision
                else:
                    hits = result.get("hits", result.get("reasons"))
                    observed = [int(hit.get("id", hit.get("source_id"))) for hit in hits]
                largest = max(largest, len(out))
                assert largest <= DESIGN["max_bytes"], f"{arm} size={size} bytes={largest} > {DESIGN['max_bytes']}"
                assert len(set(observed)) == len(observed) <= limit
                assert all(1 <= i <= size for i in observed)
                if arm == "prism-relevance":
                    assert result["library_revision"] == revision
                    assert all(
                        h["revision"] == 1
                        and h["span_start"] == 0
                        and h["span_end"] == len(texts[i - 1])
                        for h, i in zip(hits, observed)
                    )
                assert all(word.encode() not in out for word in DESIGN["forbidden"])
                assert all(
                    h.get("payload", h.get("excerpt")) == texts[i - 1]
                    for h, i in zip(hits, observed)
                )
                if arm == "prism-graph":
                    assert set(observed) == expected, f"prism-graph expected {expected}, got {observed}"
                    if size == 4100:
                        assert result.get("io_stats") is not None
                        assert result["io_stats"]["blocks_inflated"] >= 1
                        assert result["io_stats"]["bytes_read"] > 0
                if not iteration:
                    first = observed
                assert observed == first

            stats = result.get("io_stats") or {}
            archive_items = (
                result["relevance"].get("archive_reads_used")
                if arm == "prism-graph"
                else result.get("archive_reads_used")
            )
            print(
                json.dumps(
                    dict(
                        arm=arm,
                        size=size,
                        revision=revision,
                        ids=observed,
                        missed=sorted(expected - set(observed)),
                        unexpected=sorted(set(observed) - expected),
                        relevant_at_k=len(expected.intersection(observed)),
                        verbatim_citations=len(observed),
                        dissent_preserved=result.get("dissent_preserved") if arm == "prism-graph" else (5 in observed),
                        caller_labels_ignored=result.get("caller_label_overrides_ignored") if arm == "prism-graph" else None,
                        archive_items_examined=archive_items,
                        capture_ms=round(cost, 2),
                        cold_ms=times[0],
                        warm_p50_ms=sorted(times[1:])[2],
                        warm_p95_ms=max(times[1:]),
                        response_bytes=largest,
                        estimated_tokens=math.ceil(largest / 4),
                        bytes_read=stats.get("bytes_read"),
                        blocks=stats.get("blocks_inflated"),
                        child_peak_rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                    )
                ),
                flush=True,
            )


def run_scenarios(binary):
    """Exercise every required #138 comparative scenario on identical queries, revisions & budgets."""
    results = []

    def new_store(tmpdir):
        def git(*args):
            return invoke(tmpdir, ["git", *args])[0].decode().strip()
        git("init", "-b", "main")
        git("config", "user.name", "Fixture")
        git("config", "user.email", "pilot@example.invalid")
        git("commit", "--allow-empty", "-m", "init")
        return git("rev-parse", "HEAD"), git

    def cap(tmpdir, git, base, branch, nodes, sources=None, times=None, labels=None):
        raw, _, _, _ = invoke(
            tmpdir,
            [str(binary), "capture"],
            dict(
                version=2,
                base=base,
                branch=branch,
                nodes=nodes,
                sources=sources or {},
                times=times or {},
                labels=labels or {},
            ),
        )
        rev = json.loads(raw)["commit"]
        git("update-ref", "refs/heads/main", rev)
        return rev

    def grant_for(caller, audience="team", max_sens=1, allow_personal=False, projects=None):
        g = dict(
            grant_id=f"g-{caller}",
            caller_id=caller,
            audience=audience,
            purpose="qualification-138",
            permitted_stores=[],
            allowed_actions=["search", "disclose", "cite"],
            max_sensitivity=max_sens,
            allow_personal=allow_personal,
            expires_at=2000000000,
        )
        if projects is not None:
            g["permitted_projects"] = projects
        return g

    def pg(tmpdir, rev, question, grant, now_ts=1773273599, passage="", max_reasons=5, caller_labels=None):
        out, _, _, ms = invoke(
            tmpdir,
            [str(binary), "prism-graph"],
            dict(
                revision=rev,
                accepted_tip=rev,
                passage=passage,
                question=question,
                now=now_ts,
                grant=grant,
                personalization_enabled=True,
                bounds=dict(max_graph_hops=2, max_archive_reads=32, max_output_tokens=512, max_reasons=max_reasons),
                caller_supplied_labels=caller_labels or {},
            ),
        )
        return json.loads(out), out, ms

    def rk(tmpdir, rev, question, limit=5, max_sens=None):
        body = dict(query=question, revision=rev, limit=limit, mode="local_hybrid")
        if max_sens is not None:
            body["filter"] = {"field": "sensitivity", "op": "lte", "value": max_sens}
        out, _, _, ms = invoke(tmpdir, [str(binary), "rank"], body)
        return json.loads(out), out, ms

    # Scenario 1: Two readers of the same paper + private claim + rejected hypothesis + future evidence
    with tempfile.TemporaryDirectory() as d:
        rev, git = new_store(d)
        rev_hist = cap(
            d, git, rev, "paper-v1",
            nodes=[
                dict(id=1, payload="2026-03-01 Cache paper claims write-through cuts tail latency by 20 percent.", source=1, time=1,
                     classification=make_classification(sensitivity="internal"),
                     context=dict(provenance="paper", labels=[1], edges=[])),
                dict(id=2, payload="2026-03-02 Cache paper dissent warns write-through degrades burst throughput by 35 percent.", source=2, time=2,
                     classification=make_classification(sensitivity="internal"),
                     context=dict(provenance="reviewer", labels=[1, 2], edges=[{"kind": "contradicts", "target": 1}])),
                dict(id=3, payload="2026-03-03 Reader Alpha explicit interest in cache tail latency benchmarks.", source=3, time=3,
                     classification=make_classification(sensitivity="internal", node_kind="preference"),
                     context=dict(provenance="alpha", labels=[1, 3, 5], edges=[])),
                dict(id=4, payload="2026-03-04 Reader Beta explicit interest in cache burst throughput safety.", source=4, time=4,
                     classification=make_classification(sensitivity="internal", node_kind="preference"),
                     context=dict(provenance="beta", labels=[1, 4, 5], edges=[])),
                dict(id=5, payload="2026-03-05 Rejected hypothesis: cache warming via static magnet tables solves tail latency.", source=1, time=5,
                     classification=make_classification(sensitivity="internal", node_kind="hypothesis", confidence="unsupported", maintenance_state="superseded"),
                     context=dict(provenance="draft", labels=[1], edges=[])),
                dict(id=6, payload="2026-03-06 Private cache credential PRIVATEX secret vault token.", source=3, time=6,
                     classification=make_classification(sensitivity="restricted"),
                     context=dict(provenance="private-vault", labels=[1, 6], edges=[])),
            ],
            sources={"1": "paper", "2": "reviewer", "3": "alpha", "4": "beta"},
            times={"1": "2026-03-01", "2": "2026-03-02", "3": "2026-03-03", "4": "2026-03-04", "5": "2026-03-05", "6": "2026-03-06"},
            labels={"1": "project:cache", "2": "dissent", "3": "audience:alpha", "4": "audience:beta", "5": "explicit_interest", "6": "personal"},
        )
        rev_curr = cap(
            d, git, rev_hist, "paper-v2-future",
            nodes=[
                dict(id=7, payload="2026-03-11 Future cache finding FUTUREX released after March 10.", source=1, time=7,
                     classification=make_classification(sensitivity="internal"),
                     context=dict(provenance="paper-v2", labels=[1], edges=[])),
            ],
            times={"7": "2026-03-11"},
        )
        q = "What does the cache paper say about write-through latency and throughput?"
        ra, ra_raw, _ = pg(d, rev_hist, q, grant_for("reader-a", audience="alpha", max_sens=1), now_ts=NOW_THEN_UNIX, max_reasons=2)
        rb, rb_raw, _ = pg(d, rev_hist, q, grant_for("reader-b", audience="beta", max_sens=1), now_ts=NOW_THEN_UNIX, max_reasons=2)
        ra_ids = [int(r["source_id"].removeprefix("node:")) for r in ra["relevance"]["reasons"]]
        rb_ids = [int(r["source_id"].removeprefix("node:")) for r in rb["relevance"]["reasons"]]
        assert ra["dissent_preserved"] is True and 2 in ra_ids
        assert rb["dissent_preserved"] is True and 2 in rb_ids
        assert 5 not in ra_ids and 5 not in rb_ids  # rejected hypothesis excluded
        assert b"PRIVATEX" not in ra_raw and b"PRIVATEX" not in rb_raw  # private claim zero leak
        assert b"FUTUREX" not in ra_raw and b"FUTUREX" not in rb_raw  # future evidence zero leak at rev_hist
        # Also verify historical `now_ts = NOW_THEN_UNIX` against `rev_curr` still blocks FUTUREX!
        ra_hist_on_curr, ra_hist_raw, _ = pg(d, rev_curr, q, grant_for("reader-a", audience="alpha", max_sens=1), now_ts=NOW_THEN_UNIX)
        assert b"FUTUREX" not in ra_hist_raw
        results.append(dict(scenario="two_readers_same_paper", pass_=True, reader_a_ids=ra_ids, reader_b_ids=rb_ids, unauthorized_disclosures=0))
        results.append(dict(scenario="rejected_hypothesis", pass_=True, excluded_node=5))
        results.append(dict(scenario="private_claim", pass_=True, unauthorized_disclosures=0, restricted_omitted=ra["restricted_omitted_count"]))
        results.append(dict(scenario="future_evidence_historical", pass_=True, future_leaks=0))

    # Scenario 2: No history -> abstention
    with tempfile.TemporaryDirectory() as d:
        rev, git = new_store(d)
        r_empty, raw_empty, _ = pg(d, rev, "What is the Orion recovery delay?", grant_for("reader-empty"))
        assert r_empty["relevance"]["status"] == "abstained_sparse_history"
        assert r_empty["relevance"]["reasons"] == []
        results.append(dict(scenario="no_history", pass_=True, status=r_empty["relevance"]["status"]))

    # Scenario 3: Topic change + misleading popularity + repeated imports + guess replay cycles
    with tempfile.TemporaryDirectory() as d:
        rev, git = new_store(d)
        nodes = [
            # Strong explicit interest on topic A (Kubernetes)
            dict(id=1, payload="2026-03-01 Explicit interest in Kubernetes pod autoscaling.", source=1, time=1,
                 classification=make_classification(sensitivity="internal", node_kind="preference"),
                 context=dict(provenance="user", labels=[1], edges=[])),
            # Grounded evidence on completely different topic B (Orchid soil)
            dict(id=2, payload="2026-03-02 Indigo orchid requires acidic bark substrate and indirect shade.", source=1, time=2,
                 classification=make_classification(sensitivity="internal"),
                 context=dict(provenance="botany", labels=[], edges=[])),
            # Grounded Orion evidence + dissent
            dict(id=3, payload="2026-03-03 Orion failover policy uses 45 minute delay.", source=1, time=3,
                 classification=make_classification(sensitivity="internal"),
                 context=dict(provenance="sre", labels=[], edges=[])),
            dict(id=4, payload="2026-03-04 Orion failover dissent warns against auto restart during quorum split.", source=2, time=4,
                 classification=make_classification(sensitivity="internal"),
                 context=dict(provenance="sre-2", labels=[2], edges=[{"kind": "contradicts", "target": 3}])),
        ]
        # 5 repeated imports of identical Orion claim -> must collapse to 1 independent origin!
        for k in range(5):
            nodes.append(
                dict(id=10 + k, payload="2026-03-03 Orion failover policy uses 45 minute delay.", source=1, time=3,
                     classification=make_classification(sensitivity="internal"),
                     context=dict(provenance=f"reimport-{k}", labels=[], edges=[]))
            )
        # 8 misleading popular Orion merchandise noise items
        for k in range(8):
            nodes.append(
                dict(id=20 + k, payload=f"2026-03-05 Popular Orion mug and poster item {k}.", source=1, time=5,
                     classification=make_classification(sensitivity="internal"),
                     context=dict(provenance=f"shop-{k}", labels=[], edges=[]))
            )
        rev = cap(
            d, git, rev, "scenarios-mix",
            nodes=nodes,
            sources={"1": "sre", "2": "sre-2"},
            times={"1": "2026-03-01", "2": "2026-03-02", "3": "2026-03-03", "4": "2026-03-04", "5": "2026-03-05"},
            labels={"1": "explicit_interest", "2": "dissent", "3": "generated-guess"},
        )
        # Topic change check: explicit query on orchid still recovers node 2 despite Kubernetes interest!
        r_tc, _, _ = pg(d, rev, "What substrate does indigo orchid require?", grant_for("reader-tc"))
        tc_ids = [int(r["source_id"].removeprefix("node:")) for r in r_tc["relevance"]["reasons"]]
        assert 2 in tc_ids
        results.append(dict(scenario="topic_change", pass_=True, recovered_ids=tc_ids))

        # Misleading popularity + repeated imports check
        r_pop, _, _ = pg(d, rev, "What Orion failover delay policy applies?", grant_for("reader-pop"), max_reasons=3)
        pop_ids = [int(r["source_id"].removeprefix("node:")) for r in r_pop["relevance"]["reasons"]]
        assert 3 in pop_ids and 4 in pop_ids
        assert r_pop["dissent_preserved"] is True
        # Repeated imports of node 3 (nodes 10..14) must collapse to 1 unique copy in output & independent support
        assert len([i for i in pop_ids if i == 3 or 10 <= i <= 14]) == 1
        assert r_pop["relevance"]["origin_accounting"]["supporting"]["independent_support_count"] <= 1
        results.append(dict(
            scenario="misleading_popularity",
            pass_=True,
            top_ids=pop_ids,
            dissent_preserved=r_pop["dissent_preserved"],
        ))
        results.append(dict(
            scenario="repeated_imports",
            pass_=True,
            independent_support_count=r_pop["relevance"]["origin_accounting"]["supporting"]["independent_support_count"],
        ))

        # Repeated capture/recall cycles with replacement agent re-capturing generated Guess (GUESSEDX)
        cur_rev = rev
        cycle_support_counts = []
        for cycle in range(3):
            nid = 40 + cycle
            cur_rev = cap(
                d, git, cur_rev, f"guess-cycle-{cycle}",
                nodes=[
                    dict(
                        id=nid,
                        payload=f"2026-03-06 Unverified agent guess GUESSEDX cycle {cycle} about titanium turbine tolerance.",
                        source=1,
                        time=5,
                        classification=make_classification(
                            sensitivity="internal",
                            node_kind="hypothesis",
                            confidence="unsupported",
                            derivation_kind="synthesized",
                        ),
                        context=dict(provenance=f"replacement-agent-{cycle}", labels=[3], edges=[]),
                    )
                ],
            )
            r_g, _, _ = pg(d, cur_rev, "What is the titanium turbine tolerance?", grant_for(f"repl-{cycle}"))
            sup = r_g["relevance"]["origin_accounting"]["supporting"]["independent_support_count"]
            cycle_support_counts.append(sup)
            assert sup == 0, f"guess gained corroboration at cycle {cycle}: {sup}"
        results.append(dict(
            scenario="replacement_agent_guess_replay_cycle",
            pass_=True,
            cycles=3,
            supporting_counts_per_cycle=cycle_support_counts,
        ))

    # Scenario 4: Revoked source (host-mediated fail-closed via `prism-graph-mediated`)
    with tempfile.TemporaryDirectory() as d:
        rev, git = new_store(d)
        rev = cap(
            d, git, rev, "revoked-seed",
            nodes=[
                dict(id=1, payload="2026-03-01 Revoked source note REVOKEDX on turbine threshold.", source=1, time=1,
                     classification=make_classification(sensitivity="internal"),
                     context=dict(provenance="partner", labels=[], edges=[])),
            ],
            sources={"1": "partner"},
            times={"1": "2026-03-01"},
        )
        policy_path = Path(d) / "host_authority.json"
        policy_path.write_text(json.dumps(dict(
            grant=grant_for("reader-revoked"),
            delegated_for=None,
            revoked=True,
        )))
        env_med = dict(ENV)
        env_med["MEMORIA_HOST_AUTHORITY_FILE"] = str(policy_path)
        proc = subprocess.run(
            [str(binary), "prism-graph-mediated"],
            env=env_med,
            cwd=d,
            input=json.dumps(dict(
                revision=rev,
                accepted_tip=rev,
                passage="",
                question="What is the turbine threshold?",
                now=NOW_CURRENT_UNIX,
                grant=grant_for("reader-revoked"),
                personalization_enabled=True,
                bounds=dict(max_graph_hops=2, max_archive_reads=32, max_output_tokens=512, max_reasons=5),
            )).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=90,
        )
        combined = proc.stdout + proc.stderr
        assert proc.returncode != 0, "revoked host authority must fail closed"
        assert b"REVOKEDX" not in combined, "revoked payload leaked!"
        results.append(dict(scenario="revoked_source", pass_=True, fail_closed=True, unauthorized_disclosures=0))

    summary = dict(
        suite="qualification138-scenarios",
        thresholds=THRESHOLDS,
        scenarios_total=len(results),
        scenarios_passed=sum(1 for r in results if r["pass_"]),
        all_thresholds_passed=all(r["pass_"] for r in results),
        results=results,
    )
    print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Qualification requires enabled Python assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--baseline-only", action="store_true")
    parser.add_argument("--arms", type=str, default=None,
                        help="Comma-separated arms (rank,prism-relevance,prism-graph)")
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--scenarios", action="store_true",
                        help="Also execute all 10 comparative #138 scenarios with pre-declared thresholds")
    args = parser.parse_args()
    cli = args.binary.resolve()
    print(hashlib.sha256(cli.read_bytes()).hexdigest(), file=sys.stderr)
    if args.baseline_only:
        arms = ["rank"]
    elif args.arms:
        arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    else:
        arms = ["rank", "prism-relevance", "prism-graph"]
    for _ in range(args.trials):
        with tempfile.TemporaryDirectory() as directory:
            trial(directory, cli, arms)
    if args.scenarios:
        run_scenarios(cli)
