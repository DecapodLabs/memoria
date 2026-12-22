"""Synthetic paired retrieval pilot. Run against an already built Memoria CLI."""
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


def invoke(directory, args, body=None):
    start = time.perf_counter()
    result = subprocess.run(args, env=ENV, cwd=directory, stdout=subprocess.PIPE,
                            input=json.dumps(body).encode() if body else b"", timeout=90)
    if result.returncode:
        raise RuntimeError(result.stdout)
    return result.stdout, round(1000 * (time.perf_counter() - start), 2)


def trial(directory, binary, baseline_only):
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
        cost = 0
        while count < size:
            end = min(size, count + 500)
            nodes = [dict(id=i, payload=texts[i-1], source=1, time=min(i, 11),
                          classification=CLASSIFICATION,
                          context=dict(provenance="fixture", labels=[], edges=[]))
                     for i in range(count+1, end+1)]
            batch = dict(version=2, base=revision, branch=f"seed-{end}", nodes=nodes,
                         sources={"1":"fixture"} if not count else {},
                         times={str(i): f"2026-03-{i:02}" for i in range(count+1, min(end,11)+1)},
                         labels={})
            raw, ms = invoke(directory, [binary, "capture"], batch)
            cost += ms
            revision = json.loads(raw)["commit"]
            git("update-ref", "refs/heads/main", revision)
            count = end
        if size == 4100:
            raw, _ = invoke(directory, [binary, "migrate-glacier", revision, "ice"])
            revision = git("rev-parse", json.loads(raw)["branch"])
        expected = set(DESIGN["then" if size == 10 else "now"])
        for arm in (["rank"] if baseline_only else ["rank", "prism-relevance"]):
            query = DESIGN["question"]
            limit = DESIGN["limit"]
            body = dict(query=query, revision=revision, limit=limit, mode="local_hybrid")
            if arm == "prism-relevance":
                history = []
                for i in range(1, size+1):
                    kind = "counterevidence" if i in (4, 5) else "corroborating_observation"
                    history.append(dict(source_id=str(i), origin_id=str(i), revision=1,
                                        timestamp=min(i, 11), kind=kind, text=texts[i-1],
                                        tier="glacier_archive" if size == 4100 and i <= 4096 else "active_note",
                                        span_end=len(texts[i-1]), valid_until=11 if i == 1 else None))
                grant = dict(grant_id="g", caller_id="B", audience="team", purpose="study",
                             permitted_stores=[], allowed_actions=["search","disclose","cite"], expires_at=20)
                bounds = dict(max_graph_hops=2, max_archive_reads=32, max_output_tokens=512,
                              max_reasons=limit)
                request = dict(question=query, passage="", library_revision=revision, grant=grant,
                               bounds=bounds, now=min(size, 11))
                body = dict(history=history, request=request, lineage={}, withdrawn=[])
            times = []
            largest = 0
            for iteration in range(6):
                out, ms = invoke(directory, [binary, arm], body)
                times.append(ms)
                result = json.loads(out)
                hits = result.get("hits", result.get("reasons"))
                observed = [int(hit.get("id", hit.get("source_id"))) for hit in hits]
                largest = max(largest, len(out))
                assert largest <= DESIGN["max_bytes"]
                assert len(set(observed)) == len(observed) <= limit
                assert all(1 <= i <= size for i in observed)
                if arm == "prism-relevance":
                    assert result["library_revision"] == revision
                    assert all(h["revision"] == 1 and h["span_start"] == 0
                               and h["span_end"] == len(texts[i-1])
                               for h, i in zip(hits, observed))
                assert all(word.encode() not in out for word in DESIGN["forbidden"])
                assert all(h.get("payload", h.get("excerpt")) == texts[i-1]
                           for h, i in zip(hits, observed))
                if not iteration:
                    first = observed
                assert observed == first
            stats = result.get("io_stats", {})
            print(json.dumps(dict(arm=arm, size=size, revision=revision, ids=observed,
                                  missed=sorted(expected - set(observed)),
                                  unexpected=sorted(set(observed) - expected),
                                  relevant_at_k=len(expected.intersection(observed)),
                                  verbatim_citations=len(observed),
                                  archive_items_examined=result.get("archive_reads_used"),
                                  capture_ms=round(cost, 2), cold_ms=times[0],
                                  warm_p50_ms=sorted(times[1:])[2], warm_p95_ms=max(times[1:]),
                                  response_bytes=largest, estimated_tokens=math.ceil(largest/4),
                                  bytes_read=stats.get("bytes_read"), blocks=stats.get("blocks_inflated"),
                                  child_peak_rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)),
                  flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Qualification requires enabled Python assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--baseline-only", action="store_true")
    args = parser.parse_args()
    cli = args.binary.resolve()
    print(hashlib.sha256(cli.read_bytes()).hexdigest(), file=sys.stderr)
    for _ in range(5):
        with tempfile.TemporaryDirectory() as directory:
            trial(directory, cli, args.baseline_only)
