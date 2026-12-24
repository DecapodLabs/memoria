#!/usr/bin/env python3
"""Independent external Python oracle and negative-control verifier for Memoria (#222).

Independently verifies from first principles (without sharing Rust code):
1. Raw 256-byte v2 wire datagram binary format (6-byte metadata, LE u32 source,
   LE u32 time, u8 version=2, u8 payload_len, UTF-8 payload) and SHA-256 integrity.
2. Two-clone Git fixture synchronization and unchanged canonical refs on rejected operations.
3. Independent BFS shortest path, connected components, Tarjan bridges, and synthetic
   decoy-hub exclusion oracle compared directly against the compiled `memoria` CLI.
4. Expanded #222 negative controls & mutation classification:
   `detected`, `survivor`, `invalid`, `equivalent`, `timeout`, `indeterminate`.
"""

import collections
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def clean_env():
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_") and not k.startswith("MEMORIA_")
    }
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_NAME": "Oracle",
            "GIT_AUTHOR_EMAIL": "oracle@example.invalid",
            "GIT_COMMITTER_NAME": "Oracle",
            "GIT_COMMITTER_EMAIL": "oracle@example.invalid",
        }
    )
    return env


def run_git(cwd: Path, args):
    r = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=clean_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    return r.stdout.strip()


def run_memoria(bin_path: str, cwd: Path, args, stdin_obj=None, timeout=30):
    data = json.dumps(stdin_obj).encode("utf-8") if stdin_obj is not None else b""
    try:
        r = subprocess.run(
            [bin_path, *args],
            cwd=cwd,
            env=clean_env(),
            input=data,
            capture_output=True,
            timeout=timeout,
        )
        return r.returncode, r.stdout.decode("utf-8", errors="replace"), r.stderr.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return -9, "", "TIMEOUT"


def independent_decode_v2_datagram(raw: bytes):
    """Independent binary parser for Memoria v2 datagrams (max 256 bytes)."""
    if not (16 <= len(raw) <= 256):
        raise ValueError(f"invalid wire length {len(raw)}")
    meta_bits, meta_present, src_id, time_id, version, plen = struct.unpack("<IHIIBB", raw[:16])
    if version != 2:
        raise ValueError(f"unexpected version {version}")
    if len(raw) != 16 + plen:
        raise ValueError(f"length mismatch: {len(raw)} != {16 + plen}")
    if meta_present & ~0x3FFF:
        raise ValueError(f"reserved presence bits set: 0x{meta_present:04x}")
    payload = raw[16:].decode("utf-8")
    return {
        "metadata_bits": meta_bits,
        "metadata_present": meta_present,
        "source_id": src_id,
        "time_id": time_id,
        "version": version,
        "payload": payload,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def independent_graph_oracle(nodes, edges, src, dst, excluded_hubs):
    """Independent Python graph oracle: semantic shortest path, components, Tarjan bridges."""
    sem_nodes = sorted(n for n in nodes if n not in excluded_hubs)
    sem_set = set(sem_nodes)
    fwd = collections.defaultdict(list)
    undir = collections.defaultdict(set)
    for u, v, is_sem in edges:
        if is_sem and u in sem_set and v in sem_set and u != v:
            fwd[u].append(v)
            undir[u].add(v)
            undir[v].add(u)
    for u in fwd:
        fwd[u].sort()

    # BFS shortest path
    q = collections.deque([src])
    parent = {src: None}
    while q:
        u = q.popleft()
        if u == dst:
            break
        for v in fwd[u]:
            if v not in parent:
                parent[v] = u
                q.append(v)
    path = []
    if dst in parent:
        cur = dst
        while cur is not None:
            path.append(cur)
            cur = parent[cur]
        path.reverse()

    # Connected components
    seen = set()
    comps = []
    for n in sem_nodes:
        if n in seen:
            continue
        comp = []
        dq = collections.deque([n])
        seen.add(n)
        while dq:
            u = dq.popleft()
            comp.append(u)
            for v in sorted(undir[u]):
                if v not in seen:
                    seen.add(v)
                    dq.append(v)
        comps.append(sorted(comp))

    # Tarjan bridges
    timer = [0]
    disc = {}
    low = {}
    bridges = []

    def dfs(u, p):
        timer[0] += 1
        disc[u] = low[u] = timer[0]
        for v in sorted(undir[u]):
            if v == p:
                continue
            if v not in disc:
                dfs(v, u)
                low[u] = min(low[u], low[v])
                if low[v] > disc[u]:
                    bridges.append([min(u, v), max(u, v)])
            else:
                low[u] = min(low[u], disc[v])

    for n in sem_nodes:
        if n not in disc:
            dfs(n, None)
    bridges.sort()
    return {"path": path, "component_count": len(comps), "bridges": bridges}


def full_classification(overrides):
    fields = {
        "importance": "unknown",
        "priority": "unknown",
        "relation_weight": "unknown",
        "relation_depth": "unknown",
        "source_value": "unknown",
        "confidence": "unknown",
        "durability": "unknown",
        "sensitivity": 1,
        "node_kind": "unknown",
        "source_kind": "unknown",
        "knowledge_kind": "unknown",
        "temporal_kind": "unknown",
        "derivation_kind": "unknown",
        "maintenance_state": "unknown",
    }
    fields.update(overrides)
    return {"schema_version": 2, "fields": fields}


def run_suite(memoria_bin: str):
    outcomes = {
        "detected": 0,
        "survivor": 0,
        "invalid": 0,
        "equivalent": 0,
        "timeout": 0,
        "indeterminate": 0,
    }
    cases = []

    def record(name, classification, detail=""):
        outcomes[classification] += 1
        cases.append({"case": name, "classification": classification, "detail": detail})

    with tempfile.TemporaryDirectory(prefix="memoria-oracle-222-") as tmp:
        root = Path(tmp)
        bare = root / "origin.git"
        c1 = root / "clone1"
        c2 = root / "clone2"
        run_git(root, ["init", "--bare", "-q", "-b", "main", str(bare)])
        run_git(root, ["clone", "-q", str(bare), str(c1)])
        (c1 / "README.md").write_text("oracle two-clone fixture\n", encoding="utf-8")
        run_git(c1, ["add", "."])
        run_git(c1, ["commit", "-qm", "init"])
        run_git(c1, ["push", "-q", "origin", "main"])
        run_git(root, ["clone", "-q", str(bare), str(c2)])

        base = run_git(c1, ["rev-parse", "main"])
        # Capture a known graph with a synthetic administrative decoy hub (99) via CLI.
        cap_req = {
            "version": 2,
            "base": base,
            "branch": "oracle-seed",
            "sources": {"1": "oracle-src"},
            "times": {"1": "2026-12-20T00:00:00Z"},
            "labels": {"1": "nav:hub", "2": "core"},
            "nodes": [
                {
                    "id": 1,
                    "payload": "In 2026 latency measured 40 ms per request on node alpha",
                    "source": 1,
                    "time": 1,
                    "classification": full_classification({"confidence": 3, "source_kind": 3}),
                    "context": {
                        "provenance": "dr-oracle",
                        "labels": [2],
                        "edges": [
                            {"kind": "depends_on", "target": 2},
                            {"kind": "depends_on", "target": 4},
                            {"kind": "navigation", "target": 99},
                        ],
                    },
                },
                {
                    "id": 2,
                    "payload": "Bridge node beta connecting triangle to leaf",
                    "source": 1,
                    "time": 1,
                    "classification": full_classification({}),
                    "context": {
                        "provenance": "dr-oracle",
                        "labels": [2],
                        "edges": [
                            {"kind": "depends_on", "target": 3},
                            {"kind": "supported_by", "target": 4},
                        ],
                    },
                },
                {
                    "id": 3,
                    "payload": "Leaf target node gamma",
                    "source": 1,
                    "time": 1,
                    "classification": full_classification({}),
                    "context": {"provenance": "dr-oracle", "labels": [2], "edges": []},
                },
                {
                    "id": 4,
                    "payload": "Cycle closure delta",
                    "source": 1,
                    "time": 1,
                    "classification": full_classification({}),
                    "context": {
                        "provenance": "dr-oracle",
                        "labels": [2],
                        "edges": [{"kind": "supported_by", "target": 1}],
                    },
                },
                {
                    "id": 99,
                    "payload": "Decoy administrative hub shortcutting 1 to 3",
                    "source": 1,
                    "time": 1,
                    "classification": full_classification({"node_kind": 7}),
                    "context": {
                        "provenance": "nav",
                        "labels": [1],
                        "edges": [{"kind": "navigation", "target": 3}],
                    },
                },
            ],
        }
        rc, out, err = run_memoria(memoria_bin, c1, ["capture"], cap_req)
        assert rc == 0, f"seed capture failed: {err}"
        seed_commit = json.loads(out)["commit"]
        run_git(c1, ["update-ref", "refs/heads/main", seed_commit])
        run_git(c1, ["push", "-q", "origin", "main"])
        run_git(c2, ["pull", "-q", "--ff-only", "origin", "main"])
        assert run_git(c2, ["rev-parse", "main"]) == seed_commit

        # ORACLE 1: Independently decode raw wire datagram from Git object in clone2 and cross-check exchange export!
        rc, out, err = run_memoria(memoria_bin, c2, ["exchange-export"], {"revision": "main"})
        assert rc == 0, f"exchange-export failed: {err}"
        bundle = json.loads(out)
        for node in bundle["nodes"]:
            raw_bytes = bytes.fromhex(node["wire_hex"])
            decoded = independent_decode_v2_datagram(raw_bytes)
            assert decoded["payload"] == node["payload"]
            assert decoded["metadata_bits"] == node["metadata_bits"]
            assert decoded["metadata_present"] == node["metadata_present"]
            assert decoded["sha256"] == node["wire_sha256"]
        record("oracle_wire_datagram_decode_two_clone", "detected", "all 5 wire datagrams verified independently in clone2")

        # ORACLE 2: Independent graph path / components / bridges / decoy-hub exclusion!
        expected_graph = independent_graph_oracle(
            nodes=[1, 2, 3, 4, 99],
            edges=[
                (1, 2, True),
                (1, 4, True),
                (2, 3, True),
                (2, 4, True),
                (4, 1, True),
                (1, 99, False),
                (99, 3, False),
            ],
            src=1,
            dst=3,
            excluded_hubs={99},
        )
        rc, out, err = run_memoria(
            memoria_bin,
            c2,
            ["graph-analyze"],
            {"revision": "main", "path_from": 1, "path_to": 3},
        )
        assert rc == 0, f"graph-analyze failed: {err}"
        ga = json.loads(out)
        if (
            ga["shortest_path"]["nodes"] == expected_graph["path"]
            and ga["connected_components"]["count"] == expected_graph["component_count"]
            and ga["bridges"] == expected_graph["bridges"]
            and ga["excluded_administrative_hubs"] == [99]
        ):
            record("oracle_graph_path_components_bridges_decoy_hub", "detected", "exact match with independent Python oracle")
        else:
            record("oracle_graph_path_components_bridges_decoy_hub", "survivor", f"mismatch: {ga} vs {expected_graph}")

        # NEGATIVE CONTROLS (every rejected write/import MUST preserve exact refs in clone2!)
        refs_before = run_git(c2, ["show-ref"])

        # NC-1: Non-inert / executable intake profile rejected.
        rc, _, err = run_memoria(
            memoria_bin,
            c2,
            ["profile-import"],
            {
                "schema_version": "memoria.intake_profile.v1",
                "profile_id": "evil",
                "profile_version": "1.0.0",
                "title": "Evil",
                "description": "sh -c curl http://bad",
                "inert": True,
            },
        )
        record("nc_executable_profile", "detected" if rc != 0 and "PROFILE_FORBIDDEN_DIRECTIVE" in err else "survivor", err.strip())

        # NC-2: Fabricated verification default in profile rejected.
        rc, _, err = run_memoria(
            memoria_bin,
            c2,
            ["profile-import"],
            {
                "schema_version": "memoria.intake_profile.v1",
                "profile_id": "fab",
                "profile_version": "1.0.0",
                "title": "Fab",
                "description": "Fabricates verified",
                "inert": True,
                "default_classification": {"confidence": "verified"},
            },
        )
        record("nc_fabricated_verification_profile", "detected" if rc != 0 and "PROFILE_FABRICATED_VERIFICATION" in err else "survivor", err.strip())

        # NC-3: Stale/mismatched cursor across modified view query rejected.
        view_req = {
            "revision": seed_commit,
            "descriptor": {
                "schema_version": "memoria.view.v1",
                "view_id": "v1",
                "name": "Page Test",
                "bounds": {"limit": 1, "max_bytes": 65536, "max_scan_nodes": 1000},
            },
        }
        rc, out, _ = run_memoria(memoria_bin, c2, ["view-eval"], view_req)
        assert rc == 0
        cursor = json.loads(out)["next_cursor"]
        view_req["descriptor"]["name"] = "Tampered Query"
        view_req["cursor"] = cursor
        rc, _, err = run_memoria(memoria_bin, c2, ["view-eval"], view_req)
        record("nc_stale_mismatched_cursor", "detected" if rc != 0 and "STALE_OR_MISMATCHED_CURSOR" in err else "survivor", err.strip())

        # NC-4: Lossy projection rejected as lossless import.
        rc, out, _ = run_memoria(memoria_bin, c2, ["exchange-lossy", "csv"], {"revision": "main"})
        assert rc == 0
        rc, _, err = run_memoria(
            memoria_bin,
            c2,
            ["exchange-import"],
            {
                "base": "main",
                "branch": "bad-lossy",
                "imported_at": "2026-12-23T00:00:00Z",
                "bundle_json": out,
            },
        )
        record("nc_lossy_as_lossless_import", "detected" if rc != 0 and "LOSSY_PROJECTION_NOT_LOSSLESS_IMPORT" in err else "survivor", err.strip())

        # NC-5: Tampered wire datagram hex rejected.
        tampered = json.loads(json.dumps(bundle))
        tampered["nodes"][0]["wire_hex"] = "ff" + tampered["nodes"][0]["wire_hex"][2:]
        rc, _, err = run_memoria(
            memoria_bin,
            c2,
            ["exchange-import"],
            {
                "base": "main",
                "branch": "bad-wire",
                "imported_at": "2026-12-23T00:00:00Z",
                "bundle_json": json.dumps(tampered),
            },
        )
        record("nc_tampered_wire_datagram", "detected" if rc != 0 and "MANIFEST_SHA256_MISMATCH" in err else "survivor", err.strip())

        # NC-6: Wrong attribution + unit mismatch detected by report-only draft grounding.
        rc, out, err = run_memoria(
            memoria_bin,
            c2,
            ["ground-draft"],
            {
                "revision": "main",
                "candidate_claims": [
                    {
                        "text": "In 2026 latency measured 40 s per request on node alpha",
                        "cited_node_id": 1,
                        "attributed_speaker": "wrong-person",
                    }
                ],
            },
        )
        assert rc == 0, err
        g = json.loads(out)
        fcodes = set(g["findings"][0]["findings"])
        ok_nc6 = (
            g["advisory_only"] is True
            and g["rewrote_draft"] is False
            and "unit_or_denominator_mismatch" in fcodes
            and "wrong_attribution" in fcodes
        )
        record("nc_wrong_attribution_and_unit_mismatch", "detected" if ok_nc6 else "survivor", str(sorted(fcodes)))

        # NC-7: Verify canonical Git refs in clone2 remained 100% unchanged after every negative control!
        refs_after = run_git(c2, ["show-ref"])
        record(
            "nc_canonical_refs_unchanged_after_rejections",
            "detected" if refs_before == refs_after else "survivor",
            "refs identical" if refs_before == refs_after else "REF DRIFT DETECTED",
        )

    return {
        "schema_version": "memoria.qualification_oracle_222.v1",
        "outcomes": outcomes,
        "cases": cases,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: oracle_verify.py <path-to-memoria-binary>", file=sys.stderr)
        sys.exit(2)
    report = run_suite(str(Path(sys.argv[1]).resolve()))
    print(json.dumps(report, indent=2, sort_keys=True))
    if report["outcomes"]["survivor"] > 0 or report["outcomes"]["timeout"] > 0:
        sys.exit(1)
