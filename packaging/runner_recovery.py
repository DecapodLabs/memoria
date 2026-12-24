"""Bounded recovery for confirmed unassigned hosted distribution runner jobs.

Run with Python 3.11+. Detects provider-confirmed hosted runner acquisition
failures (runner_id in (None, 0), zero steps, explicit provider acquisition
annotation) and requests `rerun-failed-jobs` on the exact workflow run and
revision with bounded backoff, preserving successful jobs and never replaying
unrelated publications or retrying user cancellations, superseded runs,
post-start timeouts, real build/test failures, checksum mismatches, or auth
denials.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

REQUIRED_NATIVE_TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
)
ELIGIBLE_JOB_PREFIXES = ("nix", "substitute", "build")
PROTECTED_PUBLICATION_JOBS = ("plan", "release", "crates")
DEFAULT_WORKFLOW_NAME = "Memoria distribution"
DEFAULT_MAX_CAPACITY_RETRIES = 3
DEFAULT_BACKOFF_SECONDS = (30, 60, 120)

PROVIDER_ACQUISITION_FAILURE_RE = re.compile(
    r"the job was not acquired by runner of type hosted",
    re.IGNORECASE,
)
SUPERSEDED_ANNOTATION_RE = re.compile(
    r"canceling since a higher priority waiting request",
    re.IGNORECASE,
)
TIMEOUT_ANNOTATION_RE = re.compile(
    r"exceeded the maximum execution time",
    re.IGNORECASE,
)
AUTH_DENIAL_RE = re.compile(
    r"(?:status\s+403\b|http\s+403\b|\b403\s+forbidden\b|CARGO_REGISTRY_TOKEN|authorization rejection)",
    re.IGNORECASE,
)
CHECKSUM_MISMATCH_RE = re.compile(
    r"(?:checksum\s+mismatch|sha256.*mismatch|digest\s+mismatch|SHA256SUMS\.txt)",
    re.IGNORECASE,
)


def extract_job_prefix(job_name):
    if not job_name:
        return ""
    return job_name.split(" ", 1)[0].split("(", 1)[0].strip()


def extract_target_and_runner(job):
    name = job.get("name") or ""
    target = next((t for t in REQUIRED_NATIVE_TARGETS if t in name), None)
    labels = [str(label) for label in (job.get("labels") or []) if label]
    runner_label = labels[0] if labels else None
    if runner_label is None and "(" in name and ")" in name:
        inside = name.split("(", 1)[1].rsplit(")", 1)[0]
        parts = [part.strip() for part in inside.split(",") if part.strip()]
        if parts:
            runner_label = parts[0]
    return target, runner_label


def _steps_count(job):
    if "steps" in job and job["steps"] is not None:
        return len(job["steps"])
    if "steps_count" in job and job["steps_count"] is not None:
        return int(job["steps_count"])
    return None


def classify_job(job, annotations=()):
    name = job.get("name") or ""
    prefix = extract_job_prefix(name)
    target, runner_label = extract_target_and_runner(job)
    status = job.get("status") or ""
    conclusion = job.get("conclusion") or ""
    runner_id = job.get("runner_id")
    runner_name = (job.get("runner_name") or "").strip()
    steps_count = _steps_count(job)
    messages = [
        str(ann.get("message") or "").strip()
        for ann in (annotations or ())
        if isinstance(ann, dict) and str(ann.get("message") or "").strip()
    ]
    joined = "\n".join(messages)

    base = {
        "job_id": job.get("id"),
        "name": name,
        "prefix": prefix,
        "url": job.get("html_url") or "",
        "target": target,
        "runner_label": runner_label,
        "status": status,
        "conclusion": conclusion,
        "runner_id": runner_id,
        "runner_name": runner_name,
        "steps_count": steps_count,
        "provider_evidence": [],
    }

    if conclusion == "success":
        return {**base, "classification": "succeeded", "retryable": False, "reason": "job_succeeded"}
    if conclusion == "skipped":
        return {**base, "classification": "skipped", "retryable": False, "reason": "job_skipped"}
    if status != "completed":
        return {**base, "classification": "in_progress", "retryable": False, "reason": "job_not_completed"}

    if SUPERSEDED_ANNOTATION_RE.search(joined):
        return {
            **base,
            "classification": "superseded_run",
            "retryable": False,
            "reason": "concurrency_superseded",
            "provider_evidence": messages,
        }
    if TIMEOUT_ANNOTATION_RE.search(joined):
        return {
            **base,
            "classification": "execution_timeout",
            "retryable": False,
            "reason": "job_timeout_after_start",
            "provider_evidence": messages,
        }
    if AUTH_DENIAL_RE.search(joined):
        return {
            **base,
            "classification": "auth_denial",
            "retryable": False,
            "reason": "authorization_denial_not_retried",
            "provider_evidence": messages,
        }
    if CHECKSUM_MISMATCH_RE.search(joined):
        return {
            **base,
            "classification": "checksum_mismatch",
            "retryable": False,
            "reason": "checksum_mismatch_not_retried",
            "provider_evidence": messages,
        }

    runner_assigned = (runner_id not in (None, 0)) or bool(runner_name)
    if steps_count is None:
        return {
            **base,
            "classification": "unverified_steps_metadata",
            "retryable": False,
            "reason": "missing_steps_metadata",
            "provider_evidence": messages,
        }
    if runner_assigned or steps_count > 0:
        if conclusion == "cancelled":
            return {
                **base,
                "classification": "cancelled_or_timeout_after_start",
                "retryable": False,
                "reason": "runner_was_assigned_or_steps_started",
                "provider_evidence": messages,
            }
        return {
            **base,
            "classification": "real_build_or_test_failure",
            "retryable": False,
            "reason": "job_failed_after_runner_assignment",
            "provider_evidence": messages,
        }

    if prefix in PROTECTED_PUBLICATION_JOBS or prefix not in ELIGIBLE_JOB_PREFIXES:
        return {
            **base,
            "classification": "ineligible_job",
            "retryable": False,
            "reason": f"job_group_{prefix or 'unknown'}_not_eligible_for_auto_retry",
            "provider_evidence": messages,
        }

    acquisition_evidence = [m for m in messages if PROVIDER_ACQUISITION_FAILURE_RE.search(m)]
    if conclusion in ("cancelled", "failure") and acquisition_evidence:
        return {
            **base,
            "classification": "confirmed_unassigned_hosted_runner",
            "retryable": True,
            "reason": "provider_confirmed_hosted_runner_unassigned",
            "provider_evidence": messages,
        }

    return {
        **base,
        "classification": "user_cancelled_or_unconfirmed",
        "retryable": False,
        "reason": "missing_provider_runner_acquisition_evidence",
        "provider_evidence": messages,
    }


def evaluate_native_matrix_outcomes(classified_jobs):
    groups = {}
    for job in classified_jobs:
        prefix = job["prefix"]
        if prefix not in ELIGIBLE_JOB_PREFIXES:
            continue
        if job["classification"] == "skipped" and job["target"] is None:
            continue
        groups.setdefault(prefix, {})
        if job["target"] in REQUIRED_NATIVE_TARGETS:
            groups[prefix][job["target"]] = {
                "classification": job["classification"],
                "conclusion": job["conclusion"],
                "job_id": job["job_id"],
                "job_url": job["url"],
                "runner_label": job["runner_label"],
            }

    summary = {}
    for prefix, target_map in sorted(groups.items()):
        targets = {}
        missing = []
        for target in REQUIRED_NATIVE_TARGETS:
            if target in target_map:
                targets[target] = target_map[target]
            else:
                missing.append(target)
                targets[target] = {
                    "classification": "missing",
                    "conclusion": "missing",
                    "job_id": None,
                    "job_url": "",
                    "runner_label": None,
                }
        summary[prefix] = {
            "required_targets": list(REQUIRED_NATIVE_TARGETS),
            "missing_targets": missing,
            "all_four_accounted": not missing,
            "all_four_succeeded": not missing and all(
                targets[t]["classification"] == "succeeded" for t in REQUIRED_NATIVE_TARGETS
            ),
            "targets": targets,
        }
    return summary


def is_run_superseded(run, newer_runs):
    run_id = run.get("id")
    run_number = int(run.get("run_number") or 0)
    head_branch = run.get("head_branch")
    event = run.get("event")
    head_repo = (run.get("head_repository") or {}).get("full_name")
    for other in newer_runs or ():
        if other.get("id") == run_id:
            continue
        if head_branch and other.get("head_branch") != head_branch:
            continue
        if event and other.get("event") != event:
            continue
        other_repo = (other.get("head_repository") or {}).get("full_name")
        if head_repo and other_repo and other_repo != head_repo:
            continue
        other_number = int(other.get("run_number") or 0)
        if other_number > run_number:
            return other
    return None


def plan_recovery(
    run,
    jobs,
    annotations_by_job_id,
    *,
    repo="DecapodLabs/memoria",
    newer_runs=(),
    max_retries=DEFAULT_MAX_CAPACITY_RETRIES,
    backoff_seconds=DEFAULT_BACKOFF_SECONDS,
    expected_workflow_name=DEFAULT_WORKFLOW_NAME,
):
    run_id = run.get("id")
    run_url = run.get("html_url") or f"https://github.com/{repo}/actions/runs/{run_id}"
    head_sha = run.get("head_sha") or ""
    attempt = int(run.get("run_attempt") or 1)
    max_attempts = 1 + int(max_retries)

    classified = [
        classify_job(job, annotations_by_job_id.get(job.get("id"), ()))
        for job in jobs
    ]
    native_outcomes = evaluate_native_matrix_outcomes(classified)
    preserved_jobs = [
        {"job_id": j["job_id"], "name": j["name"], "url": j["url"], "target": j["target"]}
        for j in classified
        if j["classification"] == "succeeded"
    ]
    non_success = [
        j for j in classified
        if j["classification"] not in ("succeeded", "skipped")
    ]
    retryable_jobs = [j for j in non_success if j["retryable"]]
    blocking_jobs = [j for j in non_success if not j["retryable"]]

    base = {
        "schema_version": "memoria.runner-recovery.v1",
        "repo": repo,
        "run_id": run_id,
        "run_url": run_url,
        "workflow_name": run.get("name") or "",
        "event": run.get("event") or "",
        "head_branch": run.get("head_branch") or "",
        "head_sha": head_sha,
        "run_attempt": attempt,
        "max_attempts": max_attempts,
        "preserved_successful_jobs": preserved_jobs,
        "affected_jobs": retryable_jobs,
        "blocking_jobs": blocking_jobs,
        "native_outcomes": native_outcomes,
        "rerun_dispatched": False,
    }

    if expected_workflow_name and run.get("name") != expected_workflow_name:
        return {**base, "action": "no_action", "reason": "unexpected_workflow"}

    if run.get("status") != "completed":
        return {**base, "action": "no_action", "reason": "run_not_completed"}

    superseded_by = is_run_superseded(run, newer_runs)
    if superseded_by is not None:
        return {
            **base,
            "action": "no_action",
            "reason": "superseded_run",
            "superseded_by_run_id": superseded_by.get("id"),
            "superseded_by_sha": superseded_by.get("head_sha"),
        }

    if run.get("conclusion") == "success":
        all_complete = all(g["all_four_succeeded"] for g in native_outcomes.values()) if native_outcomes else True
        return {
            **base,
            "action": "no_action",
            "reason": "run_succeeded" if all_complete else "incomplete_native_outcomes",
        }

    if not non_success:
        return {**base, "action": "no_action", "reason": "no_failed_jobs"}

    if blocking_jobs:
        return {
            **base,
            "action": "no_action",
            "reason": "non_capacity_failure_present",
        }

    affected_prefixes = {j["prefix"] for j in retryable_jobs}
    incomplete_groups = [
        prefix for prefix in sorted(affected_prefixes)
        if prefix not in native_outcomes or not native_outcomes[prefix]["all_four_accounted"]
    ]
    if incomplete_groups:
        return {
            **base,
            "action": "no_action",
            "reason": "incomplete_native_matrix_outcomes",
            "incomplete_groups": incomplete_groups,
        }

    # Ensure no already-failed publication job is ever implicitly replayed.
    publication_failures = [
        j for j in classified
        if j["prefix"] in PROTECTED_PUBLICATION_JOBS and j["classification"] not in ("succeeded", "skipped")
    ]
    if publication_failures:
        return {
            **base,
            "action": "no_action",
            "reason": "publication_job_failed_manual_review_required",
        }

    if attempt >= max_attempts:
        return {
            **base,
            "action": "exhausted",
            "reason": "capacity_retries_exhausted",
            "exhausted_attempts": attempt,
            "manual_recovery_command": f"gh run rerun {run_id} --failed -R {repo}",
        }

    delay = backoff_seconds[min(attempt - 1, len(backoff_seconds) - 1)]
    return {
        **base,
        "action": "rerun_failed_jobs",
        "reason": "confirmed_unassigned_hosted_runner",
        "next_attempt": attempt + 1,
        "backoff_seconds": delay,
        "endpoint": f"repos/{repo}/actions/runs/{run_id}/rerun-failed-jobs",
    }


def format_summary(decision):
    lines = [
        "### Distribution Hosted-Runner Recovery",
        "",
        f"- **Run:** [{decision['run_id']}]({decision['run_url']}) (attempt `{decision['run_attempt']}/{decision['max_attempts']}`)",
        f"- **Revision:** `{decision['head_sha']}` (`{decision['event']}` on `{decision['head_branch']}`)",
        f"- **Action:** `{decision['action']}` (`{decision['reason']}`)",
        f"- **Preserved successful jobs:** `{len(decision['preserved_successful_jobs'])}`",
    ]
    if decision["action"] == "rerun_failed_jobs":
        lines.append(
            f"- **Scheduled retry:** attempt `{decision['next_attempt']}/{decision['max_attempts']}` "
            f"after `{decision['backoff_seconds']}s` backoff via `POST {decision['endpoint']}`"
        )
    elif decision["action"] == "exhausted":
        lines.append(
            f"- **Exhausted attempts:** `{decision['exhausted_attempts']}/{decision['max_attempts']}` — "
            f"manual recovery: `{decision['manual_recovery_command']}`"
        )

    if decision["affected_jobs"]:
        lines.extend(["", "#### Confirmed Unassigned Hosted Jobs", ""])
        for job in decision["affected_jobs"]:
            lines.append(
                f"- [{job['name']}]({job['url']}) — target=`{job['target']}`, "
                f"runner=`{job['runner_label']}`, runner_id=`{job['runner_id']}`, "
                f"steps=`{job['steps_count']}`"
            )

    if decision["blocking_jobs"]:
        lines.extend(["", "#### Non-Capacity Failures (Not Auto-Retried)", ""])
        for job in decision["blocking_jobs"]:
            lines.append(
                f"- [{job['name']}]({job['url']}) — classification=`{job['classification']}`, "
                f"reason=`{job['reason']}`, target=`{job['target']}`, runner=`{job['runner_label']}`"
            )

    if decision["native_outcomes"]:
        lines.extend(["", "#### Native Four-Target Matrix Outcomes", ""])
        for group, info in sorted(decision["native_outcomes"].items()):
            statuses = ", ".join(
                f"{target}={info['targets'][target]['classification']}"
                for target in REQUIRED_NATIVE_TARGETS
            )
            lines.append(f"- `{group}` (all_four_succeeded=`{info['all_four_succeeded']}`): {statuses}")

    return "\n".join(lines) + "\n"


class GhCliClient:
    """Thin wrapper over `gh api` so recovery never embeds raw token handling."""

    def get_json(self, endpoint):
        out = subprocess.check_output(["gh", "api", endpoint], text=True)
        return json.loads(out)

    def post(self, endpoint):
        subprocess.run(["gh", "api", "-X", "POST", endpoint], check=True)


def execute_recovery(
    repo,
    run_id,
    *,
    client=None,
    dry_run=False,
    max_retries=DEFAULT_MAX_CAPACITY_RETRIES,
    backoff_seconds=DEFAULT_BACKOFF_SECONDS,
    sleep_fn=time.sleep,
    expected_workflow_name=DEFAULT_WORKFLOW_NAME,
):
    client = client or GhCliClient()
    run = client.get_json(f"repos/{repo}/actions/runs/{run_id}")
    attempt = int(run.get("run_attempt") or 1)
    jobs_payload = client.get_json(f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    jobs = jobs_payload.get("jobs", [])

    annotations_by_job_id = {}
    for job in jobs:
        if job.get("conclusion") not in ("success", "skipped"):
            job_id = job.get("id")
            if job_id is not None:
                annotations_by_job_id[job_id] = client.get_json(
                    f"repos/{repo}/check-runs/{job_id}/annotations"
                )

    newer_runs = []
    workflow_id = run.get("workflow_id")
    head_branch = run.get("head_branch")
    if workflow_id and head_branch:
        runs_payload = client.get_json(
            f"repos/{repo}/actions/workflows/{workflow_id}/runs?branch={head_branch}&per_page=10"
        )
        newer_runs = runs_payload.get("workflow_runs", [])

    decision = plan_recovery(
        run,
        jobs,
        annotations_by_job_id,
        repo=repo,
        newer_runs=newer_runs,
        max_retries=max_retries,
        backoff_seconds=backoff_seconds,
        expected_workflow_name=expected_workflow_name,
    )

    if decision["action"] == "rerun_failed_jobs" and not dry_run:
        sleep_fn(decision["backoff_seconds"])
        client.post(decision["endpoint"])
        decision["rerun_dispatched"] = True

    return decision


def main(argv=None):
    parser = argparse.ArgumentParser(description="Recover unassigned hosted distribution jobs")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "DecapodLabs/memoria"))
    parser.add_argument("--run-id", required=True, type=int)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--max-retries", type=int, default=DEFAULT_MAX_CAPACITY_RETRIES)
    parser.add_argument("--summary-file", default=os.environ.get("GITHUB_STEP_SUMMARY") or None)
    args = parser.parse_args(argv)

    decision = execute_recovery(
        args.repo,
        args.run_id,
        dry_run=args.dry_run,
        max_retries=args.max_retries,
    )
    summary = format_summary(decision)
    if args.summary_file:
        with Path(args.summary_file).open("a", encoding="utf-8") as handle:
            handle.write(summary)
    print(json.dumps(decision, indent=2, sort_keys=True))
    if decision["action"] == "exhausted":
        sys.stderr.write(
            f"Hosted runner capacity retries exhausted for run {decision['run_id']} "
            f"({decision['run_url']}) after {decision['exhausted_attempts']}/{decision['max_attempts']} attempts.\n"
        )
        for job in decision["affected_jobs"]:
            sys.stderr.write(
                f"  - target={job['target']} runner={job['runner_label']} job={job['url']}\n"
            )
        raise SystemExit(1)


if __name__ == "__main__":
    main()
