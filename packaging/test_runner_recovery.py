import copy
import unittest

import runner_recovery as rr


# Recorded GitHub Actions API metadata from DecapodLabs/memoria#207:
# Run 51217436544 (main @ 8e01b871c25c049442e87197c60af20a4fc86aad)
RECORDED_RUN_51217436544 = {
    "id": 51217436544,
    "name": "Memoria distribution",
    "event": "push",
    "status": "completed",
    "conclusion": "failure",
    "head_branch": "main",
    "head_sha": "8e01b871c25c049442e87197c60af20a4fc86aad",
    "run_attempt": 1,
    "run_number": 42,
    "workflow_id": 462071950,
    "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544",
}

RECORDED_JOBS_51217436544 = [
    {
        "id": 158198809494,
        "name": "plan",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000230579,
        "runner_name": "GitHub Actions 1000230579",
        "labels": ["ubuntu-latest"],
        "steps": [{"name": "step"}] * 6,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158198809494",
    },
    {
        "id": 158199921011,
        "name": "nix (macos-15-intel, x86_64-darwin, x86_64-apple-darwin)",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000230591,
        "runner_name": "GitHub Actions 1000230591",
        "labels": ["macos-15-intel"],
        "steps": [{"name": "step"}] * 7,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158199921011",
    },
    {
        "id": 158199921019,
        "name": "nix (ubuntu-24.04, x86_64-linux, x86_64-unknown-linux-gnu)",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000230592,
        "runner_name": "GitHub Actions 1000230592",
        "labels": ["ubuntu-24.04"],
        "steps": [{"name": "step"}] * 7,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158199921019",
    },
    {
        "id": 158199921069,
        "name": "nix (ubuntu-24.04-arm, aarch64-linux, aarch64-unknown-linux-gnu)",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000230589,
        "runner_name": "GitHub Actions 1000230589",
        "labels": ["ubuntu-24.04-arm"],
        "steps": [{"name": "step"}] * 7,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158199921069",
    },
    {
        "id": 158199921328,
        "name": "nix (macos-latest, aarch64-darwin, aarch64-apple-darwin)",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000230590,
        "runner_name": "GitHub Actions 1000230590",
        "labels": ["macos-latest"],
        "steps": [{"name": "step"}] * 7,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158199921328",
    },
    {
        "id": 158199924469,
        "name": "crates",
        "status": "completed",
        "conclusion": "skipped",
        "runner_id": None,
        "runner_name": None,
        "labels": ["ubuntu-latest"],
        "steps": [],
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158199924469",
    },
    {
        "id": 158199924471,
        "name": "build",
        "status": "completed",
        "conclusion": "skipped",
        "runner_id": None,
        "runner_name": None,
        "labels": [],
        "steps": [],
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158199924471",
    },
    {
        "id": 158199925952,
        "name": "release",
        "status": "completed",
        "conclusion": "skipped",
        "runner_id": None,
        "runner_name": None,
        "labels": ["ubuntu-latest"],
        "steps": [],
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158199925952",
    },
    {
        "id": 158203622482,
        "name": "substitute (ubuntu-24.04, x86_64-linux, x86_64-unknown-linux-gnu)",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000230606,
        "runner_name": "GitHub Actions 1000230606",
        "labels": ["ubuntu-24.04"],
        "steps": [{"name": "step"}] * 6,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158203622482",
    },
    {
        "id": 158203622627,
        "name": "substitute (macos-latest, aarch64-darwin, aarch64-apple-darwin)",
        "status": "completed",
        "conclusion": "cancelled",
        "runner_id": 0,
        "runner_name": "",
        "labels": ["macos-latest"],
        "steps": [],
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158203622627",
    },
    {
        "id": 158203622634,
        "name": "substitute (ubuntu-24.04-arm, aarch64-linux, aarch64-unknown-linux-gnu)",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000230608,
        "runner_name": "GitHub Actions 1000230608",
        "labels": ["ubuntu-24.04-arm"],
        "steps": [{"name": "step"}] * 6,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158203622634",
    },
    {
        "id": 158203622676,
        "name": "substitute (macos-15-intel, x86_64-darwin, x86_64-apple-darwin)",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000230609,
        "runner_name": "GitHub Actions 1000230609",
        "labels": ["macos-15-intel"],
        "steps": [{"name": "step"}] * 6,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158203622676",
    },
]

RECORDED_ANNOTATIONS_51217436544 = {
    158203622627: [
        {
            "annotation_level": "failure",
            "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
        },
        {
            "annotation_level": "notice",
            "message": "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.",
        },
    ]
}

# Recorded PR #216 recurrence (run 51462175188, attempt 1, both macOS nix jobs unassigned)
RECORDED_RUN_51462175188 = {
    "id": 51462175188,
    "name": "Memoria distribution",
    "event": "pull_request",
    "status": "completed",
    "conclusion": "failure",
    "head_branch": "agent/pr-216",
    "head_sha": "42b4e74aac652aad411a805a3e1dff19c573e0f2",
    "run_attempt": 1,
    "run_number": 58,
    "workflow_id": 462071950,
    "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51462175188",
}

RECORDED_JOBS_51462175188 = [
    {
        "id": 159030018417,
        "name": "plan",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000234500,
        "runner_name": "GitHub Actions 1000234500",
        "labels": ["ubuntu-latest"],
        "steps": [{"name": "step"}] * 6,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51462175188/job/159030018417",
    },
    {
        "id": 159042156077,
        "name": "nix (ubuntu-24.04-arm, aarch64-linux, aarch64-unknown-linux-gnu)",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000234584,
        "runner_name": "GitHub Actions 1000234584",
        "labels": ["ubuntu-24.04-arm"],
        "steps": [{"name": "step"}] * 7,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51462175188/job/159042156077",
    },
    {
        "id": 159042156098,
        "name": "nix (macos-latest, aarch64-darwin, aarch64-apple-darwin)",
        "status": "completed",
        "conclusion": "cancelled",
        "runner_id": 0,
        "runner_name": "",
        "labels": ["macos-latest"],
        "steps": [],
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51462175188/job/159042156098",
    },
    {
        "id": 159042156108,
        "name": "nix (ubuntu-24.04, x86_64-linux, x86_64-unknown-linux-gnu)",
        "status": "completed",
        "conclusion": "success",
        "runner_id": 1000234596,
        "runner_name": "GitHub Actions 1000234596",
        "labels": ["ubuntu-24.04"],
        "steps": [{"name": "step"}] * 7,
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51462175188/job/159042156108",
    },
    {
        "id": 159042156143,
        "name": "nix (macos-15-intel, x86_64-darwin, x86_64-apple-darwin)",
        "status": "completed",
        "conclusion": "cancelled",
        "runner_id": 0,
        "runner_name": "",
        "labels": ["macos-15-intel"],
        "steps": [],
        "html_url": "https://github.com/DecapodLabs/memoria/actions/runs/51462175188/job/159042156143",
    },
]

RECORDED_ANNOTATIONS_51462175188 = {
    159042156098: [
        {
            "annotation_level": "failure",
            "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
        },
        {
            "annotation_level": "notice",
            "message": "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.",
        },
    ],
    159042156143: [
        {
            "annotation_level": "failure",
            "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
        },
    ],
}


class FakeGhClient:
    def __init__(self, responses):
        self.responses = responses
        self.posts = []

    def get_json(self, endpoint):
        if endpoint not in self.responses:
            raise AssertionError(f"Unexpected GET {endpoint}")
        return copy.deepcopy(self.responses[endpoint])

    def post(self, endpoint):
        self.posts.append(endpoint)


class RunnerRecoveryTests(unittest.TestCase):
    def test_recorded_run_51217436544_unassigned_macos_substitute_recovers(self):
        decision = rr.plan_recovery(
            RECORDED_RUN_51217436544,
            RECORDED_JOBS_51217436544,
            RECORDED_ANNOTATIONS_51217436544,
        )
        self.assertEqual(decision["action"], "rerun_failed_jobs")
        self.assertEqual(decision["reason"], "confirmed_unassigned_hosted_runner")
        self.assertEqual(decision["next_attempt"], 2)
        self.assertEqual(decision["backoff_seconds"], 30)
        self.assertEqual(
            decision["endpoint"],
            "repos/DecapodLabs/memoria/actions/runs/51217436544/rerun-failed-jobs",
        )
        # All 8 successful jobs (plan + 4 nix + 3 substitute) are preserved.
        self.assertEqual(len(decision["preserved_successful_jobs"]), 8)
        self.assertEqual(len(decision["affected_jobs"]), 1)
        affected = decision["affected_jobs"][0]
        self.assertEqual(affected["target"], "aarch64-apple-darwin")
        self.assertEqual(affected["runner_label"], "macos-latest")
        self.assertEqual(
            affected["url"],
            "https://github.com/DecapodLabs/memoria/actions/runs/51217436544/job/158203622627",
        )
        self.assertTrue(decision["native_outcomes"]["nix"]["all_four_succeeded"])
        self.assertTrue(decision["native_outcomes"]["substitute"]["all_four_accounted"])
        self.assertFalse(decision["native_outcomes"]["substitute"]["all_four_succeeded"])

    def test_recorded_pr216_51462175188_both_macos_nix_jobs_unassigned(self):
        decision = rr.plan_recovery(
            RECORDED_RUN_51462175188,
            RECORDED_JOBS_51462175188,
            RECORDED_ANNOTATIONS_51462175188,
        )
        self.assertEqual(decision["action"], "rerun_failed_jobs")
        self.assertEqual(len(decision["preserved_successful_jobs"]), 3)
        self.assertEqual(
            {(j["target"], j["runner_label"]) for j in decision["affected_jobs"]},
            {
                ("aarch64-apple-darwin", "macos-latest"),
                ("x86_64-apple-darwin", "macos-15-intel"),
            },
        )
        self.assertTrue(decision["native_outcomes"]["nix"]["all_four_accounted"])

    def test_disposable_multi_attempt_recovery_run_until_all_four_native_succeed(self):
        repo = "DecapodLabs/memoria"
        run_id = 51217436544
        sleeps = []

        # Attempt 1: unassigned macOS arm64 substitute job -> backoff + rerun-failed-jobs
        attempt1_client = FakeGhClient({
            f"repos/{repo}/actions/runs/{run_id}": RECORDED_RUN_51217436544,
            f"repos/{repo}/actions/runs/{run_id}/attempts/1/jobs?per_page=100": {
                "jobs": RECORDED_JOBS_51217436544
            },
            f"repos/{repo}/check-runs/158203622627/annotations": RECORDED_ANNOTATIONS_51217436544[158203622627],
            f"repos/{repo}/actions/workflows/462071950/runs?branch=main&per_page=10": {
                "workflow_runs": [RECORDED_RUN_51217436544]
            },
        })
        decision1 = rr.execute_recovery(repo, run_id, client=attempt1_client, sleep_fn=sleeps.append)
        self.assertEqual(decision1["action"], "rerun_failed_jobs")
        self.assertTrue(decision1["rerun_dispatched"])
        self.assertEqual(sleeps, [30])
        self.assertEqual(
            attempt1_client.posts,
            [f"repos/{repo}/actions/runs/{run_id}/rerun-failed-jobs"],
        )

        # Dry run never sleeps or posts
        dry_client = FakeGhClient(attempt1_client.responses)
        dry_sleeps = []
        dry_decision = rr.execute_recovery(
            repo, run_id, client=dry_client, dry_run=True, sleep_fn=dry_sleeps.append
        )
        self.assertEqual(dry_decision["action"], "rerun_failed_jobs")
        self.assertFalse(dry_decision["rerun_dispatched"])
        self.assertEqual(dry_sleeps, [])
        self.assertEqual(dry_client.posts, [])

        # Attempt 2: Apple Silicon substitute succeeds -> all 4 native outcomes green
        run2 = {**RECORDED_RUN_51217436544, "run_attempt": 2, "conclusion": "success"}
        jobs2 = copy.deepcopy(RECORDED_JOBS_51217436544)
        for job in jobs2:
            if job["id"] == 158203622627:
                job["conclusion"] = "success"
                job["runner_id"] = 1000999999
                job["runner_name"] = "GitHub Actions 1000999999"
                job["steps"] = [{"name": "step"}] * 6
        attempt2_client = FakeGhClient({
            f"repos/{repo}/actions/runs/{run_id}": run2,
            f"repos/{repo}/actions/runs/{run_id}/attempts/2/jobs?per_page=100": {"jobs": jobs2},
            f"repos/{repo}/actions/workflows/462071950/runs?branch=main&per_page=10": {
                "workflow_runs": [run2]
            },
        })
        decision2 = rr.execute_recovery(repo, run_id, client=attempt2_client, sleep_fn=sleeps.append)
        self.assertEqual(decision2["action"], "no_action")
        self.assertEqual(decision2["reason"], "run_succeeded")
        self.assertTrue(decision2["native_outcomes"]["nix"]["all_four_succeeded"])
        self.assertTrue(decision2["native_outcomes"]["substitute"]["all_four_succeeded"])
        self.assertEqual(attempt2_client.posts, [])

    def test_exhausted_attempts_surfaces_job_url_target_runner_and_stops(self):
        exhausted_run = {**RECORDED_RUN_51217436544, "run_attempt": 4}
        decision = rr.plan_recovery(
            exhausted_run,
            RECORDED_JOBS_51217436544,
            RECORDED_ANNOTATIONS_51217436544,
            max_retries=3,
        )
        self.assertEqual(decision["action"], "exhausted")
        self.assertEqual(decision["exhausted_attempts"], 4)
        self.assertEqual(decision["max_attempts"], 4)
        summary = rr.format_summary(decision)
        self.assertIn("158203622627", summary)
        self.assertIn("aarch64-apple-darwin", summary)
        self.assertIn("macos-latest", summary)
        self.assertIn("4/4", summary)

    def test_negative_user_cancellation_queued_and_started_not_retried(self):
        # Queued user cancellation has runner_id=0 and steps=[] but NO hosted acquisition failure annotation.
        decision_queued = rr.plan_recovery(
            {**RECORDED_RUN_51217436544, "conclusion": "cancelled"},
            RECORDED_JOBS_51217436544,
            {158203622627: [{"annotation_level": "warning", "message": "The operation was canceled."}]},
        )
        self.assertEqual(decision_queued["action"], "no_action")
        self.assertEqual(decision_queued["reason"], "non_capacity_failure_present")
        self.assertEqual(
            decision_queued["blocking_jobs"][0]["classification"],
            "user_cancelled_or_unconfirmed",
        )

        # User cancellation after runner assigned and steps started
        started_jobs = copy.deepcopy(RECORDED_JOBS_51217436544)
        for job in started_jobs:
            if job["id"] == 158203622627:
                job["runner_id"] = 1000999001
                job["runner_name"] = "GitHub Actions 1000999001"
                job["steps"] = [{"name": "Checkout"}, {"name": "Build"}]
        decision_started = rr.plan_recovery(
            {**RECORDED_RUN_51217436544, "conclusion": "cancelled"},
            started_jobs,
            {},
        )
        self.assertEqual(decision_started["action"], "no_action")
        self.assertEqual(
            decision_started["blocking_jobs"][0]["classification"],
            "cancelled_or_timeout_after_start",
        )

    def test_negative_superseded_timeout_build_failure_checksum_and_auth_denial(self):
        # Superseded by newer run on same branch/event
        newer_run = {**RECORDED_RUN_51217436544, "id": 51219999999, "run_number": 43, "head_sha": "deadbeef"}
        superseded = rr.plan_recovery(
            RECORDED_RUN_51217436544,
            RECORDED_JOBS_51217436544,
            RECORDED_ANNOTATIONS_51217436544,
            newer_runs=[newer_run],
        )
        self.assertEqual(superseded["action"], "no_action")
        self.assertEqual(superseded["reason"], "superseded_run")

        # Superseded by concurrency annotation
        superseded_ann = rr.plan_recovery(
            RECORDED_RUN_51217436544,
            RECORDED_JOBS_51217436544,
            {158203622627: [{"message": "Canceling since a higher priority waiting request for distribution-main exists"}]},
        )
        self.assertEqual(superseded_ann["action"], "no_action")
        self.assertEqual(superseded_ann["blocking_jobs"][0]["classification"], "superseded_run")

        # Post-start timeout
        timeout_jobs = copy.deepcopy(RECORDED_JOBS_51217436544)
        for job in timeout_jobs:
            if job["id"] == 158203622627:
                job["runner_id"] = 1000230700
                job["runner_name"] = "GitHub Actions 1000230700"
                job["steps"] = [{"name": "Build"}]
        timeout_dec = rr.plan_recovery(
            RECORDED_RUN_51217436544,
            timeout_jobs,
            {158203622627: [{"message": "The job running on runner GitHub Actions 1000230700 has exceeded the maximum execution time of 15 minutes."}]},
        )
        self.assertEqual(timeout_dec["action"], "no_action")
        self.assertEqual(timeout_dec["blocking_jobs"][0]["classification"], "execution_timeout")

        # Real failed build alongside unassigned macOS job (mixed failure -> never retry)
        mixed_jobs = copy.deepcopy(RECORDED_JOBS_51217436544)
        for job in mixed_jobs:
            if job["id"] == 158203622482:
                job["conclusion"] = "failure"
        mixed_dec = rr.plan_recovery(
            RECORDED_RUN_51217436544,
            mixed_jobs,
            RECORDED_ANNOTATIONS_51217436544,
        )
        self.assertEqual(mixed_dec["action"], "no_action")
        self.assertEqual(mixed_dec["reason"], "non_capacity_failure_present")
        self.assertEqual(mixed_dec["blocking_jobs"][0]["classification"], "real_build_or_test_failure")

        # Checksum mismatch on release job
        release_fail_jobs = copy.deepcopy(RECORDED_JOBS_51217436544)
        for job in release_fail_jobs:
            if job["name"] == "release":
                job["conclusion"] = "failure"
                job["runner_id"] = 1000230800
                job["runner_name"] = "GitHub Actions 1000230800"
                job["steps"] = [{"name": "Verify release"}]
            if job["id"] == 158203622627:
                job["conclusion"] = "success"
                job["runner_id"] = 1000230801
                job["runner_name"] = "GitHub Actions 1000230801"
                job["steps"] = [{"name": "Substitute"}]
        checksum_dec = rr.plan_recovery(
            RECORDED_RUN_51217436544,
            release_fail_jobs,
            {158199925952: [{"message": "ValueError: SHA256SUMS.txt checksum mismatch"}]},
        )
        self.assertEqual(checksum_dec["action"], "no_action")
        self.assertEqual(checksum_dec["blocking_jobs"][0]["classification"], "checksum_mismatch")

        # Auth denial (HTTP 403) on crates job
        crates_fail_jobs = copy.deepcopy(RECORDED_JOBS_51217436544)
        for job in crates_fail_jobs:
            if job["name"] == "crates":
                job["conclusion"] = "failure"
                job["runner_id"] = 1000230900
                job["runner_name"] = "GitHub Actions 1000230900"
                job["steps"] = [{"name": "Publish"}]
            if job["id"] == 158203622627:
                job["conclusion"] = "success"
                job["runner_id"] = 1000230901
                job["runner_name"] = "GitHub Actions 1000230901"
                job["steps"] = [{"name": "Substitute"}]
        auth_dec = rr.plan_recovery(
            RECORDED_RUN_51217436544,
            crates_fail_jobs,
            {158199924469: [{"message": "status 403 Forbidden for CARGO_REGISTRY_TOKEN"}]},
        )
        self.assertEqual(auth_dec["action"], "no_action")
        self.assertEqual(auth_dec["blocking_jobs"][0]["classification"], "auth_denial")

    def test_requires_all_four_native_outcomes_and_protects_publication_jobs(self):
        # Missing x86_64-apple-darwin from substitute matrix fails closed
        partial_jobs = [j for j in RECORDED_JOBS_51217436544 if j["id"] != 158203622676]
        decision = rr.plan_recovery(
            RECORDED_RUN_51217436544,
            partial_jobs,
            RECORDED_ANNOTATIONS_51217436544,
        )
        self.assertEqual(decision["action"], "no_action")
        self.assertEqual(decision["reason"], "incomplete_native_matrix_outcomes")
        self.assertEqual(
            decision["native_outcomes"]["substitute"]["missing_targets"],
            ["x86_64-apple-darwin"],
        )

        # Even if a publication job (crates/release) were somehow unassigned, never auto-retry it
        pub_unassigned = copy.deepcopy(RECORDED_JOBS_51217436544)
        for job in pub_unassigned:
            if job["id"] == 158203622627:
                job["conclusion"] = "success"
                job["runner_id"] = 1000230999
                job["runner_name"] = "GitHub Actions 1000230999"
                job["steps"] = [{"name": "step"}]
            if job["name"] == "crates":
                job["conclusion"] = "cancelled"
                job["runner_id"] = 0
                job["runner_name"] = ""
                job["steps"] = []
        pub_dec = rr.plan_recovery(
            RECORDED_RUN_51217436544,
            pub_unassigned,
            {158199924469: [{"message": "The job was not acquired by Runner of type hosted even after multiple attempts"}]},
        )
        self.assertEqual(pub_dec["action"], "no_action")
        self.assertEqual(pub_dec["blocking_jobs"][0]["classification"], "ineligible_job")
