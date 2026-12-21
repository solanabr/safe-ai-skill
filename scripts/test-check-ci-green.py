#!/usr/bin/env python3
"""Offline tests for the read-only pre-tag check. Run with python3 -I scripts/test-check-ci-green.py."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("check-ci-green.sh")
REPO = "solanabr/safe-ai-skill"
API = f"https://api.github.com/repos/{REPO}/"
# Trimmed from the v1.3.12 CI run, main ruleset 26882739 and PR 99. Preserve
# the empty pull_requests array GitHub returned after the PR was merged.
SHA = "ee3912676b8e417b21fc7116e9f2437b80ab4b17"
RUN = {
    "id": 49943485193, "name": "CI", "run_number": 247, "run_attempt": 1,
    "head_sha": SHA, "head_branch": "release/v1.3.12", "event": "pull_request",
    "path": ".github/workflows/ci.yml", "status": "completed", "conclusion": "success",
    "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO},
    "pull_requests": [],
}
PR = {
    "number": 99,
    "head": {"sha": SHA, "ref": RUN["head_branch"], "repo": {"full_name": REPO}},
    "base": {"ref": "main", "repo": {"full_name": REPO}},
}
REQUIRED = {
    153937212291: "Verify binary provenance",
    153937212340: "Package + script checks",
    153937212402: "Shim tests / ubuntu-latest",
    153937212433: "Lint (fmt + clippy)",
    153937212462: "Latency budget",
    153937212551: "Verify committed plugin binaries",
    153937267546: "Cross-build / x86_64-apple-darwin",
    153937267558: "Build + test / macos-arm64",
    153937267632: "Shim tests / macos-15",
    153937267704: "Linux static (musl) / x86_64-unknown-linux-musl",
    153937267710: "Linux static (musl) / aarch64-unknown-linux-musl",
    153937267753: "Binary versions / macos-15",
    153937267838: "Binary versions / ubuntu-24.04",
    153937267919: "Binary versions / ubuntu-24.04-arm",
    153942867305: "Build + test / linux-x64",
    153943043967: "Windows / x86_64-pc-windows-msvc",
}
RUNS = f"actions/workflows/ci.yml/runs?head_sha={SHA}&per_page=100&page=1"
JOBS = f"actions/runs/{RUN['id']}/jobs?filter=latest&per_page=100&page=1"
PULLS = f"commits/{SHA}/pulls?per_page=100&page=1"
RULES = "rules/branches/main?per_page=100&page=1"

# A fake curl accepts only the recorded GETs. The production script has no
# switch to substitute a different repository, host or reply.
CURL = r'''#!/usr/bin/env python3
import json, sys
from pathlib import Path
here = Path(__file__).parent
args = sys.argv[1:]
assert args[args.index("--request")+1] == "GET", args
url = args[-1]
replies = json.loads((here / "replies").read_text())
assert url in replies, url
with (here / "requests").open("a") as f:
    f.write(url + "\n")
reply = replies[url]
if isinstance(reply, dict) and "next_reply" in reply:
    replies[url] = reply.pop("next_reply")
    (here / "replies").write_text(json.dumps(replies))
if reply == "unavailable":
    sys.exit(22)
print(reply if isinstance(reply, str) else json.dumps(reply))
'''


class CheckCI(unittest.TestCase):
    def setUp(self):
        self.run_data = dict(RUN)
        self.jobs = [
            dict(id=number, name=name, run_id=RUN["id"], head_sha=SHA, run_attempt=1,
                 head_branch=RUN["head_branch"], status="completed", conclusion="success")
            for number, name in REQUIRED.items()
        ]
        self.checks = [dict(context=name, integration_id=15368) for name in REQUIRED.values()]

    def check(self, result, needle, override=None, sha=SHA):
        fixture = {
            RULES: [{"type": "required_status_checks",
                     "parameters": {"required_status_checks": self.checks}}],
            RUNS: {"total_count": 1, "workflow_runs": [self.run_data]},
            PULLS: [PR],
            JOBS: {"total_count": len(self.jobs), "jobs": self.jobs},
        }
        fixture.update(override or {})
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "curl").write_text(CURL)
            (root / "curl").chmod(0o700)
            (root / "replies").write_text(json.dumps({API + k: v for k, v in fixture.items()}))
            env = dict(os.environ, PATH=folder + os.pathsep + os.environ["PATH"])
            for name in ("HOME", "XDG_DATA_HOME", "CLAUDE_PLUGIN_DATA", "CLAUDE_CONFIG_DIR"):
                env[name] = tempfile.mkdtemp(dir=root)
            proc = subprocess.run(
                ["sh", str(SCRIPT), sha], env=env, capture_output=True, text=True, timeout=15
            )
            output = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, result, output)
            self.assertIn(needle, output)
            if result == 0:
                requests = (root / "requests").read_text().splitlines()
                self.assertIn(API + RULES, requests)
                self.assertGreaterEqual(requests.count(API + RUNS), 2)
                self.assertIn(API + JOBS, requests)
                self.assertIn(SHA, output)
                self.assertIn(str(self.run_data["id"]), output)
            if sha != SHA:
                self.assertFalse((root / "requests").exists())

    def test_tag_commit(self):
        self.check(0, "16/16")

    def test_optional_failures_and_pending_jobs_do_not_gate(self):
        self.run_data["conclusion"] = "failure"
        for number, name in enumerate(("Grok hooks", "Windows npm", "Unrelated"), 1):
            self.jobs.append(dict(self.jobs[0], id=number, name=name, conclusion="failure"))
        self.jobs[-1].update(status="in_progress", conclusion=None)
        self.check(0, "16/16")

    def test_each_required_check_is_required(self):
        for job in self.jobs:
            with self.subTest(name=job["name"]):
                job["conclusion"] = "failure"
                self.check(1, job["name"])
                job["conclusion"] = "success"

    def test_queued_and_non_success_states(self):
        job = self.jobs[0]
        for status, outcome in (("queued", None), ("in_progress", None), ("completed", "skipped"),
                                ("completed", "neutral"), ("completed", "cancelled"),
                                ("completed", "timed_out")):
            with self.subTest(status=status, outcome=outcome):
                job.update(status=status, conclusion=outcome)
                self.check(1, job["name"])

    def test_missing_aggregate_and_quick_substitute(self):
        job = self.jobs.pop()
        self.jobs[0]["name"] = "Quick tests / linux-x64"
        self.check(1, job["name"])

    def test_ineligible_run(self):
        for field, value in (("event", "push"), ("head_sha", "a" * 40),
                             ("path", ".github/workflows/release.yml"), ("head_branch", "feature"),
                             ("head_repository", {"full_name": "some/fork"})):
            with self.subTest(field=field):
                self.run_data = {**RUN, field: value}
                self.check(1, "no eligible")

    def test_pull_request_must_target_main(self):
        self.check(1, "no eligible", {PULLS: [dict(PR, base=dict(PR["base"], ref="dev"))]})

    def test_eligible_manual_run(self):
        self.run_data["event"] = "workflow_dispatch"
        self.check(0, "16/16", {PULLS: []})

    def test_missing_run(self):
        self.check(1, "no eligible", {RUNS: {"total_count": 0, "workflow_runs": []}})

    def test_newer_run_cannot_borrow_an_older_success(self):
        newer = dict(RUN, id=RUN["id"] + 1, run_number=248)
        self.check(1, "0/16", {
            RUNS: {"total_count": 2, "workflow_runs": [RUN]},
            RUNS[:-1]+"2": {"total_count": 2, "workflow_runs": [newer]},
            JOBS.replace(str(RUN["id"]), str(newer["id"])): {"total_count": 0, "jobs": []},
        })

    def test_latest_jobs_of_partial_rerun_across_pages(self):
        self.run_data["run_attempt"] = 2
        self.jobs[0]["run_attempt"] = 2
        self.check(0, "16/16", {
            JOBS: {"total_count": 16, "jobs": self.jobs[:12]},
            JOBS[:-1]+"2": {"total_count": 16, "jobs": self.jobs[12:]},
        })

    def test_mismatched_job_identity(self):
        for key, value in (("head_sha", "b" * 40), ("run_id", 1), ("run_attempt", 2)):
            with self.subTest(field=key):
                job = dict(self.jobs[0], **{key: value})
                self.check(2, "job", {JOBS: {"total_count": 16, "jobs": [job] + self.jobs[1:]}})

    def test_stale_attempt(self):
        self.run_data["run_attempt"] = 2
        self.check(1, "attempt")

    def test_rerun_started_during_check(self):
        self.check(1, "changed", {RUNS: {
            "total_count": 1, "workflow_runs": [RUN],
            "next_reply": {"total_count": 1, "workflow_runs": [dict(RUN, run_attempt=2)]},
        }})

    def test_duplicate_name(self):
        self.jobs.append(dict(self.jobs[0], id=42))
        self.check(2, "duplicate")

    def test_changed_rules(self):
        self.checks[0]["integration_id"] = 42
        self.check(2, "rules")

    def test_bad_input(self):
        self.check(2, "SHA", sha="not-a-commit")

    def test_api_failure(self):
        self.check(2, "GET", {RUNS: "unavailable"})

    def test_malformed_json(self):
        self.check(2, "JSON", {JOBS: "{"})

    def test_partial_response(self):
        self.check(2, "incomplete", {
            JOBS: {"total_count": 17, "jobs": self.jobs},
            JOBS[:-1]+"2": {"total_count": 17, "jobs": []},
        })


if __name__ == "__main__":
    unittest.main()
