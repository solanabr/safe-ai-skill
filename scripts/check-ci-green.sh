#!/bin/sh
# Usage: sh scripts/check-ci-green.sh <full vendor commit SHA>
# Read-only, with optional GH_TOKEN or GITHUB_TOKEN for the GitHub REST API.
# Exit 0 for every required CI job green, 1 for an unqualified commit, 2 for
# bad input, ambiguous evidence or an API error.
set -eu
exec python3 -I - "$@" <<'PY'
import json
import os
import re
import subprocess
import sys

REPO = "solanabr/safe-ai-skill"
API = f"https://api.github.com/repos/{REPO}/"
# Reviewed GitHub Actions contexts from the main branch rules. A change in
# the rules calls for review before this script can declare a release green.
REQUIRED = {
    "Binary versions / macos-15",
    "Binary versions / ubuntu-24.04",
    "Binary versions / ubuntu-24.04-arm",
    "Build + test / linux-x64",
    "Build + test / macos-arm64",
    "Cross-build / x86_64-apple-darwin",
    "Latency budget",
    "Lint (fmt + clippy)",
    "Linux static (musl) / aarch64-unknown-linux-musl",
    "Linux static (musl) / x86_64-unknown-linux-musl",
    "Package + script checks",
    "Shim tests / macos-15",
    "Shim tests / ubuntu-latest",
    "Verify binary provenance",
    "Verify committed plugin binaries",
    "Windows / x86_64-pc-windows-msvc",
}


def get(endpoint):
    # Never put a token in the process arguments or follow a redirect with it.
    token = os.getenv("GH_TOKEN") or os.getenv("GITHUB_TOKEN")
    headers = f"Authorization: Bearer {token}\n" if token else ""
    result = subprocess.run(
        ["curl", "-q", "--silent", "--show-error", "--fail", "--proto", "=https",
         "--max-time", "30", "--request", "GET", "-H", "Accept: application/vnd.github+json",
         "-H", "X-GitHub-Api-Version: 2022-11-28", "-H", "@-", API + endpoint],
        input=headers.encode(), stdout=subprocess.PIPE,
    )
    if result.returncode:
        raise ValueError(f"GET {endpoint} failed")
    try:
        return json.loads(result.stdout)
    except (ValueError, UnicodeError) as error:
        raise ValueError(f"invalid JSON from {endpoint}") from error


def pages(endpoint, key=None):
    """GitHub lists use either plain arrays or total_count plus a named array."""
    sep = "&" if "?" in endpoint else "?"
    rows = []
    total = None
    for page in range(1, 11):
        data = get(f"{endpoint}{sep}per_page=100&page={page}")
        if key:
            if total is None:
                total = data["total_count"]
            if type(total) is not int or total != data["total_count"]:
                break
            data = data[key]
        if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
            raise ValueError(f"invalid page from {endpoint}")
        rows.extend(data)
        if (key and len(rows) == total) or (not key and len(data) < 100):
            return rows
        if not data or (key and len(rows) > total):
            break
    raise ValueError(f"incomplete response from {endpoint}")


def check_rules():
    checks = [
        (item["context"], item["integration_id"])
        for rule in pages("rules/branches/main") if rule["type"] == "required_status_checks"
        for item in rule["parameters"]["required_status_checks"]
    ]
    if len(checks) != len(REQUIRED) or set(checks) != {(name, 15368) for name in REQUIRED}:
        raise ValueError("required main branch rules changed, review the CI job list")


def select_run(sha):
    runs = pages(f"actions/workflows/ci.yml/runs?head_sha={sha}", "workflow_runs")
    pulls = None
    eligible = []
    for run in runs:
        if (run["head_sha"] != sha or run["path"] != ".github/workflows/ci.yml"
                or run["repository"]["full_name"] != REPO
                or (run["head_repository"] or {}).get("full_name") != REPO
                or not re.fullmatch(r"release/v\d+\.\d+\.\d+", run["head_branch"] or "")):
            continue
        if run["event"] == "pull_request":
            # The run's own pull_requests array can be empty after a merge.
            if pulls is None:
                pulls = pages(f"commits/{sha}/pulls")
            if not any(
                pr["head"]["ref"] == run["head_branch"] and pr["head"]["sha"] == sha
                and (pr["head"]["repo"] or {}).get("full_name") == REPO
                and pr["base"]["ref"] == "main" and pr["base"]["repo"]["full_name"] == REPO
                and (not run["pull_requests"]
                     or any(ref["number"] == pr["number"] for ref in run["pull_requests"]))
                for pr in pulls
            ):
                continue
        elif run["event"] != "workflow_dispatch":
            continue
        if not all(type(run[k]) is int and run[k] > 0 for k in ("run_number", "id", "run_attempt")):
            raise ValueError("invalid CI run identity")
        eligible.append(run)
    if not eligible:
        return None
    if len({run["run_number"] for run in eligible}) != len(eligible):
        raise ValueError("duplicate CI run")
    return max(eligible, key=lambda run: run["run_number"])


def check(sha):
    check_rules()
    run = select_run(sha)
    if not run:
        print(f"{sha}: no eligible full CI run on this release commit")
        return 1
    run_id, attempt = run["id"], run["run_attempt"]
    print(f"{sha} https://github.com/{REPO}/actions/runs/{run_id} attempt {attempt}")
    # Ask GitHub for the effective latest jobs in this one run. A rerun of
    # failed jobs can retain successful jobs from an earlier attempt.
    jobs = pages(f"actions/runs/{run_id}/jobs?filter=latest", "jobs")
    results = {}
    for job in jobs:
        name = job["name"]
        if name not in REQUIRED:
            continue
        if name in results:
            raise ValueError(f"duplicate required job: {name}")
        if (job["run_id"] != run_id or job["head_sha"] != sha
                or job["head_branch"] != run["head_branch"]
                or type(job["run_attempt"]) is not int or not 1 <= job["run_attempt"] <= attempt):
            raise ValueError(f"mismatched job identity: {name}")
        results[name] = job
    failures = []
    for name in sorted(REQUIRED):
        job = results.get(name)
        if not job:
            failures.append(f"{name}: missing")
        elif job["status"] != "completed" or job["conclusion"] != "success":
            failures.append(f"{name}: {job['conclusion'] or job['status']}")
    for message in failures:
        print(message)
    if failures:
        print(f"{len(REQUIRED) - len(failures)}/{len(REQUIRED)} required jobs passed")
        return 1
    if not any(job.get("run_attempt") == attempt for job in jobs):
        print("the latest job list does not yet include this attempt")
        return 1
    latest = select_run(sha)
    if not latest or (latest["id"], latest["run_attempt"]) != (run_id, attempt):
        print("the CI run or attempt changed during the check")
        return 1
    print(f"{len(REQUIRED)}/{len(REQUIRED)} required jobs passed")
    return 0


try:
    if len(sys.argv) != 2 or not re.fullmatch("[0-9a-f]{40}", sys.argv[1]):
        raise ValueError("expected the full 40-character commit SHA")
    sys.exit(check(sys.argv[1]))
except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
    print(f"check-ci-green: {error}", file=sys.stderr)
    sys.exit(2)
PY
