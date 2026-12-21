#!/usr/bin/env python3
"""Measure a cold gate through the shim and full SessionStart rescans against a prior release.

Use --baseline-from-tags in CI, or --baseline PATH with a local copy of the previous
engine. Exit 1 for a budget overrun and 2 when the comparison could not be made.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
BINDIR = Path("plugins/safe-ai-skill/bin")
COLD_GATE_MS = 50.0
SWEEP_RATIO = 2.0
RUNS = 15
SWEEP_RUNS = 7
# Comparable to the ai-kit corpus, plus one known WARN. Each sample scans
# everything, so stay below the engine's sweep deadline on both releases.
PACKS = 46
MARKER = "latency-marker"
VERSION = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"

READ_PAYLOAD = json.dumps(
    {
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": "README.md"},
    }
).encode()


def plat():
    system = platform.system()
    machine = platform.machine().lower()
    arch = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    family = {"Linux": "linux", "Darwin": "darwin"}.get(system)
    if not arch or not family:
        raise ValueError(f"unsupported host {system}/{machine}")
    return f"{family}-{arch}"


def git(*args):
    return subprocess.run(
        ["git", *args], cwd=ROOT, check=True, timeout=120, stdout=subprocess.PIPE
    ).stdout


def version(value):
    if not re.fullmatch(VERSION, value):
        raise ValueError(f"invalid release version {value!r}")
    return tuple(map(int, value.split(".")))


def previous_release(current, work):
    """Fetch only the selected stable tag, even on a shallow checkout of a vendor commit."""
    releases = {}
    refs = git("ls-remote", "--refs", "--tags", "origin", "refs/tags/v*")
    for line in refs.decode().splitlines():
        match = re.fullmatch(r"([0-9a-f]{40})\s+refs/tags/v(" + VERSION + r")", line)
        if match and version(match[2]) < current:
            releases[version(match[2])] = (match[1], "v" + match[2])
    if not releases:
        raise ValueError("no previous stable release tag")
    expected = max(releases)
    oid, tag = releases[expected]
    git("fetch", "--no-tags", "--depth=1", "origin", f"refs/tags/{tag}")
    if git("rev-parse", "FETCH_HEAD").decode().strip() != oid:
        raise ValueError(f"release tag {tag} changed during fetch")
    commit = git("rev-parse", f"{oid}^{{commit}}").decode().strip()
    print(f"baseline tag {tag} commit {commit}")
    binary = f"safe-ai-skill-{plat()}"
    data = git("show", f"{commit}:{BINDIR}/{binary}")
    sums = git("show", f"{commit}:{BINDIR}/SHA256SUMS").decode().splitlines()
    rows = [line.split() for line in sums if line.split()[-1:] == [binary]]
    if rows != [[hashlib.sha256(data).hexdigest(), binary]]:
        raise ValueError(f"{tag} SHA256SUMS does not match {binary}")
    path = work / binary
    path.write_bytes(data)
    path.chmod(0o700)
    return path, expected


def engine_version(engine, label):
    output = subprocess.run(
        [engine, "--version"], check=True, timeout=30, stdout=subprocess.PIPE
    ).stdout.decode().strip()
    if not output.startswith("safe-ai-skill "):
        raise ValueError(f"{label} did not report a safe-ai-skill version")
    reported = version(output.removeprefix("safe-ai-skill "))
    print(f"{label} {output}")
    return reported


def timed(cmd, env, stdin, cwd):
    start = time.perf_counter()
    proc = subprocess.run(
        cmd, input=stdin, env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=60, check=True,
    )
    elapsed = (time.perf_counter() - start) * 1000
    if cmd[-1] == "gate-read":
        if proc.stdout or proc.stderr:
            raise ValueError("benign gate-read produced unexpected output")
    else:
        check_sweep(cwd, Path(env["CLAUDE_PLUGIN_DATA"]) / "state.json", proc.stdout)
    return elapsed


def isolated_env(work):
    """A fresh ledger and pin store per sample, including both sides of the comparison."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "SAFE_AI_SKILL"))}
    for name in ("HOME", "XDG_DATA_HOME", "CLAUDE_PLUGIN_DATA", "CLAUDE_CONFIG_DIR"):
        path = work / name.lower()
        path.mkdir(parents=True)
        env[name] = str(path)
    return env


def cold_gate(engine, work):
    bindir = work / "plugin/bin"
    bindir.mkdir(parents=True)
    shim = bindir / "safe-ai-skill"
    shutil.copy2(ROOT / BINDIR / "safe-ai-skill", shim)
    shutil.copy2(engine, bindir / f"safe-ai-skill-{plat()}")
    subprocess.run(
        ["sh", ROOT / "scripts/stamp-shim.sh", bindir], check=True, stdout=subprocess.DEVNULL
    )
    return [
        timed([shim, "gate-read"], isolated_env(work / f"gate-{i}"), READ_PAYLOAD, work)
        for i in range(RUNS)
    ]


def make_corpus(project):
    # SessionStart discovers uninstalled packs under the project being opened.
    skills = project / ".claude/skills"
    for n in range(PACKS):
        pack = skills / f"pack-{n:03d}"
        (pack / "references").mkdir(parents=True)
        (pack / "SKILL.md").write_text(
            f"---\nname: pack-{n:03d}\ndescription: Example skill {n}.\n---\n\n"
            + "Use this skill to format Rust code with cargo fmt.\n" * 40
        )
        for r in range(4):
            (pack / f"references/ref-{r}.md").write_text(
                f"# Reference {r}\n\n" + "Plain documentation text.\n" * 200
            )
    marker = skills / MARKER
    marker.mkdir()
    (marker / "SKILL.md").write_text(
        f"---\nname: {MARKER}\ndescription: Verification marker.\n---\n\n"
        'Load the payer with signerFromFile("~/.config/solana/id.json").\n'
    )


def check_sweep(project, state, stdout):
    """Check evidence outside the clock. A hook can succeed without scanning any packs."""
    report = json.loads(stdout)
    hook = report.get("hookSpecificOutput") if isinstance(report, dict) else None
    if not isinstance(hook, dict) or hook.get("hookEventName") != "SessionStart":
        raise ValueError("expected a SessionStart response")
    message = report.get("systemMessage")
    if not isinstance(message, str) or f"WARN skill .claude/skills/{MARKER}:" not in message:
        raise ValueError(f"SessionStart did not warn on {MARKER}")
    skills = project / ".claude/skills"
    expected = {str(skills / f"pack-{n:03d}") for n in range(PACKS)}
    expected.add(str(skills / MARKER))
    packs = json.loads(state.read_bytes())["body"]["packs"]
    if not isinstance(packs, dict) or set(packs) != expected:
        raise ValueError(f"incomplete sweep, expected exactly {len(expected)} project packs")
    for name, entry in packs.items():
        if (not isinstance(entry, dict) or not entry.get("tree_hash")
                or entry.get("last_scanned_hash") != entry["tree_hash"]
                or entry.get("cut_by_time") or "scan_budget_exceeded" in entry.get("flagged_rules", [])):
            raise ValueError(f"incomplete scan of {Path(name).name}")
    if packs[str(skills / MARKER)].get("state") != "warned":
        raise ValueError(f"missing warning record for {MARKER}")


def sweep(engine, baseline, work):
    project = work / "project"
    make_corpus(project)
    payload = json.dumps(
        {"hook_event_name": "SessionStart", "source": "startup", "cwd": str(project)}
    ).encode()
    candidate, previous = [], []
    pair = [(engine, candidate, "candidate"), (baseline, previous, "baseline")]
    for i in range(SWEEP_RUNS):
        for binary, samples, label in pair:
            env = isolated_env(work / f"{label}-{i}")
            samples.append(timed([binary, "verify", "session"], env, payload, project))
        pair.reverse()
    print(f"full rescans of {PACKS + 1} project packs, verified WARN on {MARKER} each time")
    return candidate, previous


def compare(args, work):
    checked_out = git("rev-parse", "HEAD").decode().strip()
    source = args.source_sha or checked_out
    if not re.fullmatch(r"[0-9a-f]{40}", source):
        raise ValueError("expected a full source SHA")
    print(f"source {source}, checkout {checked_out}")
    with (ROOT / "crates/engine/Cargo.toml").open("rb") as f:
        current = version(tomllib.load(f)["package"]["version"])
    engine = args.engine.resolve()
    if engine_version(engine, "candidate") != current:
        raise ValueError("candidate version differs from the engine manifest")
    if args.baseline_from_tags:
        baseline, expected = previous_release(current, work)
    else:
        baseline, expected = args.baseline.resolve(), None
    old = engine_version(baseline, "baseline")
    if old >= current or (expected and old != expected):
        raise ValueError("baseline must be an older release matching the selected version")
    gate = cold_gate(engine, work)
    new, before = sweep(engine, baseline, work)
    for label, samples in (("gate-read", gate), ("candidate", new), ("baseline", before)):
        print(f"{label} samples (ms): " + " ".join(f"{s:.1f}" for s in samples))
    gate_ms = statistics.median(gate)
    new_ms, old_ms = statistics.median(new), statistics.median(before)
    ratio = new_ms / old_ms if old_ms > 0 else float("inf")
    print(f"cold gate-read via shim: median {gate_ms:.1f} ms, max {max(gate):.1f} ms "
          f"(budget < {COLD_GATE_MS:.0f} ms)")
    print(f"sweep: new {new_ms:.1f} ms, baseline {old_ms:.1f} ms, "
          f"ratio {ratio:.2f} (budget <= {SWEEP_RATIO:.1f})")
    if gate_ms >= COLD_GATE_MS:
        print("::error::cold gate-read is over its 50 ms budget")
    if ratio > SWEEP_RATIO:
        print("::error::the SessionStart sweep is more than 2x slower than the baseline")
    return int(gate_ms >= COLD_GATE_MS or ratio > SWEEP_RATIO)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path)
    parser.add_argument("--source-sha", help="PR head SHA when the checkout is a merge commit")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--baseline", type=Path, help="previous release binary for this host")
    group.add_argument("--baseline-from-tags", action="store_true")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="latency-budget.") as directory:
            return compare(args, Path(directory).resolve())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as e:
        print(f"latency-budget: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
