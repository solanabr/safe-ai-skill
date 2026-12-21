#!/usr/bin/env python3
"""Seeded, offline hook input checks. Only the two engine hooks run, never the input."""

import argparse
import json
import os
from pathlib import Path
import random
import resource
import signal
import subprocess
import sys
import tempfile
import time

SEED = 1313
COUNT = 128
HOOKS = ("gate-bash", "gate-bash-secrets")
MAX_INPUT = 16 * 1024
MAX_OUTPUT = 8 * 1024
PER_CALL = 2.0
TOTAL = 90.0


class Failure(Exception):
    """A supervisor limit or an unexpected hook result."""


def cases():
    """Vary benign argv, JSON encoding and unused input fields deterministically."""
    rng = random.Random(SEED)
    for n in range(COUNT // len(HOOKS)):
        program = rng.choice(["cat", "wc -l", "head -n 2", "ls"])
        file = rng.choice(["notes.txt", "./notes.txt", "docs/info.md", "docs/café.md"])
        quote = rng.choice(["", "'", '"'])
        command = program + rng.choice([" ", "   ", "\t"]) + quote + file + quote
        body = {
            "hook_event_name": "PreToolUse",
            "cwd": ".",
            "tool_name": "Bash",
            "tool_input": {"command": command, "extra": [None, n, [quote, file]]},
        }
        raw = json.dumps(body, ensure_ascii=bool(n % 2), indent=rng.choice([None, 0, 2])).encode()
        for hook in HOOKS:
            # Pin the gate's malformed-input answer as well as ordinary silence.
            if n == 0 and hook == "gate-bash":
                yield hook, b"", "ask"
            else:
                yield hook, raw, ""


def limits():
    # Only the single-threaded supervisor forks. Output goes to regular files,
    # with one extra byte to distinguish overflow from exactly MAX_OUTPUT.
    for key, value in [
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_NOFILE, 64),
        (resource.RLIMIT_FSIZE, MAX_OUTPUT + 1),
        (resource.RLIMIT_CPU, 2),
    ]:
        _, hard = resource.getrlimit(key)
        bound = value if hard == resource.RLIM_INFINITY else min(value, hard)
        resource.setrlimit(key, (bound, bound))
    if sys.platform.startswith("linux"):
        # The CI container has a separate limit for the entire process group.
        memory = 512 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))


def verdict(raw):
    if not raw:
        return ""
    try:
        output = json.loads(raw)["hookSpecificOutput"]
        label = output["permissionDecision"]
        reason = output["permissionDecisionReason"]
        if (output["hookEventName"] != "PreToolUse" or label != "ask"
                or not isinstance(reason, str) or "hook input is malformed" not in reason
                or "the gate failed" in reason or "time limit" in reason):
            raise Failure("unexpected hook response")
        return label
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise Failure("invalid response schema") from exc


def check(engine, hook, raw, want, deadline):
    if hook not in HOOKS or len(raw) > MAX_INPUT:
        raise Failure("invalid input")
    end = min(deadline, time.monotonic() + PER_CALL)
    with tempfile.TemporaryDirectory(prefix="hook-fuzz-") as tmp:
        root = Path(tmp)
        project = root / "project"
        (project / ".git").mkdir(parents=True)
        (project / "docs").mkdir()
        for name in ["notes.txt", "docs/info.md", "docs/café.md"]:
            (project / name).write_bytes(b"example\n")
        env = {}
        for key in ["HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_PLUGIN_DATA", "XDG_DATA_HOME",
                    "XDG_CONFIG_HOME", "SAFE_AI_SKILL_DATA", "PATH", "TMPDIR"]:
            folder = root / key
            folder.mkdir()
            env[key] = str(folder)
        with (tempfile.TemporaryFile(dir=root) as stdin,
              tempfile.TemporaryFile(dir=root) as stdout,
              tempfile.TemporaryFile(dir=root) as stderr):
            stdin.write(raw)
            stdin.seek(0)
            if time.monotonic() >= end:
                raise Failure("timeout before launch")
            proc = subprocess.Popen(
                [engine, hook], stdin=stdin, stdout=stdout, stderr=stderr,
                cwd=project, env=env, start_new_session=True, preexec_fn=limits,
            )
            try:
                status = proc.wait(timeout=max(0, end - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise Failure("child timeout") from exc
            finally:
                # A successful leader can leave a descendant holding output open.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            if any(stream.tell() > MAX_OUTPUT for stream in (stdout, stderr)):
                raise Failure("output limit exceeded")
            if status != 0:
                raise Failure(f"exit {status}")
            if time.monotonic() > end:
                raise Failure("child timeout")
            stdout.seek(0)
            stderr.seek(0)
            if b"panicked" in stderr.read(MAX_OUTPUT):
                raise Failure("engine panic")
            got = verdict(stdout.read(MAX_OUTPUT))
            if got != want:
                raise Failure(f"expected {want!r}, got {got!r}")


def run(engine, rows):
    deadline = time.monotonic() + TOTAL
    done = 0
    for n, (hook, raw, want) in enumerate(rows, 1):
        if n > COUNT:
            raise Failure("excess case count")
        try:
            check(engine, hook, raw, want, deadline)
        except (Failure, OSError, subprocess.SubprocessError) as exc:
            raise Failure(f"seed={SEED} case={n} hook={hook} failed: {exc}") from exc
        done += 1
    if done != COUNT:
        raise Failure(f"case count {done}, expected {COUNT}")
    if time.monotonic() > deadline:
        raise Failure("overall timeout")
    print(f"seed={SEED} cases={done} hooks={','.join(HOOKS)} passed")


def cancel(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGHUP, cancel)
    try:
        run(args.engine.resolve(strict=True), cases())
    except Failure as error:
        parser.exit(1, f"{error}\n")
