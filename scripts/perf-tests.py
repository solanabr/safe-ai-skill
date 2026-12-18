#!/usr/bin/env python3
"""perf-tests.py — every test with a SAFE_AI_SKILL_PERF budget is run by the latency job.

    python3 -I scripts/perf-tests.py [--workflow .github/workflows/ci.yml]

A wall-clock budget counts only when SAFE_AI_SKILL_PERF is set (`perf_assertions_enabled()`,
or the variable read directly), which only ci.yml's `latency` job does. This lists each test
whose body reaches such a budget, directly or through a helper in the same file, and fails
when one of them is not named in that job, so a new budget cannot go unchecked. A test file
the job runs in full (a line ending in `--test <name>`) counts for all of its tests.

Bodies are found by rustfmt's layout (ci.yml checks `cargo fmt`): a `fn` ends at the first
line holding only `}` at the indent of its `fn` line. Exits 1 when a test is missing, 2 on a
setup error.
"""

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(ROOT, "crates", "engine")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "ci.yml")

GATE = re.compile(r'\bperf_assertions_enabled\(\)|var_os\("SAFE_AI_SKILL_PERF"\)')
FN = re.compile(
    r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)"
)
GATE_FN = "perf_assertions_enabled"


def code(line):
    """`line` without a trailing `//` comment (a `//` inside a string is rare enough here)."""
    return line.split("//", 1)[0]


def functions(lines):
    """(name, first line, last line, is_test) for each `fn` with a body."""
    out = []
    for i, line in enumerate(lines):
        m = FN.match(line)
        if not m:
            continue
        indent, name = m.group(1), m.group(2)
        end = None
        for j in range(i, len(lines)):
            text = code(lines[j]).rstrip()
            if j == i and text.endswith("}") and "{" in text:
                end = j
                break
            if j > i and lines[j].rstrip() == indent + "}":
                end = j
                break
            if text.endswith(";") and "{" not in "".join(lines[i : j + 1]):
                break
        if end is None:
            continue
        attrs = []
        k = i - 1
        while k >= 0 and lines[k].strip().startswith(("#[", "//")):
            attrs.append(lines[k].strip())
            k -= 1
        is_test = any(a.startswith("#[test]") for a in attrs)
        out.append((name, i, end, is_test))
    return out


def gated_tests(path):
    """Names of the tests in `path` that reach a SAFE_AI_SKILL_PERF budget."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    fns = functions(lines)
    body = {
        (name, start): "\n".join(code(l) for l in lines[start + 1 : end + 1])
        for name, start, end, _ in fns
    }
    gated = {
        name
        for name, start, _, is_test in fns
        if not is_test and name != GATE_FN and GATE.search(body[(name, start)])
    }
    changed = True
    while changed:
        changed = False
        for name, start, _, is_test in fns:
            if is_test or name in gated or name == GATE_FN:
                continue
            if any(re.search(r"\b" + h + r"\s*(?:::<[^>]*>)?\(", body[(name, start)]) for h in gated):
                gated.add(name)
                changed = True
    tests = []
    for name, start, _, is_test in fns:
        if not is_test:
            continue
        text = body[(name, start)]
        if GATE.search(text) or any(
            re.search(r"\b" + h + r"\s*(?:::<[^>]*>)?\(", text) for h in gated
        ):
            tests.append(name)
    return tests


def sources():
    for sub in ("src", "tests"):
        for dirpath, dirnames, filenames in os.walk(os.path.join(ENGINE, sub)):
            dirnames.sort()
            for name in sorted(filenames):
                if name.endswith(".rs"):
                    yield os.path.join(dirpath, name)


def latency_job(workflow):
    """The text of the `latency` job in `workflow`."""
    with open(workflow, encoding="utf-8") as f:
        lines = f.read().split("\n")
    start = next((i for i, l in enumerate(lines) if l.rstrip() == "  latency:"), None)
    if start is None:
        return None
    end = next(
        (i for i in range(start + 1, len(lines)) if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[i])),
        len(lines),
    )
    return "\n".join(lines[start:end])


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--workflow", default=WORKFLOW)
    args = parser.parse_args()

    job = latency_job(args.workflow)
    if job is None:
        print(f"perf-tests: no `latency` job in {args.workflow}", file=sys.stderr)
        return 2
    found = []
    for path in sources():
        for name in gated_tests(path):
            found.append((os.path.relpath(path, ROOT), name))
    if not found:
        print("perf-tests: no test with a SAFE_AI_SKILL_PERF budget found", file=sys.stderr)
        return 2
    run_in_full = set(re.findall(r"--test\s+([\w-]+)[ \t]*$", job, re.MULTILINE))
    tests_dir = os.path.join("crates", "engine", "tests")

    def runs(path, name):
        if os.path.dirname(path) == tests_dir and os.path.basename(path)[:-3] in run_in_full:
            return True
        return re.search(r"\b" + re.escape(name) + r"\b", job) is not None

    missing = [(p, n) for p, n in found if not runs(p, n)]
    for path, name in found:
        mark = "MISSING" if (path, name) in missing else "ok"
        print(f"{mark:7} {path} {name}")
    print(f"{len(found)} tests with a SAFE_AI_SKILL_PERF budget, {len(missing)} not in the latency job")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
