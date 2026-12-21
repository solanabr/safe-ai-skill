#!/usr/bin/env python3
"""Check that every SAFE_AI_SKILL_PERF budget runs in the latency or corpus workflow.

Follow same-file helpers in rustfmt output. Read the workflows' run steps, their
environment and the cargo targets selected by the latency job's exact-name perf
function or an unfiltered cargo test --release. Exit 1 for missing coverage or 2
for a setup error.
"""

import argparse
import os
import re
import shlex
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(ROOT, "crates", "engine")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "ci.yml")

CORPUS_WORKFLOW = os.path.join(ROOT, ".github", "workflows", "corpus.yml")
PERF = "SAFE_AI_SKILL_PERF"
ALTERNATE_JOBS = {("tests/rules_corpus.rs", "aikit_corpus_acceptance"): "aikit-corpus"}

GATE = re.compile(r'\bperf_assertions_enabled\(\)|var(?:_os)?\("SAFE_AI_SKILL_PERF"\)')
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


def requirements(text):
    """Environment gates that can skip a test, as opposed to enabling more logging."""
    required = {PERF: "1"}
    for cond in re.findall(r"\bif\s+([^{}]+)\{[^{}]*?\breturn\s*;", text):
        guard = re.search(r'\bvar(?:_os)?\(\s*"(\w+)"\s*\)', cond)
        if not guard or guard[1] == PERF:
            continue
        if re.search(r"\.is_(none|err)\(\)\s*$", cond):
            required[guard[1]] = None  # presence
        elif value := re.search(r'!=\s*(?:Ok|Some)\("([^"]*)"\)\s*$', cond):
            required[guard[1]] = value[1]
        else:
            raise ValueError(f"unsupported skip condition: {cond.strip()}")
    return required


def qualified_name(path, lines, start, name):
    """Reconstruct the name used by cargo test -- --exact, including inline modules."""
    parts = os.path.relpath(path, ENGINE).split(os.sep)
    prefix = []
    if parts[0] == "src":
        prefix = parts[1:-1]
        if parts[-1] not in {"mod.rs", "main.rs", "lib.rs"}:
            prefix.append(parts[-1][:-3])
    modules = []
    for line in lines[:start]:
        if not line.strip() or line.lstrip().startswith("//"):
            continue
        indent = len(line) - len(line.lstrip())
        while modules and modules[-1][0] >= indent:
            modules.pop()
        if m := re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*\{", line):
            modules.append((indent, m[1]))
    return "::".join(prefix + [module for _, module in modules] + [name])


def gated_tests(path):
    """Yield the exact name, skip conditions and feature requirement of each budget."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    fns = functions(lines)
    if not any(GATE.search(line) for line in lines):
        return
    body = {start: "\n".join(code(l) for l in lines[start : end + 1])
            for _, start, end, _ in fns}
    helpers = {name: body[start] for name, start, _, test in fns if not test and name != GATE_FN}
    calls = re.compile(r"\b(\w+)\s*(?:::<[^>]*>)?\(")
    attrs = "".join(line for line in lines if line.startswith("#![cfg("))
    for name, start, _, is_test in fns:
        if not is_test:
            continue
        # A skip guard and its budget can live in different helpers in this file.
        reached = [body[start]]
        seen = set()
        for text in reached:
            for other in calls.findall(text):
                if other in helpers and other not in seen:
                    seen.add(other)
                    reached.append(helpers[other])
        text = "\n".join(reached)
        if GATE.search(text):
            cfg = attrs
            i = start - 1
            while i >= 0 and lines[i].strip().startswith(("#[", "//")):
                if lines[i].strip().startswith("#[cfg("):
                    cfg += lines[i]
                i -= 1
            yield qualified_name(path, lines, start, name), requirements(text), '"test-hooks"' in cfg


def sources():
    for sub in ("src", "tests"):
        for dirpath, dirnames, filenames in os.walk(os.path.join(ENGINE, sub)):
            dirnames.sort()
            for name in sorted(filenames):
                if name.endswith(".rs"):
                    yield os.path.join(dirpath, name)


def block(lines, key, indent):
    """Read a block in the workflows' two-space layout, stopping at its next sibling."""
    for i, line in enumerate(lines):
        header = line.split("#", 1)[0].rstrip()
        if header == " " * indent + key + ":" or (
            key == "run" and header in (" " * indent + "run: |", " " * indent + "run: |-")
        ):
            out = []
            for inner in lines[i + 1:]:
                if not inner.strip() or inner.lstrip().startswith("#"):
                    continue
                if not inner.startswith(" " * (indent + 1)):
                    break
                out.append(inner)
            return out
    return []


def environment(lines, indent):
    values = {}
    for line in block(lines, "env", indent):
        key, _, value = line.strip().partition(":")
        values[key] = value.split("#", 1)[0].strip().strip("'\"")
    return values


def commands(workflow, job):
    """Only credit top-level commands in a run step with its own effective env."""
    with open(workflow, encoding="utf-8") as f:
        lines = f.read().splitlines()
    section = block(block(lines, "jobs", 0), job, 2)
    steps = block(section, "steps", 4)
    if not steps:
        raise ValueError(f"no {job} steps in {workflow}")
    defaults = {**environment(lines, 0), **environment(section, 4)}
    starts = [i for i, line in enumerate(steps) if line.startswith("      - ")]
    for i, end in zip(starts, starts[1:] + [len(steps)]):
        step = steps[i:end]
        step[0] = "        " + step[0][8:]
        if any(line.startswith("        if:") for line in step):
            continue  # a conditional step cannot guarantee coverage
        env = {**defaults, **environment(step, 8)}
        for line in step:
            if not line.startswith("        run:"):
                continue
            run = line.split(":", 1)[1].strip()
            if run in {"|", "|-"}:
                run = "\n".join(s[10:] for s in block(step, "run", 8))
            for command in run.replace("\\\n", " ").splitlines():
                if not command.startswith(("perf ", "cargo test ")):
                    continue
                words = shlex.split(command.replace("${{ env.MANIFEST }}", "$MANIFEST"), comments=True)
                parsed = selection(words)
                if parsed:
                    yield (*parsed, env)


def selection(words):
    """Parse the two supported forms: perf ... -- names, or an unfiltered release test."""
    perf = words[0] == "perf"
    args = words[1:] if perf else words[2:]
    split = args.index("--") if "--" in args else len(args)
    options, rest = args[:split], args[split + 1:]
    if perf:
        if not rest:
            return None
    elif "--release" not in options or any(
        arg != "--nocapture" and not arg.startswith("--test-threads=") for arg in rest
    ):
        return None
    targets, features = set(), set()
    it = iter(options)
    for option in it:
        if option == "--lib":
            targets.add("--lib")
        elif option in ("--test", "--bin"):
            targets.add(f"{option} {next(it, '')}")
        elif option == "--features":
            features.update(re.split(r"[, ]+", next(it, "")))
        elif option in ("--target", "--manifest-path"):
            next(it, None)
        elif option not in ("--release", "--locked", "--no-fail-fast"):
            return None  # a filter or an unsupported invocation
    return targets, set(rest) if perf else None, "test-hooks" in features


def coverage(jobs, relative, name, required, hooks):
    job = ALTERNATE_JOBS.get((relative, name), "latency")
    if job != "latency":
        required["SAFE_AI_SKILL_CORPUS"] = "1"
    if relative.startswith("tests/"):
        target = "--test " + relative[6:-3]
    elif relative == "src/main.rs":
        target = "--bin safe-ai-skill"
    else:
        target = "--lib"
    why = f"{job} needs {target} in a release run"
    for targets, names, enabled, env in jobs[job]:
        if target not in targets or (names is not None and name not in names):
            continue
        if hooks and not enabled:
            why = f"{job} needs --features test-hooks"
            continue
        missing = [k for k, v in required.items() if k not in env or (v is not None and env[k] != v)]
        if not missing:
            return None
        why = f"{job} needs " + ", ".join(missing)
    return why


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--workflow", default=WORKFLOW)
    parser.add_argument("--corpus-workflow", default=CORPUS_WORKFLOW)
    args = parser.parse_args()
    total = missing = 0
    try:
        jobs = {
            "latency": list(commands(args.workflow, "latency")),
            "aikit-corpus": list(commands(args.corpus_workflow, "aikit-corpus")),
        }
        for path in sources():
            relative = os.path.relpath(path, ENGINE).replace(os.sep, "/")
            for name, required, hooks in gated_tests(path):
                error = coverage(jobs, relative, name, required, hooks)
                total += 1
                missing += bool(error)
                mark = "MISSING" if error else "ok"
                suffix = f" ({error})" if error else ""
                print(f"{mark:7} {os.path.relpath(path, ROOT)} {name}{suffix}")
        if not total:
            raise ValueError("no test with a SAFE_AI_SKILL_PERF budget found")
    except (OSError, ValueError) as e:
        print(f"perf-tests: {e}", file=sys.stderr)
        return 2
    print(f"{total} tests with a SAFE_AI_SKILL_PERF budget, {missing} missing")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
