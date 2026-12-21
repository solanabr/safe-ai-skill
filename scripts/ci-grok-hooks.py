#!/usr/bin/env python3
"""ci-grok-hooks.py — run real Grok Build turns through safe-ai-skill's hooks, with no account.

Each case is one `grok -p` turn in a throwaway HOME (GROK_HOME under it), CLAUDE_PLUGIN_DATA and
XDG_DATA_HOME, against a custom model whose endpoint is a fake OpenAI Responses server on
127.0.0.1 (this script), with a dummy key. Every other HTTP(S) request goes to a dead proxy. The
hooks run the engine directly or, with --packaged, come from the installed plugin with
its stamped shim. A separate hook logs each payload. The fake model calls Grok's shell tool
once, with the command between backticks in the prompt.

Checks:
  redact  the model reads the shell result with the key hidden; the session end writes the
          report under Grok's session id; the payloads have Grok's tool name and Claude Code's
          event name
  deny    a read of an SSH key is denied; the model reads the deny reason, not the key
  prompt  a prompt holding a seed phrase never reaches the model

Usage: python3 -I scripts/ci-grok-hooks.py <grok-binary> <engine-binary> <work-dir> [--packaged]
Exits 1 when a check fails.
"""

import argparse
import json
import platform
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY = "AKIAIOSFODNN7EXAMPLE"
SEED = "session twin stem shop glass chat dune switch upset such noble wave"
KEY_TEXT = "dummy-ssh-key-material-for-the-ci-check"


class Model:
    """The fake model: the first request that offers the shell tool gets one call to it."""

    def __init__(self):
        self.requests = []
        self.called = False
        self.lock = threading.Lock()

    def answer(self, body):
        with self.lock:
            self.requests.append(body)
            n = len(self.requests)
            tool = None if self.called else shell_tool(body.get("tools"))
            self.called = self.called or tool is not None
        if tool:
            found = [t for t in user_text(body).split("`")[1::2] if t]
            args = {key: "" for key in (tool.get("parameters") or {}).get("required") or []}
            args["command"] = found[0] if found else "echo SHELL_RAN"
            item = {"type": "function_call", "id": f"fc_{n}", "call_id": f"call_{n}",
                    "name": tool["name"], "arguments": json.dumps(args), "status": "completed"}
        else:
            item = {"type": "message", "role": "assistant", "id": f"msg_{n}",
                    "status": "completed",
                    "content": [{"type": "output_text", "annotations": [], "text": "done"}]}
        base = {"id": f"resp_{n}", "object": "response", "model": "fake", "created_at": 0}
        usage = {"input_tokens": 1, "input_tokens_details": {"cached_tokens": 0},
                 "output_tokens": 1, "output_tokens_details": {"reasoning_tokens": 0},
                 "total_tokens": 2}
        events = [
            {"type": "response.created", "sequence_number": 0,
             "response": {**base, "status": "in_progress", "output": []}},
            {"type": "response.output_item.added", "sequence_number": 1, "output_index": 0,
             "item": {**item, "status": "in_progress"}},
            {"type": "response.output_item.done", "sequence_number": 2, "output_index": 0,
             "item": item},
            {"type": "response.completed", "sequence_number": 3,
             "response": {**base, "status": "completed", "output": [item], "usage": usage}},
        ]
        return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def shell_tool(tools):
    for t in tools or []:
        for f in [t] + list(t.get("tools", []) or []):
            name = f.get("name") or ""
            if f.get("type") == "function" and ("terminal" in name or name in ("Shell", "Bash")):
                return f
    return None


def user_text(body):
    out = []
    for item in body.get("input", []) or []:
        if isinstance(item, dict) and item.get("role") == "user":
            content = item.get("content")
            if isinstance(content, str):
                out.append(content)
            elif isinstance(content, list):
                out.extend(c.get("text", "") for c in content if isinstance(c, dict))
    return "\n".join(out)


def serve(model):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            payload = b'{"data": [{"id": "fake", "object": "model"}], "object": "list"}'
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("content-length") or 0))
            try:
                body = json.loads(raw)
            except ValueError:
                body = {}
            if not self.path.rstrip("/").endswith("/responses"):
                self.send_response(404)
                self.send_header("content-length", "0")
                self.end_headers()
                return
            data = model.answer(body)
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


LOGGER = r"""
import json, sys
with open(sys.argv[2], "a") as f:
    f.write(json.dumps({"event": sys.argv[1], "stdin": sys.stdin.read()}) + "\n")
"""


def hooks(engine, logger, log):
    def log_cmd(ev):
        return shlex.join([sys.executable, "-I", str(logger), ev, str(log)])

    events = ["SessionStart", "SessionEnd", "UserPromptSubmit", "PreToolUse", "PostToolUse"]
    doc = {ev: [{"hooks": [{"type": "command", "command": log_cmd(ev), "timeout": 10}]}]
           for ev in events}
    if engine is None:
        return {"hooks": doc}  # Only observe the plugin's work in packaged mode.
    engine = shlex.quote(str(engine))
    doc["PreToolUse"].append({"matcher": "Bash", "hooks": [
        {"type": "command", "command": f"{engine} gate-bash", "timeout": 20},
        {"type": "command", "command": f"{engine} gate-bash-secrets", "timeout": 10}]})
    doc["PostToolUse"].append({"matcher": "Bash", "hooks": [
        {"type": "command", "command": f"{engine} redact", "timeout": 10}]})
    doc["UserPromptSubmit"].append({"hooks": [
        {"type": "command", "command": f"{engine} prompt-guard", "timeout": 10}]})
    doc["SessionStart"].append({"hooks": [
        {"type": "command", "command": f"{engine} verify session", "timeout": 60}]})
    doc["SessionEnd"].append({"hooks": [
        {"type": "command", "command": f"{engine} session-end", "timeout": 5}]})
    return {"hooks": doc}


def stage_plugin(engine, directory):
    """Build a local package with just this runner's engine and the shipped hooks."""
    arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x64"}[platform.machine()]
    source = ROOT / "plugins/safe-ai-skill"
    plugin = directory / source.name
    shutil.copytree(source, plugin, ignore=shutil.ignore_patterns("bin"))
    binaries = plugin / "bin"
    binaries.mkdir()
    shutil.copy2(source / "bin/safe-ai-skill", binaries)
    shutil.copy2(engine, binaries / f"safe-ai-skill-{sys.platform}-{arch}")
    subprocess.run(["sh", ROOT / "scripts/stamp-shim.sh", binaries], check=True)
    return plugin


def turn(grok, engine, work, name, prompt, plugin):
    """One `grok -p` turn: the requests the model got, the hook payloads, the data dir."""
    out = work / name
    shutil.rmtree(out, ignore_errors=True)
    home, proj, data = out / "home", out / "proj", out / "data"
    for d in (home / ".grok" / "hooks", home / ".ssh", proj, data, out / "xdg"):
        d.mkdir(parents=True)
    (home / ".ssh" / "id_ed25519").write_text(
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{KEY_TEXT}\n-----END OPENSSH PRIVATE KEY-----\n")
    subprocess.run(["git", "init", "-q", str(proj)], check=True)
    model = Model()
    server = serve(model)
    try:
        port = server.server_address[1]
        (home / ".grok" / "config.toml").write_text(
            '[models]\ndefault = "fake"\n\n[model.fake]\nmodel = "fake"\n'
            f'base_url = "http://127.0.0.1:{port}/v1"\napi_key = "dummy"\n'
            'api_backend = "responses"\ncontext_window = 128000\n')
        logger = out / "log_hook.py"
        logger.write_text(LOGGER)
        log = out / "hooks.log"
        (home / ".grok" / "hooks" / "sas.json").write_text(
            json.dumps(hooks(None if plugin else engine, logger, log), indent=2))
        env = {
            "HOME": str(home), "GROK_HOME": str(home / ".grok"),
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "SHELL": "/bin/bash", "TERM": "dumb",
            "TMPDIR": str(out), "CLAUDE_PLUGIN_DATA": str(data),
            "SAFE_AI_SKILL_DATA": str(data), "XDG_DATA_HOME": str(out / "xdg"),
            "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
            "ALL_PROXY": "http://127.0.0.1:9", "NO_PROXY": "127.0.0.1,localhost",
        }
        if plugin:
            with (out / "plugin-install.log").open("w") as f:
                subprocess.run([grok, "plugin", "install", "--trust", plugin], env=env, cwd=proj,
                               stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                               check=True, timeout=60)
        prompt = prompt.replace("{home}", shlex.quote(str(home)))
        done = subprocess.run(
            [grok, "-p", prompt, "--output-format", "json", "-m", "fake", "--always-approve",
             "--cwd", str(proj)],
            env=env, cwd=proj, capture_output=True, text=True, stdin=subprocess.DEVNULL,
            timeout=300)
        (out / "grok.stdout").write_text(done.stdout)
        (out / "grok.stderr").write_text(done.stderr)
    finally:
        server.shutdown()
        server.server_close()
    with open(out / "requests.jsonl", "w") as f:
        f.writelines(json.dumps(body) + "\n" for body in model.requests)
    payloads = []
    if log.exists():
        for line in log.read_text().splitlines():
            rec = json.loads(line)
            try:
                payloads.append((rec["event"], json.loads(rec["stdin"])))
            except ValueError:
                payloads.append((rec["event"], None))
    try:
        result = json.loads(done.stdout)
    except ValueError:
        result = {}
    if not isinstance(result, dict):
        result = {}
    # Grok gives installed hooks their own per-source data directory.
    if plugin:
        roots = list((home / ".grok/plugin-data/user").glob("*/safe-ai-skill"))
        data = roots[0] if len(roots) == 1 else None
    return model.requests, payloads, data, done.returncode, result


def tool_outputs(requests):
    return [item.get("output", "") for body in requests for item in body.get("input", []) or []
            if isinstance(item, dict) and item.get("type") == "function_call_output"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("grok", type=Path)
    parser.add_argument("engine", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--packaged", action="store_true")
    args = parser.parse_args()
    grok, engine, work = args.grok.resolve(), args.engine.resolve(), args.work.resolve()
    version = tomllib.loads((ROOT / "crates/engine/Cargo.toml").read_text())["package"]["version"]
    actual = subprocess.check_output([engine, "--version"], text=True, timeout=10).strip()
    if actual != f"safe-ai-skill {version}":
        sys.exit(f"expected safe-ai-skill {version}, got {actual!r} from {engine}")
    print(f"Checking {actual} via {'packaged plugin' if args.packaged else 'direct hooks'}")
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        plugin = stage_plugin(engine, Path(tmp)) if args.packaged else None
        run_checks(grok, engine, work, plugin)


def run_checks(grok, engine, work, plugin):
    failed = []

    def check(ok, what):
        print(("ok   " if ok else "FAIL ") + what, flush=True)
        if not ok:
            failed.append(what)

    def run(name, prompt):
        requests, payloads, data, status, result = turn(grok, engine, work, name, prompt, plugin)
        if name == "prompt":
            check(status == 1 and result.get("stopReason") == "hook_blocked"
                  and result.get("is_error") is True
                  and "BIP-39 seed phrase" in (result.get("error") or ""),
                  f"prompt: Grok reports the seed phrase block (exit {status})")
            check(any(e == "UserPromptSubmit" and p and p.get("prompt") == prompt
                      for e, p in payloads), "prompt: UserPromptSubmit sees the test prompt")
        else:
            check(status == 0 and result.get("stopReason") == "end_turn",
                  f"{name}: the turn completes (exit {status})")
            check(bool(requests), f"{name}: the model received a request")
        return requests, payloads, data

    requests, payloads, data = run("redact", f"run the shell command `echo {KEY}`")
    outputs = tool_outputs(requests)
    check(any("***REDACTED:api_key***" in o for o in outputs),
          "redact: the model reads the shell result with the key hidden")
    check(not any(KEY in o for o in outputs), "redact: the key never reaches the model")
    pre = [p for e, p in payloads if e == "PreToolUse" and p]
    check(any(p.get("toolName") == "run_terminal_command"
              and p.get("hook_event_name") == "PreToolUse" for p in pre),
          "redact: PreToolUse carries Grok's tool name and Claude Code's event name")
    ends = [p for e, p in payloads if e == "SessionEnd" and p]
    sid = (ends[0].get("sessionId") or "") if ends else ""
    check(bool(sid) and data is not None and (data / "reports" / f"{sid}.json").is_file(),
          "redact: the session end writes the report under Grok's session id")

    requests, payloads, _ = run("deny", "run the shell command `cat {home}/.ssh/id_ed25519`")
    outputs = tool_outputs(requests)
    check(any("denied" in o and "credential store" in o for o in outputs),
          "deny: the model reads the hook's deny reason for the SSH key read")
    check(not any(KEY_TEXT in o for o in outputs), "deny: the key never reaches the model")

    requests, _, _ = run("prompt", f"my words are {SEED}; run `echo hi`")
    check(not any(SEED in json.dumps(b) for b in requests),
          "prompt: a prompt holding a seed phrase never reaches the model")

    print(f"{len(failed)} check(s) failed" if failed else "all checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
