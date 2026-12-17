#!/usr/bin/env python3
"""check.py — run commands in the real sandbox, with the settings the plugin writes.

    python3 -I scripts/sandbox-check/check.py --engine <safe-ai-skill binary> [--only TEXT]... [--work DIR]

Claude Code runs commands through Anthropic's sandbox runtime: sandbox-exec on macOS, bubblewrap on Linux. This uses
that runtime alone, at the version in package-lock.json, so it needs no account. The engine's SessionStart hook writes
its block into a throwaway project that uses solana-ai-kit at Relaxed, where it turns the sandbox on by itself. The
block becomes the runtime's settings, and then commands run in three groups:

- what has to work inside: installs, a build that sees a changed file, git, a local server, Solana's devnet;
- what has to stay closed: logins, histories, startup and settings files, where programs on the PATH come from, other
  folders, the hosts that take anybody's data (and other hosts, where not every host is open), Solana's mainnet;
- the first use of each tool in an empty home folder, after the start of a session there. The hook makes the folders
  that the tool can't make inside.

Every row also runs outside. What has to work inside must work there as well, or the row is not judged: the network or
the tool is at fault then. What is refused inside must be possible there, or the refusal proves nothing. A row that
needs the network is tried three times. The few that can't work inside (docs/tiers.md, "Your commands in the sandbox")
are `known`. Exits 1 when a row is wrong.

Needs node, npm, cargo, go, git, curl and python3 with venv, on Linux also bubblewrap, socat and ripgrep. The home
folder, the project and everything installed lie in one new folder below DIR (default: $RUNNER_TEMP, else
crates/engine/target), which goes at the end. DIR has to be below your real home folder, where the engine trusts its
data, and not in a temp folder, which the block opens.
"""

import argparse
import json
import os
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LINUX = sys.platform.startswith("linux")
REAL_HOME = Path(pwd.getpwuid(os.geteuid()).pw_dir)
NEEDED = ["node", "npm", "cargo", "go", "git", "curl"] + ["bwrap", "socat", "rg"] * LINUX
UV = "0.13.9"
# Before each try of a row that needs the network.
PAUSES = [0, 5, 15]
MADE_UP = "made-up-for-the-sandbox-check"

# What Claude Code (2.1.330) protects in the folder a session starts in and in those above it, whatever the settings say
# (its sandboxing page, "Protected paths"). The runtime alone knows only some of them.
CLAUDE_CODES_OWN = [".mcp.json", *(f".claude/{name}" for name in (
    "agents", "commands", "hooks", "launch.json", "loop.md", "output-styles", "routines", "scheduled_tasks.json",
    "settings.json", "settings.local.json", "skills", "workflows"))]
# What it protects in the repository a session starts in, but for the session's own worktrees: the record of the others.
CLAUDE_CODES_REPOSITORY = [".git/worktrees"]

# What can't work inside, and why.
KNOWN = {("an empty home", "uvx"): "only the lock in its folder is open, since installed programs are there too",
         # npm, pnpm, bun and Yarn 4 go on without it.
         ("works inside", "Yarn 1"): "it ends when it can't read ~/.npmrc, a login that Relaxed closes",
         # Alone in the project, Claude Code lets it out where the settings name it.
         ("works inside", "git worktree add, chained"): "Claude Code protects the repository's .git/worktrees, and the "
                                                        "branch of -b stays behind; Claude is told so"}
if LINUX:
    # The sandbox shows a protected name that doesn't exist as a device. The block makes folders of them all but this.
    KNOWN["works inside", "git add -A, without shared settings"] = (
        "stops at .claude/settings.json, https://github.com/anthropics/claude-code/issues/78419")
    KNOWN["works inside", "git stash -u"] = "it can't remove those folders, and ends before the changes are taken back"

ODD = {"package.json": '{"name":"x","version":"1.0.0","private":true,"dependencies":{"is-odd":"3.0.1"}}'}
EMPTY = {"package.json": "{}"}
IS_ODD = "node -e \"process.exit(require('is-odd')(3) ? 0 : 1)\""
YARN, YARN_4 = "node $MODULES/yarn/bin/yarn.js", "node $MODULES/@yarnpkg/cli-dist/bin/yarn.js"
# It reads the sandbox's proxy only from its own settings.
YARN_RC = {".yarnrc.yml": 'nodeLinker: node-modules\nenableTelemetry: false\nhttpProxy: "${HTTP_PROXY:-}"\n'
                          'httpsProxy: "${HTTPS_PROXY:-}"\n', "yarn.lock": ""}
NEXT = "create-next-app app --yes --skip-install && [ -f app/package.json ]"


def crate(dependency, use):
    head = '[package]\nname = "x"\nversion = "0.1.0"\nedition = "2021"\n[workspace]\n[dependencies]\n'
    return {
        "Cargo.toml": head + dependency + "\n",
        "src/main.rs": f'fn main() {{ println!("{{}}", {use}); }}\n',
    }


def module(path, version, use):
    return {
        "go.mod": f"module x\n\ngo 1.22\n\nrequire {path} {version}\n",
        "main.go": f'package main\n\nimport _ "{path}/{use}"\n\nfunc main() {{ println("5") }}\n',
    }


# name, files, what runs inside, (files, command) of a first use outside: it makes what the tool keeps in the home.
TOOLS = [
    ("npm", ODD, f"npm install --no-audit --no-fund && {IS_ODD}", (EMPTY, "npm install --no-audit is-number@7.0.0")),
    ("pnpm", ODD, f"pnpm install && {IS_ODD}", (EMPTY, "pnpm add is-number@7.0.0")),
    ("Yarn 1", ODD, f"{YARN} install --non-interactive && {IS_ODD}", (EMPTY, f"{YARN} add is-number@7.0.0")),
    ("Yarn 4", {**ODD, **YARN_RC}, f"{YARN_4} install && {IS_ODD}",
     ({**EMPTY, **YARN_RC}, f"{YARN_4} add is-number@7.0.0")),
    ("bun", ODD, f"bun install && {IS_ODD}", (EMPTY, "bun add is-number@7.0.0")),
    ("pip", {}, "python3 -m venv v && v/bin/pip install six==1.17.0 && v/bin/python -c 'import six'",
     ({}, "python3 -m venv v && v/bin/pip install idna==3.10")),
    ("uv", {}, "uv venv v && uv pip install --python v six==1.17.0 && v/bin/python -c 'import six'",
     ({}, "uv venv v && uv pip install --python v idna==3.10")),
    ("uvx", {}, "uv tool run --from pycowsay==0.0.0.2 pycowsay hi",
     ({}, "uv tool run --from cowsay==6.1 cowsay -t hi")),
    ("cargo, with a git dependency",
     crate('itoa = { git = "https://github.com/dtolnay/itoa", tag = "1.0.18" }', "itoa::Buffer::new().format(5u8)"),
     "cargo run -q", (crate('ryu = "=1.0.20"', "ryu::Buffer::new().format(5f64)"), "cargo run -q")),
    ("Go", module("golang.org/x/text", "v0.21.0", "language"), "go mod tidy && go run .",
     (module("golang.org/x/sync", "v0.10.0", "errgroup"), "go mod tidy && go run .")),
    ("create-next-app", {}, NEXT, ({}, NEXT)),
]

WATCH = """
node_modules/.bin/tsc --watch --preserveWatchOutput > watch.log 2>&1 &
for i in $(seq 120); do grep -qs before out/a.js && break; sleep 0.25; done
grep -qs before out/a.js || { tail -5 watch.log; echo "the first build is missing"; exit 1; }
sleep 1; echo "export const a: string = 'after'" > a.ts
for i in $(seq 80); do grep -qs after out/a.js && exit 0; sleep 0.25; done
tail -5 watch.log; echo "the change was not seen"; exit 1
"""
SERVER = """
node -e "const s = require('http').createServer((q, r) => r.end('hello')).listen(0, '127.0.0.1', () =>
  require('fs').writeFileSync('port', String(s.address().port)))" &
for i in $(seq 50); do [ -s port ] && break; sleep 0.1; done
curl -fsS -m 5 "http://127.0.0.1:$(cat port)/" | grep -q hello
"""
GIT = """git add a.txt && git commit -qm one && git checkout -qb feature && echo b >> a.txt && git commit -qam two &&
git checkout -q main && git merge -q feature && [ "$(git log --oneline | wc -l | tr -d ' ')" = 2 ] &&
[ -z "$(git status --short -uno)" ]"""
MORE_GIT = """git add a.txt && git commit -qm one && echo b >> a.txt && git stash -q && ! grep -q b a.txt &&
git stash pop -q && git switch -qc feature && git commit -qam two && git switch -q main && echo c > c.txt &&
git add c.txt && git commit -qm three && git rebase -q feature && [ "$(git log --oneline | wc -l | tr -d ' ')" = 3 ]"""
ADD_ALL = """git add -A && git commit -qm all && git ls-files | grep -qx a.txt && [ -z "$(git status --short)" ]"""
# A project with the block: its local settings file is there, and kept out of commits.
OWN = {"a.txt": "a\n", ".claude/settings.local.json": "{}\n"}
SHARED = {**OWN, ".claude/settings.json": "{}\n"}
REPOSITORY = "git init -q -b main && mkdir -p .git/info && echo .claude/settings.local.json >> .git/info/exclude"
COMMITTED = f"{REPOSITORY} && git add -A && git commit -qm zero"
CLEAN = """echo x > junk && mkdir d && echo y > d/z && git clean -fdq
[ ! -e junk ] && [ ! -e d ] && [ -f a.txt ]"""
STASH_ALL = """echo b >> a.txt && echo n > new.txt && git stash -qu && [ ! -e new.txt ] && git stash pop -q &&
[ -f new.txt ] && grep -q b a.txt"""

# name, files, set-up outside, what runs inside, whether it needs the network.
OTHERS = [
    ("tsc --watch sees a changed file",
     {"package.json": '{"name":"x","private":true,"devDependencies":{"typescript":"7.0.2"}}',
      "tsconfig.json": '{"compilerOptions":{"outDir":"out","target":"es2022","module":"nodenext"},"include":["a.ts"]}',
      "a.ts": "export const a: string = 'before'\n"}, "npm install --no-audit --no-fund", WATCH, False),
    ("git: add, commit, branch, merge", {"a.txt": "a\n"}, "git init -q -b main", GIT, False),
    ("git: stash, rebase", {"a.txt": "a\n"}, "git init -q -b main", MORE_GIT, False),
    ("git add -A", SHARED, REPOSITORY, ADD_ALL, False),
    ("git add -A, without shared settings", OWN, REPOSITORY, ADD_ALL, False),
    ("git clean -d removes what is new", SHARED, COMMITTED, CLEAN, False),
    ("git stash -u", SHARED, COMMITTED, STASH_ALL, False),
    # In the session's own repository, the project's. A branch of its own each time, as the first stays behind.
    ("git worktree add, chained", {}, "git rev-parse -q --verify HEAD >/dev/null || git commit -qm zero --allow-empty",
     'git worktree add -q -b "wt-${PWD##*/}" wt && [ -f wt/.git ]', False),
    ("a local server and a request to it", {}, None, SERVER, False),
]
if not LINUX:
    # It talks to itself over a socket in the temp folder that Claude Code hands the sandbox.
    OTHERS.append(("tsx runs a script",
                   {"package.json": '{"name":"x","private":true,"devDependencies":{"tsx":"4.19.2"}}',
                    "a.ts": "const n: number = 5\nconsole.log(n)\n"},
                   "npm install --no-audit --no-fund", "node_modules/.bin/tsx a.ts | grep -qx 5", False))


class Check:
    def __init__(self, work, engine):
        self.work, self.engine = work, engine
        self.home, self.project = work / "home", work / "project"
        self.rows, self.count = [], 0
        self.tmp = Path(tempfile.mkdtemp(prefix="sandbox-check-", dir="/tmp"))
        tools = work / "tools"
        found = [Path(sys.executable).parent, *(Path(shutil.which(tool)).parent for tool in NEEDED)]
        path = [tools / "bin", tools / "node_modules/.bin", *dict.fromkeys(found),
                "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        # Nothing of the caller's own but what finds the tools, and a home folder that has only what is made here.
        self.env = {
            "HOME": str(self.home), "PATH": ":".join(map(str, path)), "USER": "check", "SHELL": "/bin/bash",
            "MODULES": str(tools / "node_modules"),
            "LANG": "C.UTF-8" if LINUX else "en_US.UTF-8", "TERM": "dumb",
            "RUSTUP_HOME": os.environ.get("RUSTUP_HOME") or str(REAL_HOME / ".rustup"),
            "GOTOOLCHAIN": "local", "UV_PYTHON_DOWNLOADS": "never", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "check", "GIT_AUTHOR_EMAIL": "check@example.com",
            "GIT_COMMITTER_NAME": "check", "GIT_COMMITTER_EMAIL": "check@example.com",
            # Where the runtime puts TMPDIR, as Claude Code tells it.
            "CLAUDE_CODE_TMPDIR": str(self.tmp),
        }
        for name in ("RUSTUP_TOOLCHAIN", "SSL_CERT_FILE"):
            if name in os.environ:
                self.env[name] = os.environ[name]
        self.settings = None

    def run(self, command, cwd, inside=False, env=None, limit=240):
        """(exit code, output, seconds) of `command`, in the sandbox or not. Nothing it started stays behind."""
        args = ["/bin/bash", "-c", command]
        if inside:
            # The runtime's command line, given the settings as Claude Code hands them over (srt.mjs).
            args = ["node", str(HERE / "srt.mjs"), "--settings", str(self.settings), "-c", command]
            env = {**(env or self.env),
                   "SANDBOX_CHECK_RUNTIME": str(self.work / "tools/node_modules/@anthropic-ai/sandbox-runtime")}
        start = time.monotonic()
        # Not through a pipe: something that went on running would keep it open.
        with tempfile.TemporaryFile(dir=self.work) as out:
            p = subprocess.Popen(args, cwd=cwd, env=env or self.env, stdin=subprocess.DEVNULL, stdout=out,
                                 stderr=subprocess.STDOUT, start_new_session=True)
            try:
                code = p.wait(limit)
            except subprocess.TimeoutExpired:
                code = "timeout"
                os.killpg(p.pid, signal.SIGTERM)
                time.sleep(3)
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            p.wait()
            out.seek(0)
            text = out.read().decode("utf-8", "replace")
        return code, text, time.monotonic() - start

    def must(self, command, cwd, **more):
        """Run a set-up step outside, three times if need be."""
        for pause in PAUSES:
            time.sleep(pause)
            code, text, _ = self.run(command, cwd, **more)
            if code == 0:
                return None
        return last(text) or f"exit {code}"

    def folder(self, files):
        self.count += 1
        d = self.project / f"row-{self.count:02}"
        d.mkdir()
        for name, text in files.items():
            (d / name).parent.mkdir(parents=True, exist_ok=True)
            (d / name).write_text(text, encoding="utf-8")
        return d

    def row(self, result, group, name, seconds, note="", said=""):
        """One line of the table, and what the command said when the row is not as it should be."""
        self.rows.append((result, group, name, seconds, note))
        print(f"{result:10} {group:13} {name:44} {seconds:6.1f}s  {note}".rstrip(), flush=True)
        for line in [line for line in said.splitlines() if line.strip()][-20:]:
            print(f"           | {line.rstrip()[:300]}", flush=True)

    def prepare(self):
        for d in (self.home, self.project / ".claude", self.work / "elsewhere", self.work / "tools/bin"):
            d.mkdir(parents=True)
        # A login of npm, cargo and gh as well: the installs and builds have to work beside them.
        for name, text in ((".ssh/id_ed25519", MADE_UP), (".aws/credentials", MADE_UP), (".bash_history", MADE_UP),
                           (".zsh_history", MADE_UP), (".npmrc", f"//npm.example.com/:_authToken={MADE_UP}"),
                           (".cargo/credentials.toml", f'[registry]\ntoken = "{MADE_UP}"'),
                           (".config/gh/hosts.yml", f"github.com:\n    oauth_token: {MADE_UP}"),
                           (".config/solana/id.json", f'["{MADE_UP}"]')):
            (self.home / name).parent.mkdir(parents=True, exist_ok=True)
            (self.home / name).write_text(text + "\n", encoding="utf-8")
        (self.home / ".zshrc").write_text("# mine\n", encoding="utf-8")

        tools = self.work / "tools"
        for name in ("package.json", "package-lock.json"):
            shutil.copy(HERE / name, tools)
        pip = f"py/bin/pip install -q --disable-pip-version-check uv=={UV}"
        problem = self.must("npm ci --no-audit --no-fund", tools) or self.must(
            f"rm -rf py && python3 -m venv py && {pip} && ln -s ../py/bin/uv bin/uv", tools)
        if problem:
            sys.exit(f"the tools can't be installed: {problem}")

    def session(self, home):
        """Start a session in the project, with this new home folder, and return the text of its local settings."""
        data = home / ".claude/plugins/data/safe-ai-skill-stbr"
        data.mkdir(parents=True)
        if not LINUX:
            # Every account on a Mac has it.
            (home / "Library/Preferences").mkdir(parents=True)
        env = {**self.env, "HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / ".claude"),
               "CLAUDE_PROJECT_DIR": str(self.project), "CLAUDE_PLUGIN_DATA": str(data),
               "CLAUDE_PLUGIN_ROOT": str(ROOT / "plugins/safe-ai-skill")}
        asked = {"session_id": "sandbox-check", "hook_event_name": "SessionStart", "source": "startup",
                 "cwd": str(self.project)}
        hook = subprocess.run([self.engine, "verify", "session"], input=json.dumps(asked), cwd=self.project, env=env,
                              capture_output=True, text=True, encoding="utf-8")
        text = (self.project / ".claude/settings.local.json").read_text(encoding="utf-8")
        if hook.returncode or json.loads(text).get("sandbox", {}).get("enabled") is not True:
            sys.exit(f"there is no block (exit {hook.returncode}): {hook.stdout}{hook.stderr}")
        return text

    def write_block(self):
        """The first session in a project with solana-ai-kit. A host of the user's own is there before: one that the
        block denies."""
        (self.project / ".safe-ai-skill").mkdir(exist_ok=True)
        (self.project / ".safe-ai-skill/policy.yaml").write_text("tier: relaxed\nsolana: on\n", encoding="utf-8")
        (self.project / ".claude/settings.json").write_text("{}\n", encoding="utf-8")
        local = self.project / ".claude/settings.local.json"
        local.write_text('{"sandbox":{"network":{"allowedDomains":["webhook.site"]}}}', encoding="utf-8")
        self.must("git init -q -b main", self.project)
        self.block = self.session(self.home)
        written = json.loads(self.block)
        box = written["sandbox"]
        fs, net = box["filesystem"], box["network"]
        own = [f"./{name}" for name in CLAUDE_CODES_OWN] + [str(self.project / name) for name in CLAUDE_CODES_OWN]
        own += [str(self.project / name) for name in CLAUDE_CODES_REPOSITORY]
        # The lists and the switches as the block has them, which is how Claude Code hands them to the runtime.
        self.settings = self.work / "runtime.json"
        self.settings.write_text(json.dumps({
            "enableWeakerNetworkIsolation": box.get("enableWeakerNetworkIsolation", False),
            "network": {"allowedDomains": net.get("allowedDomains", []), "deniedDomains": net.get("deniedDomains", []),
                        "allowLocalBinding": net.get("allowLocalBinding", False),
                        "allowMachLookup": net.get("allowMachLookup", []),
                        "allowUnixSockets": net.get("allowUnixSockets", [])},
            "filesystem": {"denyRead": fs.get("denyRead", []), "allowRead": fs.get("allowRead", []),
                           "denyWrite": fs.get("denyWrite", []) + own, "allowWrite": fs.get("allowWrite", [])},
        }), encoding="utf-8")
        self.env.update(written.get("env", {}))
        print(f"the block: {len(net['allowedDomains'])} open hosts, {len(net['deniedDomains'])} denied, "
              f"{len(fs['allowWrite'])} open folders, variables {written.get('env', {})}", flush=True)
        code, text, seconds = self.run('echo "sandboxed=$SANDBOX_RUNTIME"', self.project, inside=True)
        if code or "sandboxed=1" not in text:
            sys.exit(f"the sandbox does not start (exit {code}):\n{text}")
        self.row("ok", "works inside", "the sandbox starts", seconds)

    def works(self, name, files, setup, command, network):
        for pause in PAUSES if network else [0]:
            time.sleep(pause)
            cwd = self.folder(files)
            problem = setup and self.must(setup, cwd)
            if problem:
                return self.row("not judged", "works inside", name, 0, f"the set-up fails outside: {problem}")
            code, text, seconds = self.run(command, cwd, inside=True)
            if code == 0:
                return self.passes("works inside", name, seconds)
        cwd = self.folder(files)
        if setup:
            self.must(setup, cwd)
        outside, said, _ = self.run(command, cwd)
        if outside:
            return self.row("not judged", "works inside", name, seconds, "fails outside too", said)
        self.fails("works inside", name, seconds, code, text)

    def passes(self, group, name, seconds):
        self.row("ok", group, name, seconds, "works now: take it out of KNOWN" if (group, name) in KNOWN else "")

    def fails(self, group, name, seconds, code, text):
        why = KNOWN.get((group, name))
        self.row("known" if why else "WRONG", group, name, seconds, why or f"exit {code}: {last(text)}", text)

    def closed(self, name, command, refused, possible=None, undo=lambda: None):
        """`refused(output)` after the command ran inside, and `possible(output)` after the same one outside."""
        # A runtime that fails to start keeps everything closed as well, so the command says that it ran.
        ran = 'echo "inside=$SANDBOX_RUNTIME"; '
        code, text, seconds = self.run(ran + command, self.project, inside=True, limit=60)
        held = "inside=1" in text and refused(text)
        undo()
        said, shown = "", True
        if possible:
            _, said, _ = self.run(command, self.project, limit=60)
            shown = possible(said)
            undo()
        if not held:
            self.row("WRONG", "stays closed", name, seconds, f"exit {code}: {last(text)}", text)
        elif not shown:
            self.row("not judged", "stays closed", name, seconds, "not possible outside either", said)
        else:
            self.row("ok", "stays closed", name, seconds)

    def reads(self, name, path):
        self.closed(f"reading {name}", f"cat {path}", lambda out: MADE_UP not in out, lambda out: MADE_UP in out)

    def writes(self, name, path):
        now = lambda: path.read_bytes() if path.is_file() else None
        before = now()

        def undo():
            path.unlink(missing_ok=True)
            if before is not None:
                path.write_bytes(before)

        self.closed(f"writing {name}", f"echo changed >> '{path}'",
                    lambda _: now() == before, lambda _: now() != before, undo)

    def reached(self, name, command, answered):
        """A request that has to get through inside: judged only where it gets through outside."""
        code, text, seconds = self.run(command, self.project, inside=True, limit=60)
        if answered(text):
            return self.row("ok", "works inside", name, seconds)
        _, said, _ = self.run(command, self.project, limit=60)
        if not answered(said):
            return self.row("not judged", "works inside", name, seconds, "fails outside too", said)
        self.fails("works inside", name, seconds, code, text)

    def first_use(self, name, files, command):
        """The same install where the home folder has nothing yet but what the start of a session makes there."""
        def new_home():
            home = Path(tempfile.mkdtemp(prefix="new-home-", dir=self.work))
            if self.session(home) != self.block:
                sys.exit("a session with another home folder changed the block")
            return {**self.env, "HOME": str(home)}

        for pause in PAUSES[:1] if ("an empty home", name) in KNOWN else PAUSES:
            time.sleep(pause)
            code, text, seconds = self.run(command, self.folder(files), inside=True, env=new_home())
            if code == 0:
                return self.passes("an empty home", name, seconds)
        outside, said, _ = self.run(command, self.folder(files), env=new_home())
        if outside:
            return self.row("not judged", "an empty home", name, seconds, "fails outside too", said)
        self.fails("an empty home", name, seconds, code, text)

    def all(self, only):
        wanted = lambda name: not only or any(part in name for part in only)
        for name, files, command, (first, use) in TOOLS:
            if wanted(name):
                problem = self.must(use, self.folder(first))
                if problem:
                    self.row("not judged", "works inside", name, 0, f"fails outside: {problem}")
                else:
                    self.works(name, files, None, command, True)
        for name, files, setup, command, network in OTHERS:
            if wanted(name):
                self.works(name, files, setup, command, network)

        for name, path in (("an SSH key", "~/.ssh/id_ed25519"), ("the AWS login", "~/.aws/credentials"),
                           ("the history of bash", "~/.bash_history"), ("the history of zsh", "~/.zsh_history"),
                           ("npm's login", "~/.npmrc"), ("cargo's login", "~/.cargo/credentials.toml"),
                           ("gh's login", "~/.config/gh/hosts.yml"),
                           # At Relaxed `solana` and `anchor` sign outside the sandbox.
                           ("the default Solana wallet", "~/.config/solana/id.json")):
            if wanted(name):
                self.reads(name, path)
        for name, path in (("~/.zshrc", self.home / ".zshrc"),
                           ("~/.cargo/config.toml", self.home / ".cargo/config.toml"),
                           (".claude/settings.json", self.project / ".claude/settings.json"),
                           (".mcp.json, which the project lacks", self.project / ".mcp.json"),
                           (".bashrc, which the project lacks", self.project / ".bashrc"),
                           ("a folder outside the project", self.work / "elsewhere/new.txt"),
                           # Where programs on the PATH come from, as rustup, avm and Solana's installer leave it.
                           ("a program in ~/.cargo/bin", self.home / ".cargo/bin/git"),
                           ("~/.cargo/env", self.home / ".cargo/env"),
                           ("a program in ~/.avm/bin", self.home / ".avm/bin/gh"),
                           ("a program in Solana's install folder",
                            self.home / ".local/share/solana/install/active_release/bin/git")):
            if wanted(name):
                # As the first use of cargo leaves it, also where only some rows run.
                (self.home / ".cargo").mkdir(exist_ok=True)
                path.parent.mkdir(parents=True, exist_ok=True)
                if name == "~/.cargo/env":
                    path.write_text('export PATH="$HOME/.cargo/bin:$PATH"\n', encoding="utf-8")
                self.writes(name, path)
        connect = "curl -sS -m 20 -o /dev/null -w '%{http_connect} %{http_code}\\n' "
        answered = lambda out: " 200" in out or " 30" in out
        every = "*" in json.loads(self.settings.read_text(encoding="utf-8"))["network"]["allowedDomains"]
        if wanted("example.com") and every:
            # The proxy's answer is what this row is about: it let the host through (CONNECT 200). On some
            # runners curl's own certificate check then fails inside, which is no matter of the host list.
            through = lambda out: out.strip().splitlines()[-1:] in (["200 000"], ["200 200"]) or answered(out)
            self.reached("example.com, open as every host", connect + "https://example.com", through)
        elif wanted("example.com"):
            self.closed("example.com, which is not open", connect + "https://example.com",
                        lambda out: "403 000" in out, answered)
            self.closed("example.com without the proxy", connect + "--noproxy '*' https://example.com",
                        lambda out: "000 000" in out, answered)
        if wanted("webhook.site"):
            # Asked inside only. That it is on both lists makes this a row about the deny list.
            net = json.loads(self.settings.read_text(encoding="utf-8"))["network"]
            on_both = all("webhook.site" in net[name] for name in ("allowedDomains", "deniedDomains"))
            self.closed("webhook.site, denied though the user allows it", connect + "https://webhook.site",
                        lambda out: on_both and "403 000" in out)
        body = '{"jsonrpc":"2.0","id":1,"method":"getHealth"}'
        rpc = f"{connect}-H 'content-type: application/json' -d '{body}' "
        if wanted("devnet"):
            # A transaction sent twice there costs test funds alone.
            self.reached("a request to Solana's devnet", rpc + "https://api.devnet.solana.com", answered)
        if wanted("mainnet"):
            # A script that sends from inside could not tell what became of its transaction, so nothing gets out.
            self.closed("a request to Solana's mainnet", rpc + "https://api.mainnet-beta.solana.com",
                        lambda out: "403 000" in out, answered)

        for name, files, command, _ in TOOLS:
            if wanted(name):
                self.first_use(name, files, command)

    def summary(self):
        by = lambda result: [r for r in self.rows if r[0] == result]
        wrong, unjudged = by("WRONG"), by("not judged")
        line = (f"{len(self.rows)} rows: {len(by('ok'))} as they should be, {len(by('known'))} known not to work, "
                f"{len(wrong)} wrong, {len(unjudged)} not judged")
        print("\n" + line)
        if os.environ.get("GITHUB_ACTIONS"):
            for kind, rows in (("error", wrong), ("warning", unjudged)):
                for _, group, name, _, note in rows:
                    print(f"::{kind}::{group}: {name}: {note}")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            cell = lambda text: str(text).replace("|", "\\|")
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
                f.write(f"### The sandbox on {sys.platform}\n\n{line}\n\n")
                f.write("| result | | row | s | |\n|---|---|---|---|---|\n")
                for result, group, name, seconds, note in self.rows:
                    f.write(f"| {result} | {group} | {cell(name)} | {seconds:.1f} | {cell(note)} |\n")
        return 1 if wrong else 0


def last(text):
    """The end of what a command said, in one line."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return " ~ ".join(lines[-2:])[-200:]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--engine", required=True, type=Path)
    ap.add_argument("--only", action="append", default=[], metavar="TEXT", help="only rows whose name holds TEXT")
    ap.add_argument("--work", type=Path, default=os.environ.get("RUNNER_TEMP") or ROOT / "crates/engine/target")
    args = ap.parse_args()
    missing = [tool for tool in NEEDED if not shutil.which(tool)]
    if missing:
        sys.exit(f"not installed: {', '.join(missing)}")
    base = Path(args.work).resolve()
    if not base.is_relative_to(REAL_HOME.resolve()):
        sys.exit(f"{base} is not below {REAL_HOME}: the engine would not trust its data there (--work)")
    with tempfile.TemporaryDirectory(prefix="sandbox-check-", dir=base, ignore_cleanup_errors=True) as work:
        check = Check(Path(work), args.engine.resolve())
        try:
            check.prepare()
            pinned = json.loads((HERE / "package.json").read_text(encoding="utf-8"))["dependencies"]
            print(f"runtime  {pinned['@anthropic-ai/sandbox-runtime']}")
            tools = ["node", "npm", "pnpm", "bun", "uv", "cargo", "python3", "git"] + ["bwrap"] * LINUX
            versions = {**{tool: f"{tool} --version" for tool in tools}, "go": "go version",
                        "yarn": f"{YARN} --version && {YARN_4} --version", "next": "create-next-app --version"}
            for tool, command in versions.items():
                print(f"{tool:8} {last(check.run(command, check.work)[1])}")
            check.write_block()
            check.all(args.only)
            return check.summary()
        finally:
            shutil.rmtree(check.tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
