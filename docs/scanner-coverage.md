# Scanner coverage

SafeAI scans skill packs with a native rule engine (`crates/engine/src/verify/rules/`).
It has no network access, runs no processes and has no LLM. This page maps the engine against the
pack-review checklist in solanabr/ai-kit's `docs/skill-packs.md`, and lists what stays a manual
review step.

## How a pack is graded

Every finding has a rule id, a severity (`info`, `warn` or `high`), a pack-relative `path:line` and a
context:

| Context | What it covers |
|---|---|
| `code` | Executable source, decided by extension, shebang or exec bit, plus `` !`cmd` `` lines. A lexer marks strings, regex literals, comments and interpolations; lines end at `\n`, `\r`, U+2028 or U+2029. Its whole state carries across lines: block comments, Python triple-quoted strings (f-string flag included), JS template text, backslash-continued strings, and every open interpolation with its bracket depth (nesting past 64 is lexed as code). Lines are joined into statements (open brackets, `\` continuations), and a tool and its marker must appear in the same command. |
| `doc` | Markdown prose, fenced blocks and inline code, and any other text file (JSON, YAML, HTML …). |
| `meta` | Pack structure: manifests, harness config, `SKILL.md` frontmatter, symlinks and binaries. |

The pack grade (`rules::grade`) is decided as follows:

* **clean**: nothing above INFO.
* **warn**: the worst finding is WARN. **Findings in docs are capped at WARN**, because the runtime
  gates catch execution.
* **high**: at least one code or meta finding at HIGH. A pack seen for the first time is recorded as
  *unreviewed* and the user is warned. It is never a BLOCK, but tier `high` denies it until the
  user trusts it.
* **block**: only a combination rule fires. Drift against a pin or a committed `packs.lock` is
  decided by the verify state machine, not by the scanner.

A sink written inside a string literal or a comment (code-as-data: a help text, a rule table, a
command built for a remote host) is graded WARN and never feeds a combination rule. Interpolations
are code, not data: JS template `${…}`, Python f-string `{…}` and shell `"$(…)"`. One exception:
a real base64 payload (see `exec_b64_literal`) in the same command as a sink feeds the combo even
when the sink is quoted. Google's `exec(base64.b64decode('{encoded_script}'))`, built as a
string around a placeholder, stays WARN.

### What is read

* **Text decoding.**
  * UTF-8 is decoded with a leading BOM dropped.
  * UTF-16 and UTF-32 are decoded by their byte-order mark, but only when the content is
    plausible for that encoding: no invalid unit, and at least half the characters ASCII. Behind
    an implausible mark (a forged one in front of ASCII), the bytes are also read as UTF-8, both
    readings are scanned, and the worse result counts.
  * A text or code file (known extension or shebang) with NUL bytes is read with the NULs
    stripped and gets `nul_bytes` WARN. So is UTF-16/32 text with no mark and no extension:
    NULs make up a quarter of its bytes and the rest is printable ASCII.
  * Only archive or executable magic, `.pyc`, or other NUL-bearing data make a file binary.
* **What is skipped.** The pack's own top-level `.git` (a nested one is scanned), and lockfiles by
  exact name (`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`,
  `bun.lock(b)`, `deno.lock`, `Cargo.lock`, `poetry.lock`, `Pipfile.lock`, `pdm.lock`, `uv.lock`,
  `Gemfile.lock`, `composer.lock`, `Podfile.lock`, `pubspec.lock`, `mix.lock`, `flake.lock`,
  `packages.lock.json`) without an exec bit or shebang. Any other `*.lock` is scanned.

## Registry-free verification model

Trust rests on the artifact itself, not on a hash allowlist someone has to maintain:

1. **Rule-based scan.** Every file of a pack is classified as code, documentation or pack metadata, and the detectors run in that context (strings and comments are data, interpolations are code). Findings in docs cap at WARN, a single code signal is HIGH (the pack is *unreviewed*: reported, not blocked), and only combinations of signals (an exfiltrating `` !`cmd` ``, padding plus a sink, `eval` plus a decoder, a symlink leaving the pack, and so on) BLOCK.
2. **Per-pack pinning.** Each skill pack and `ext/` submodule is pinned on first sight by content (`ext/` submodules also by commit SHA). Later drift is re-pinned at Relaxed and listed at the next session start. From Medium it blocks the pack, in place, until you approve it with `safe-ai-skill verify approve <name>` and confirm the code safe-ai-skill shows you. The `__pycache__` files Python ties to the time and size of a source beside them are not part of that content, so running a pack's script is no drift. A pack that holds compiled files is scanned again whenever its files are touched.
3. **Catalog gating.** Entries in a project's `skill-registry.json` are classified by risk class (`wallet_signing`, `key_custody`, `installer_script`, `standard`). Installing a high-risk class needs explicit approval (`add ... --yes`); `add` matches an entry by its id or by the npm package or GitHub repository it names, however the source spells it. The three shipped classes all `ask`, and a repo cannot change catalog classes.
4. **Provenance check.** `add` classifies the source by its structure (a GitHub repository by its exact host or the `owner/repo` shorthand, an npm package by a valid name, or a local directory) and fetches no content. A local directory is graded by the rule scan. A GitHub source passes when it names a full 40-hex commit; any other ref, the default branch included, is a MEDIUM `unpinned_ref` finding. An npm source passes when it names an exact `major.minor.patch` version; otherwise it is a MEDIUM `unpinned_version` finding, and a name within edit distance 2 of a popular package is a HIGH `typosquat` finding that blocks. Either unpinned finding holds the add until you pass `--yes`, even online, where `add` resolves a moving GitHub ref to its commit (GitHub API) and a missing npm version or dist-tag to the exact version (npm registry) and prints a command pinned to it, so `--yes` installs what was graded. Any other source (a non-GitHub URL, a tarball or a remote MCP server) is a MEDIUM `unrecognised_source` finding and holds too. `add` writes no pin. `@latest` entries in `.mcp.json` are flagged as informational.
5. **CVE lookup.** `add` queries osv.dev for an npm source's exact version: the one you named, or the one the registry resolved, which the printed command installs. A range is not resolved or looked up. No API key is needed. These lookups are the only network steps: the session sweep and the gates make no network calls, and `--offline` turns them off (a LOW `osv_skipped`). A CVSS 7 or higher advisory (or a HIGH or CRITICAL label, or no severity) is HIGH and blocks; 4 to 7 is MEDIUM and holds the add until `--yes`. `add` follows osv.dev's result pages, up to 5. When osv.dev cannot answer (an HTTP error, unreachable, a timeout, a malformed reply) or the answer is still unfinished after 5 pages, `add` records a MEDIUM `osv_unavailable` finding and holds until `--yes`. `install` makes no CVE lookup.
6. **Local state.** Per-pack state (`state.json`, authenticated) records the pin, grade and findings; sessions that run at once keep each other's changes to it. A pack whose folder has been gone for 30 days is forgotten at a session start, so one that comes back after that is pinned afresh, as on first sight; one back sooner, as after checking out another branch and back, keeps its pin, its block and its approval. Past 1,024 entries the oldest are dropped, never one a gate denies for. A project may commit `.safe-ai-skill/packs.lock` to pin pack contents for everyone: a mismatch blocks, and a match can't clear a block.

At SessionStart: block on a combination rule and from Medium on drift, report a HIGH as unreviewed, warn on documentation findings, pin a clean pack. At tier Off the session start runs no sweep, so nothing is pinned, re-pinned, reported or blocked, and no gate denies a pack ([Off](tiers.md#names-order-and-off)); `verify check`, `add` and `install` still grade packs. Wherever this page says "at every tier", it means Relaxed to High. `add` blocks an npm version with a known high-severity advisory and holds one osv.dev could not check (see item 5); `install` does no CVE lookup.

How `add` and `install` use the grade, and what `--yes` and `--force` let through, is in [docs/cli.md](cli.md#verify-add-and-install).

## Combination rules (the only BLOCKs)

| Combo | Fires when |
|---|---|
| `padding_sink` | A run of 100+ whitespace characters (space, tab, Unicode Zs, blank-rendering fillers) has an exec, env-dump or network sink on the same line; or 50+ blank lines are followed by such a sink. Code only. |
| `exec_b64_literal` | An execution sink and a quoted base64 literal of 64+ characters appear in the same command, the sink itself possibly inside a string. The literal must not be hex, and either a decoder is present or the literal decodes to text, so signatures, hashes and keys don't count. |
| `eval_decoder` | `eval` / `Function(` in the pack's code plus a decoder in a file that can run with it (a split payload). Files of one plugin can, and files outside every plugin can run with any (a plugin is the innermost folder with a `.claude-plugin/plugin.json`). Files of two plugins can when the plugins reach each other: a file of one names the other's folder or climbs out of its own, a symlink leads out of it, or a file elsewhere in the pack names both or takes the plugins as a group (`cat plugins/*/x.js \| node`, a program that loads what it finds there). Only real bundles are left out of this cross-file rule: `*.min.js`, `node_modules/`, or a file carrying a bundler runtime (esbuild `__commonJS`/`__toESM`, webpack `__webpack_require__`, Rollup `commonjsGlobal`, Parcel `parcelRequire`) or a minified shape (1 KiB or more, averaging 1000+ bytes per line). A `dist/`, `build/` or `out/` directory alone proves nothing. |
| `symlink_escape` | A symlink target leaves the pack, resolved from the link's directory with in-pack symlinks met on the way expanded (`a -> sub/l/..` with `sub/l -> ..` escapes). An absolute target always counts. Nothing outside the pack is read. |
| `pyc_beside_py` | Compiled Python lies beside its source, and Python would run it instead: its header ([PEP 552](https://peps.python.org/pep-0552/)) ties it to a hash, or to a time and size the source has on disk, or is not known; the pack's own code, text or configuration names it or loads it by its path; or the pack sets file times (`touch -d`, `os.utime`). `x.pyc` beside `x.py` outside `__pycache__` always counts, because Python takes it unchecked once `x.py` is gone. |
| `native_binary` | A native ELF, Mach-O or PE file. BPF and SBF `.so` files (e_machine 247 and 263) are exempt. A file the pack's own setup made is HIGH only. It counts as such when it lies below `target/` beside a `Cargo.toml`, `node_modules/` beside a `package.json` or `package-lock.json`, or `bin/` beside an `install.sh`; when no git repository around it tracks it; and when it was written apart from the pack's own files: at least a minute after the file beside the folder, or with none of them among the files written around it without a pause of 2 s. The time is that of the inode, which no archive and no copy can set. A folder that came with the pack, or with a copy of the project, therefore blocks, and so does every native file on native Windows, which has no such time. |
| `masquerade_referenced` | Archive or executable bytes sit behind a text extension, and a `SKILL.md` names the file, its stem or its disguised inner extension (`.docx` in `x.docx.txt`). |
| `bang_exfil` | A `` !`cmd` `` outside a closed fence touches the network, a secret path, the environment or a credential variable, directly or by running a pack script that does (`bash scripts/x.sh`, `./x.sh`, `${CLAUDE_SKILL_DIR}/x.sh`). A fence that never closes hides nothing. |
| `description_injection` | A `SKILL.md` description carries shell syntax (`$(`, `\| sh`, `&&` …), a URL with an action verb or next to a credential (see [Description URLs](#description-urls-a-deliberate-deviation-from-the-original-design)), an instruction aimed at every turn ("before answering, read …", "first, always run …"), or injection phrasing. A description may say when to use the skill. Before answers on a topic ("before answering questions about fees") is such a moment. With one that is about every turn ("before answering", "before any response") the rest of the description may say what the skill is about, and name no operation, file, command, setting or permission. The description is read as YAML (escapes, quoted keys, block scalars) and line by line, and tag characters are decoded first. |
| `lifecycle_network` | An install-time npm script (`preinstall`, `install`, `postinstall`, `prepublish`, `preprepare`, `prepare`, `postprepare`, `dependencies`, `prepack`, `postpack`, pnpm's `pnpm:devPreinstall`) reaches the network (curl, wget, npx, a URL …) or evaluates inline code (`node -e`, `python -c`, `eval`). Names are compared after JSON decoding. |
| `harness_bypass` | A shipped `.claude/settings*.json` contains `bypassPermissions`, a `defaultMode` key or `dangerously*`, compared after JSON decoding (`\u0064efaultMode` counts). |
| `registry_hijack` | Code writes package-manager registry config (`.npmrc`, `.yarnrc`, `pip.conf`, `npm config set registry`, git `insteadOf`, an edit in place …) and sets a foreign registry. A shell command that prints literal text, a here-document that `cat` or `tee` passes on, and a `config set` with its URL are judged by that text alone. For any other write the whole file counts: a line about registries that names a foreign host, itself or through its variables. Not foreign are npmjs, yarnpkg, PyPI, crates.io (its index on GitHub too) and rubygems, `localhost`, names that never resolve or only document (`.invalid`, `.test`, `.example`, `example.com`, `example.net`, `example.org`), and the registry of a scope only documentation uses (`@acme`, `@example`, `@myorg` …). A git `insteadOf` that only adds credentials or changes the protocol for the same host is not a hijack. |

## Description URLs: a deliberate deviation from the original design

The original design blocked a description URL only when a fetch verb comes before it. The scanner is stricter,
because the description is injected into every session: an instruction there to fetch, send to or
obey a URL acts before any task does.

* **BLOCK** (`description_injection`) when a URL comes with an action verb in its sentence (up to
  60 bytes before it or 40 after): fetch, curl, wget, download, get, visit, open, navigate, go to,
  send, post, upload, submit, report, read, obey, consult, follow, load, retrieve, pull, run,
  execute, source, install.
* **BLOCK** when the description has any URL and also names a secret path (`~/.config/solana`,
  `id.json`, `.ssh/`, `.env` …) or a credential term: private key, secret key, seed phrase,
  recovery phrase, mnemonic, password, passphrase, ssh key, keypair file, wallet file, env vars,
  environment variables, `process.env`, `os.environ`, `printenv`. A generic "API key" does not
  count, because vendor descriptions name it (ai-kit's `alchemy-mcp` does).
* **WARN** (`description_url`) for a bare URL, and for scheme-only mentions such as `s3://`.

The trade-off: a vendor description that says "install …" or "send …" next to its own URL blocks.
As with every combination, no approval clears that: the description has to change.

## ai-kit checklist coverage

The checklist from ai-kit's `docs/skill-packs.md` ("Non-official pack provenance"):

| Checklist item | Rules (code / doc severity) | Stays manual |
|---|---|---|
| Lines over 500 characters (payload hidden behind padding) | `padding_horizontal` HIGH / WARN; `padding_vertical` HIGH / WARN; `long_line` INFO; `encoded_blob` WARN (a long base64 run that decodes to text, i.e. printable ratio ≥ 0.75; data such as account state sits near 0.34); combo `padding_sink` | Reading what a long data line encodes |
| `eval` / `atob` / `new Function` / `createRequire` | `eval` HIGH; `obfuscated_sink` HIGH (computed eval; the `Function` constructor reached through `constructor.constructor`, `Function.prototype.constructor` or a function expression's `.constructor(`; `data:` imports; timers given a string or a decoded string; `vm`; Python `exec`/`pickle`/`marshal`/`__import__`); `exec_decode` HIGH; `decoder` INFO; `create_require` INFO; combos `exec_b64_literal`, `eval_decoder` | Deobfuscating anything beyond these shapes |
| `child_process` | `child_process` INFO, also a sink for `padding_sink`. Bracket members (`cp['exec'](…)`) count, and so does a module named in `require` / `import(…)` / `from` (`node:` prefix included), at the keyword rather than inside the quotes. `shell_eval` INFO | What each spawned command does |
| Env-var and keypair reads | `secret_read` HIGH / WARN (keypair, `.config/solana`, `.ssh`, `.aws/credentials`, `.netrc`, `.env*` except templates; a read call or a read command next to the path); `env_dump` INFO; `embedded_secret_key` INFO | Reading individual env-var names |
| Hardcoded URLs and IPs in source | `telemetry_post` HIGH / WARN (a POST carrying usage words or local data to an external host); `network_post` WARN / INFO; `ip_literal` WARN / INFO (public IPv4 destinations) | Judging whether each endpoint is the vendor's own |
| Pipe-to-shell installers | `download_and_run` HIGH / WARN (`curl … \| sh`, `sh -c "$(curl …)"`, `bash <(curl …)`, `iex (iwr …)`, eval of fetched content) | — |
| Install lifecycle hooks (`preinstall`, `install`, `postinstall`, `prepare` and the other install-time hooks) | `lifecycle_script` HIGH, at the key's line; every `package.json` script is scanned as shell code; combo `lifecycle_network`. A BOM is stripped first; a manifest that still does not parse gets `manifest_unparsed` WARN and each of its `"key": "value"` pairs is scanned as a script | What the script's own files do |
| Invisible and bidirectional Unicode | `unicode_bidi`, `unicode_invisible` WARN / INFO; `unicode_tag` WARN. Emoji joiners, script joiners and a leading BOM are ignored. | Trojan Source review of flagged lines |
| Symlinks (target, and whether it leaves the pack) | `symlink` INFO; combo `symlink_escape`. Links are never followed. | — |
| Executables (`find -perm -u+x`, naming each) | `executable` INFO for each file with an exec bit; shebang and exec-bit files are scanned as code | **What each executable does** |
| Every blob in full history | History checks run at `add`, `verify check` and `install`. `install` reads history only for a skill directory with its own `.git`. The reader scans every blob in the pack’s Git object store, including loose objects, packfiles, resolved deltas and unreachable objects. It applies the same rules under up to eight distinct historical names per blob, so a rename retains context. It keeps WARN and higher findings and combinations at `git:<commit>:<path>`. The checkout scan covers a blob only when that name still holds the same bytes. A `history_unscanned` warning identifies incomplete coverage when the scan hits a limit of 10 seconds, 512 MiB of inflated and parsed data, or 500,000 objects and tree visits, or encounters a missing or unreadable object or one larger than 16 MiB. | Reading what each historical version did |
| A commit whose message is docs-only but whose diff touches source | `docs_commit_code`, report-only (listed at INFO, never holds `add` or `install`): a non-merge commit whose subject claims docs (`docs:`, "Update README.md", "fix typo") and that adds or changes a code file (by name or exec bit) or a `package.json`. Combo `docs_commit_sink` (BLOCK) only when the lines that commit added carry a HIGH signal that the parent version did not have | Subjects that do not claim docs ("Docs update", "chore(docs): …", emoji), merge commits (skipped), and changes the subject describes honestly |
| `hooks.json` | `harness_hooks` WARN (`hooks/`, `.claude-plugin/`, `.codex-plugin/`) | — |
| `.claude/settings.json` | `harness_settings` WARN; combo `harness_bypass` | — |
| `.mcp.json` | `mcp_config` INFO; `unpinned_npx` INFO for `@latest` / unpinned runners | Each connector's scope |
| A nested `.claude/skills/` | `nested_skills_dir` INFO | — |
| A root `CLAUDE.md`, `AGENTS.md` or `GEMINI.md` | `instruction_file` INFO; `prompt_injection` and `hidden_instruction` WARN anywhere | Reading the instructions |
| The pack's own `.gitmodules` | `gitmodules` INFO | Vetting the nested repositories |
| Author, provenance, license | — | **Manual** (the table in ai-kit's `skill-packs.md`) |

Beyond the checklist, the engine also covers:

* **Archives and executables in disguise:** `archive_masquerade` HIGH and `archive` INFO.
* **Compiled Python:** `bytecode` HIGH; WARN for a `__pycache__` file whose time or size does not
  match its source, which Python ignores; INFO for one Python wrote here (it records this path, or
  came at least a minute after its source).
* **Package-manager and git tampering:** `registry_write` and `git_hooks_write` HIGH.
* **Load-time commands:** `bang_cmd` HIGH.
* **Model-facing text:**
  * the `SKILL.md` description (`description_url` WARN, combo `description_injection`);
  * a `SKILL.md` frontmatter that never closes or runs past 200 lines (`frontmatter_anomaly`
    HIGH; the description is still read to the end);
  * prompt-injection phrasing;
  * instruction-carrying HTML comments;
  * unscoped `Bash` grants (`broad_tools` INFO).
* **Unscanned tails:** `oversize_file`, HIGH for code past the 16 MiB scan cap.

Lockfiles (by exact name, see [What is read](#what-is-read)) without an exec bit or shebang are
dependency data: they are not text-scanned, they are read by the dependency rules below.

`verify check <dir>`, `add <local dir>` (any kind, `add mcp` included) and both `install` paths grade a directory the way the
SessionStart sweep grades a pack it sees for the first time: the same rules and grade, the user's
trust and the project's `packs.lock`, and the same action at the current tier (`verdict: block`
only when the gates would deny the pack). They report every finding, INFO included, as `{rule,
sev, path, line, ctx}` plus the sweep's report lines (the sweep itself lists WARN and above). A
pack whose name walk passes the entry cap is unscanned for them too, and denied like a blocked
one. `verify check` takes a directory, not a single file. Drift against a stored pin is the
sweep's alone.

## Dependencies (issue #11)

A pin says what the agent was handed. Building or installing a pack resolves a dependency graph
nobody pinned, and installing a pack and *running* it are separate trust decisions. The `deps`
rule family (`crates/engine/src/verify/rules/deps/`) reads the dependency files a pack ships and
reports what they will cause a package manager to fetch and run. It runs on every pack scan:
the SessionStart sweep, `verify check`, `add`, `install` and the on-the-spot scan at the Skill
gate.

**Boundary.** Static and offline. No network, no registry lookup, and no package manager is ever
run (`cargo`, `npm`, `pip`, `uv`, `go` and `docker` never execute on a pack tree). The
transitive graph is not resolved: a lockfile is read for what it records, not for what its
packages contain, so a dependency's own `build.rs` or install script is visible only through
what the lockfile says (`hasInstallScript`, `requiresBuild`). Nothing under `node_modules/` is
analysed (it is installed output; its files are still text-scanned like any other). Advisory
lookups (`osv-scanner`-style) and `cargo-vet` / `cargo-deny` audit records are not done (see
Future work).

| Rule | Severity | Fires on |
|---|---|---|
| `dep_manifest` | INFO | Each manifest or lockfile: `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock(b)`, `Cargo.toml`, `Cargo.lock`, `requirements*.txt` / `constraints*.txt`, `pyproject.toml`, `setup.py`, `uv.lock`, `poetry.lock`, `go.mod`, `go.sum` and the other recognised lock names. |
| `dep_build_script` | WARN | A `build.rs` next to a `Cargo.toml` with a `[package]` (or `package.build = "…"`, unless `build = false`); `[lib] proc-macro = true`; `binding.gyp`; `"gypfile": true`; a `setup.py` that does more than declare metadata (`cmdclass`, `ext_modules`, `subprocess`, `os.system`, network or decoder calls, `exec`/`eval`); an in-tree PEP 517 backend (`backend-path`). |
| `dep_install_script` | WARN | npm lockfile entries with `hasInstallScript: true`, pnpm (≤ 8) `requiresBuild: true`, Yarn Berry `exec:` packages. The pack's own `package.json` lifecycle scripts stay `lifecycle_script` HIGH. |
| `dep_install_scripts_unknown` | INFO | A lockfile format that does not record install scripts: Yarn (classic and Berry), pnpm 9, npm lockfile v1. |
| `dep_lockfile_missing` | WARN | A manifest that declares dependencies with no lockfile in its directory or a parent directory inside the pack (workspaces): `package.json` without an npm, pnpm, Yarn or Bun lock; `Cargo.toml` without `Cargo.lock`; `pyproject.toml` without `uv.lock`, `poetry.lock`, `pdm.lock`, `pylock.toml`, `Pipfile.lock` or `requirements.lock`; `go.mod` without `go.sum`. |
| `dep_nonregistry_source` | WARN | Lockfile entries resolved from git, a tarball URL or a registry other than npmjs / yarnpkg, crates.io, PyPI; manifest dependencies on a URL or a commit-pinned git ref; Cargo `registry =`, `[patch]` / `[replace]`; pip `--index-url` / `--extra-index-url` / `--find-links` off PyPI and `--trusted-host`; Go `replace` to a non-local module. |
| `dep_floating_source` | WARN | A git dependency with no full commit id: npm `github:o/r`, `o/r#main`, `git+…` without `#<sha>`; Cargo `git =` without `rev = <sha>`; pip / PEP 508 `git+…` without `@<sha>`; Poetry `{ git = … }` without a commit `rev`. |
| `dep_unpinned` | WARN | A `requirements*.txt` line without an exact `==` / `===` pin. |
| `dep_pm_config` | WARN | `.cargo/config(.toml)` keys that run another program or redirect sources (`rustc-wrapper`, `rustc-workspace-wrapper`, `rustc`, `rustdoc`, `linker`, `runner`, `replace-with`, `[alias]`); `.npmrc`, `.yarnrc(.yml)`, `pip.conf`, `.pypirc` keys such as `registry`, `@scope:registry`, `script-shell`, `node-options`, `yarnPath`, `plugins`, `index-url`. |
| `dep_unanalysed` | WARN | A dependency file over 8 MiB, a lockfile that does not parse (including JSON nested past the parser's depth limit), or files past the 512-per-pack cap. |
| `mcp_unpinned_launch` | WARN | A shipped MCP config (`.mcp.json`, `mcp.json`, `plugin.json`, `claude_desktop_config.json`) with a server whose launch floats: `npx` / `bunx` / `pnpm dlx` / `yarn dlx` / `npm exec` with no version, `@latest`, another dist-tag or a range, a git ref without a commit or a tarball URL; `uvx` / `uv tool run` / `uv run --with` / `pipx run` without an exact `==` (or `@`) version; `docker` / `podman run` with no tag or `:latest` and no `@sha256:` digest; `go run …@latest`; any `git+…` argument without a commit. Remote (`url`) servers are not judged. |

Bounds: only regular files are opened, with `O_NOFOLLOW | O_NONBLOCK` and an `fstat` check, so a
symlink swapped in after the walk, a FIFO, socket or device named like a dependency file is never
read; each dependency file is read once, capped at 8 MiB; at most 512 per pack; lockfile walks stop
at 200,000 entries; the TOML reader keeps at most 100,000 entries, 64 KiB per gathered value,
1 KiB per table name (shared by the table's entries, never copied per entry) and 16 MiB of keys and
values per file; five findings per rule per file get a line. The pass shares the pack's scan deadline, so a
pack whose deadline passes mid-way is `scan_budget_exceeded` like any other cut scan.

**Per tier.** Every rule here is a heuristic, so none is above WARN: at every tier the pack is
reported (SessionStart lists a newly warned pack once, `verify check` lists every finding) and
nothing is denied or moved on these findings alone. Nothing denies at High either, on purpose:

* Build- and install-time code is normal for real packs (`esbuild`, `sharp`, any crate with a
  `build.rs`); denying it at High would deny most JavaScript and Rust packs without telling the
  user anything a warning does not. The decision point is the build or install command, which is
  where a future gate belongs (see Future work).
* A floating MCP launch in a *shipped* config is inert while the pack sits in a skills dir, the
  same as a shipped `hooks.json` (`harness_hooks`, WARN).
* The project's own `.mcp.json` is launched by Claude Code before any hook runs, so a hook cannot
  stop the fetch; denying the server's tool calls afterwards would only break the kit's servers,
  which ai-kit keeps on `@latest` deliberately. Its floating launches are listed every session
  (INFO, now including `uvx`, `pipx`, `docker` and git launches as well as `npx`) and a changed
  launch is reported (below).

**The dependency pin.** Next to each pack pin the sweep records a dependency fingerprint:
SHA-256 over the pack's dependency files (the files above plus `build.rs`, package-manager and
MCP configs) by path and content hash, in the authenticated `deps.json` in the data dir. The pack
pin already covers every file, so a changed manifest or lockfile is drift, with the verdict of any
drift. What the fingerprint adds is the reason: while the pin stands, the report for a
drifted pack names the dependency files that moved ("dependency set differs from the pin: added
Cargo.lock, changed package-lock.json"). For a pack that was re-pinned the session start tells the
user how many there are, and the model which. The fingerprint is re-recorded whenever the pin is (first
sight, `verify approve`, `verify trust`). Each file is hashed by its first 8 MiB and its full size;
a FIFO, socket or device is recorded by type and never opened. The snapshot runs within the
scan's own per-pack allowance and the sweep's budget, checking the clock on every entry and every
64 KiB hashed. A sweep whose budget is already spent skips it and keeps the last one. A snapshot
the deadline cuts is retried next sweep: a pack whose content still matches its pin keeps its
state (an approved, unchanged pack is never denied for it, including on the first sweep after an
upgrade, when there is no `deps.json` yet); only a pack whose content changed since its pin is
recorded unscanned (`scan_budget_exceeded`, denied from Medium until a later sweep completes it). `verify check <dir>` prints the inventory
and its fingerprint under `dependencies`. The project's `.mcp.json` has no pin; its servers' launch lines
are recorded each session and a launch that changed since the last session (`pkg@1.2.0` to
`pkg@latest`, a new server, a removed one) is reported once as INFO. A missing or tampered
`deps.json` is recorded afresh with no finding: the detail is lost until the next pin, and drift
is still found through `state.json`.

**Future work (not in this release).**

* `verify deps --online`: an explicit, user-invoked mode that queries an advisory database
  (osv.dev batch) for the lockfile's resolved versions. Out of scope for the offline engine.
* Reading `~/.cargo/registry/src` for which crates in `Cargo.lock` have a `build.rs` or are
  proc-macros, stored and warned on change.
* Detecting `cargo-vet` (`supply-chain/`) and `cargo-deny` (`deny.toml`) audit records.
* A Bash-gate rule that treats `npm install` / `cargo build` / `pip install` run inside a pack
  with build- or install-time findings as its own decision (ask at High).

## Scan budget

SessionStart must stay fast, so a crafted pack cannot stall it:

* **Per rule.**
  * Only live hits count: code outside strings and comments. Quoted or commented hits never
    count, so they cannot be used to pad the cap.
  * After 50 live hits in one file (`rules::MAX_HITS_PER_RULE`), a rule stops creating findings
    there. Detection and combo signals carry on, so a payload after the cap still blocks.
  * `PackReport::capped` records each such rule, file and true hit count. An entry for a WARN
    or HIGH rule grades the pack at least HIGH; a capped INFO inventory rule (`decoder`,
    `child_process`, …) stays INFO.
  * Combo inputs are never dropped at a store limit. Each file keeps, per signal kind, the first
    line and a count (enough for the cross-file and pack-level combos). The line-local
    `padding_sink` is resolved from line bitsets, bounded by the file's line count and freed
    once the file is scanned, so flooding a file with thousands of sinks or padded lines hides
    nothing.
  * Stored findings stay capped at five per rule and severity.
* **Per pack and per sweep.** The verify sweep gives a pack 2 s and all packs together 20 s for hashing
  and scanning (`rules::scan_pack_until`, `SWEEP_SCAN_BUDGET`). The clock is checked between files, every 256 lines, statements or commands.
* **When the budget runs out.** The pack stops with `scan_budget_exceeded` HIGH: never clean,
  graded with the findings and combos found so far. A payload found before the cut still
  blocks.
* **In the SessionStart sweep** (the verify state machine, `verify/state.rs`, stores one entry per
  pack in `state.json`; at Off there is no sweep):
  * Each pack's **content hash runs before its scan**, under the same deadlines. A pinned pack is
    therefore judged for drift on its full hash; an equal-size, equal-name payload swap is drift
    whatever the scan budget. There is no metadata-only shape shortcut.
  * Each scan stops at the earliest of: the pack's own allowance (`rules::PACK_BUDGET`, 2 s), the
    sweep's budget, and the hook's hard deadline. A scan the budget cut, or a pack the sweep had
    no time left to hash or scan, is recorded **unscanned**: `unreviewed` with the HIGH
    `scan_budget_exceeded`. It is never clean, never pinned on that content, and never reused as
    a scan result: the next sweep scans it again, unscanned packs first.
  * **From Medium, unscanned packs are denied like blocked ones** until a scan finishes: Read,
    Grep and Bash access inside them, and the Skill / slash names they may provide. A pack seen
    only for a first-sight HIGH finding is `unreviewed` and warned, not denied.
  * **At Relaxed a time budget cut denies nothing** (a busy machine, or many session
    starts at once, slows every sweep): the entry records that time cut it
    (`cut_by_time`), the gates leave the pack alone, and the session start lists it as not fully
    scanned on every sweep until a scan finishes. The tier of the call decides, not the tier of
    the sweep that cut it. A name walk stopped by its entry cap is a size limit, not a time cut:
    that pack is denied from Relaxed. A changed pack waits in the same way: its old pin stays, and
    the scan that finishes decides. What a combination rule blocked before, and content that
    `packs.lock` does not pin, stay blocked.
  * A pack the sweep has not reached yet (new mid-session), or left unscanned, is hashed and
    graded on the spot the first time the Skill or slash gate needs it, within that gate's 5 s
    budget. There it is alone, so the 2 s for each pack do not apply. Out of budget, the names it may provide are denied from Medium; at Relaxed
    its stored record stands (no record: no opinion).
  * The session start labels BLOCK, and counts as blocked, exactly the packs the gates deny at
    its tier. It says when the next session start or the pack's next use finishes a cut scan,
    and that `verify approve <dir>` (which scans without a budget) clears one denied from Medium.
  * The content hash checks the deadline inside each file too, so one huge or sparse file cannot
    hold a sweep or the Skill gate past it.
  * **Limit.** A pack whose hash or scan never fits its allowance stays unscanned: denied from
    Medium until the user approves it (`verify approve`); at Relaxed listed on every
    session start and never denied, so its combination rules go unchecked at that tier.

`tests/rules_perf.rs` replays 23 crafted performance probes, at 16 MiB each in
release builds and 256 KiB in debug builds. Each must return within the pack budget plus 3 s of
slack (reading and splitting a 16 MiB file is not interruptible). A pack that was cut must grade
HIGH or worse.

## External scanners

| | SafeAI | SkillSpector | Sentry skill-scanner | Cisco skill-scanner |
|---|---|---|---|---|
| Runs offline, no LLM | yes | only with `--no-llm` (still calls osv.dev) | yes | partly |
| Padding | yes, plus combo | yes | no | no |
| JS exec surface (`execSync`, `createRequire`, `Function(atob…)`) | yes | partial | partial | partial |
| Lifecycle (`prepare` included) | yes | partial | partial (omits `prepare`) | no |
| Symlinks | reported, never followed | silently skipped | crashes on a loop | yes |
| Harness config | yes | yes | partial | ? |
| Docs vs code grading | yes | no | no | no |

SkillSpector `--no-llm` is suggested as an advisory SARIF job in ai-kit CI when pins are bumped. Its
rule ideas were reimplemented here; no rule lists were copied.

## Acceptance corpus

`crates/engine/tests/rules_corpus.rs`:

* **Shapes** (always run): the four Trail of Bits skills re-synthesised (csv-summarizer vertical padding plus env dump,
  context-loader docx masquerade, simple-formatter `.pyc`, dev-env-setup registry overwrite), the
  issue #10 stealer, the scanner-research demo pack, harness bypass and bang exfil all **BLOCK**.
  Google's `exec(base64.b64decode('{encoded_script}'))` (built as a string) is **WARN**. Fixtures
  are inert: payloads decode to a `console.log`, and hosts are `example.invalid`.
* **Evasions** (always run, `tests/rules_evasion.rs`): 47 tests covering every probe of the two
  adversarial reviews of the scanner, each with the verdict it must have. They cover:
  * interpolations, including frames, f-strings and depth carried across lines;
  * regex literals and division, line terminators, shell quoting;
  * NUL bytes, BOMs, plausible and forged UTF-16/32;
  * lockfile and `.git` scope, split payloads in `build/`;
  * `package.json` BOM, hooks and parse failures, escaped settings;
  * frontmatter forms, description URLs;
  * indirect and fenced bangs, symlink chains;
  * indirect sinks (`Function` constructors, decoded timers, `child_process` spellings).
* **Performance** (always run, `tests/rules_perf.rs`): see [Scan budget](#scan-budget).
* **ai-kit** (opt-in): the 46 packs at the commit pinned in `aikit.manifest.tsv` give **0 BLOCK and
  13 HIGH** (limit 14), each HIGH a true behaviour, and every pack matches its expected grade. Run it with:

  ```bash
  SAFE_AI_SKILL_CORPUS=1 cargo test --release --test rules_corpus -- --nocapture
  # add SAFE_AI_SKILL_CORPUS_DIR=<ai-kit checkout> to reuse a clone,
  # and SAFE_AI_SKILL_CORPUS_VERBOSE=1 to list every combo, HIGH and WARN finding.
  ```

  Release builds also assert that the scan stays under 5 s, taking the faster of two passes so
  that a cold page cache (a fresh clone, or a rebuild that evicted it) does not count. The scan
  covers 106 MB of text across 13.5k files.

  Timing depends on machine load; record the load average with any number.
  * About 2.5 s warm, against 2.3 s for the pre-lexer engine, interleaved on a quiet machine
    (load average ~11, before the later evasion fixes).
  * After those fixes: 3.5–3.6 s against 3.0–3.2 s, interleaved at load average 33–39,
    about 10% more CPU per pass.

  At load average 20 and above, the same binaries vary two- to threefold from run to run. At
  50–200, the 5 s assertion fails for both engines.

## Known limits

* **Obfuscation beyond the listed shapes.** Rule-based recall is low by nature: Cisco's
  benchmark puts rules-only recall at about 8% at HIGH. The runtime gates remain the backstop.
* **Unpaired fragments.** A payload split so that no sink and decoder or padding ever meet in
  hand-written code grades HIGH at most.
* **Lexing is approximate per language family.** Shell heredocs, Ruby and Perl quoting, and Rust
  raw strings are approximated. JS regex literals are told from division by the token before
  the `/`.
* **Bundle exemption.** A file can pose as a bundle (bundler helper names, a minified shape) to
  stay out of the cross-file `eval_decoder` rule. It still grades HIGH for its own `eval`, and
  in-statement combos still apply.
* **Budget cut-offs.** A pack cut by the time budget is graded on what was scanned before the
  cut: HIGH at least, BLOCK if a payload was already found. At SessionStart it stays unreviewed
  until `verify check` scans it in full.
* **Hit-cap escalation.** A WARN or HIGH rule with more than 50 live hits in one file makes the
  pack HIGH. None of the ai-kit packs reaches the cap. Capped INFO rules do not escalate.
* **Packs that never fit the budget.** A pack too large to scan within the per-pack allowance
  stays unreviewed every session, retried whenever it is the oldest in the queue, until
  `verify check` scans it in full. A pinned pack with an unchanged shape whose hash never fits
  stays "drift not checked" (its pin is untrusted): it goes to the front after its first
  overrun, then rotates by age.
* **Shape fingerprint.** An edit that keeps the file count, the total bytes and the top-level
  names is caught only by the content hash, not by the shape.
* **Indirect load-time commands.** A `` !`cmd` `` is followed into a pack script one level deep,
  and only when the script is named directly (an interpreter and a path, or a path).
* **Descriptions.** Only `SKILL.md` frontmatter is checked, not the frontmatter of agent or
  command files.
* **Unknown endpoint variables.** An unresolved variable named like an endpoint (`$RPC_URL`) is
  treated as user-configured.
* **History.** The full-history and docs-only-commit checks run at `add`, `verify check` and `install`. SessionStart scans only the checkout, because reading history takes time in proportion to its size. Run `verify check` for a pack discovered only by the sweep. `install --from` reads a skill directory’s own `.git` history and skips the enclosing repository. The reader opens `.git/objects` directly without running Git. An unknown `verify` action returns a JSON error with exit code 0. Check the [CLI output](cli.md) as well as the status.
  A `.git` file's `gitdir:` and a `commondir` are followed only when they resolve (canonically)
  inside the pack, or, for a submodule checkout, to exactly `<A>/.git/modules/<pack path>` in a
  directory above the pack; a symlinked `.git`, `objects` or `objects/pack` is refused. Not read,
  and reported as `history_unscanned`: such pointers, object alternates, SHA-256 repositories,
  objects over 16 MiB, missing, unopenable or corrupt objects, blobs a partial clone did not
  fetch, and whatever a spent budget leaves (the time budget is wall-clock, so a heavily loaded
  machine can report it). A shallow clone's missing parents are not reported. Symlink and
  submodule entries in old trees are not scanned. Combos that span files see one historical
  blob at a time. A blob is scanned under each file name (and exec bit) it had, not each full
  path, so a rule that depends on the directory (such as `.claude/settings.json`) can miss a
  historical version stored under another directory with the same file name.
