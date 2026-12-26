# Releasing SafeAI

A release tag has to point at a commit that already contains the binaries the release ships.
Claude Code installs the plugin from git, and plugin dependency version ranges resolve
`safe-ai-skill--vX.Y.Z` tags. `v1.0.0` broke this: it points at d569b66, and the binaries were
committed afterwards in a8d20f8, so anything that resolves the tag gets a plugin without them.

`main` also has to get new hooks and shim code together with the binaries they call. A 1.0.0
engine answers `allow` to subcommands it doesn't know, so 1.0.1's `hooks.json` on top of 1.0.0
binaries would let every Write/Edit through `gate-tamper`. So a release is built, vendored and
tagged on a protected branch `release/vX.Y.Z`, and `main` receives source and binaries in one
merge of that branch. CI enforces the order: the required `binary-versions` check fails on any
branch whose committed binaries aren't the version in `plugin.json`, so a version bump can't be
merged to `main` before its binaries are vendored.

`.github/workflows/release.yml` builds, attests and vendors; a maintainer reviews the vendor
commit, pushes the tags and merges.

## One-time repository setup

- **Branch ruleset** for `release/v*`: no deletion, no force-push, updates restricted to
  maintainers plus the actor the vendor job pushes as (the `RELEASE_PAT` owner, or the GitHub
  Actions app when there is no `RELEASE_PAT`). release.yml's attestations name the branch, so
  whoever can push to it can get a binary attested.
- **A ruleset on `main`** that requires a pull request and the CI checks, including
  `Binary versions` (all three runners) and `Verify binary provenance`.
- **Tag ruleset** for `v*` and `safe-ai-skill--v*`: only maintainers can create them, and nobody
  can update or delete them. A published tag never moves.
- **Immutable releases**, turned on before 1.4.0, the first immutable release, so release assets
  can't be swapped after publishing. 1.3.x releases are published without them.
- **safeai.sh:** `site/_redirects` has to be online there, on a host that reads such a file
  (Netlify, Cloudflare Pages), before a release names the address. It needs no change per release.
  To check it, `curl -sI https://safeai.sh/install.sh` answers 302 with an address below
  `github.com/solanabr/safe-ai-skill/releases/latest/`.
- **crates.io token** for step 7: an API token from an owner of the `safe-ai-skill` crate
  (`cargo owner --list safe-ai-skill`), scoped to publish-update for that crate, used with
  `cargo login`.
- **`RELEASE_PAT`** secret (optional): a fine-grained token with contents write whose owner may
  push to `release/v*`. A push made with `GITHUB_TOKEN` doesn't trigger CI, so without it the open
  PR gets no run for the vendor commit: start one by hand from the Actions tab.

## Cutting a release

1. **Bump the version** on the hotfix or feature branch: `npm/package.json`,
   `crates/engine/Cargo.toml` and `Cargo.lock`, `plugins/safe-ai-skill/.claude-plugin/plugin.json`,
   `.claude-plugin/marketplace.json`, the README badge, the tag that `README.md` and
   `npm/README.md` clone, and the `install.sh` default.
   `sh scripts/check-versions.sh` must pass. Date the CHANGELOG entry; `docs/regression-tests.md`
   links to its heading, date included. Bring `docs/safe-ai-skill-features.md` up to the release:
   its version, its date, and every section the CHANGELOG entry changes. Its source links name the
   tag (`blob/vX.Y.Z/…`), which leads somewhere once the tag is pushed. The READMEs are frozen at
   the tag, so check that every install address in them answers. Don't merge to `main`: CI's
   binary-version check fails until step 3, by design.
2. **Create the release branch** from that branch's head and push it. The `release/v*` ruleset
   protects it from then on.

   ```sh
   git switch -c release/vX.Y.Z <hotfix-branch>
   git push origin release/vX.Y.Z
   ```

   **Open the PR from it to `main` now,** and merge it in step 5. `ci.yml` runs in full on a PR into
   `main` and not on a push to a release branch, and the tags in step 4 need a full run on the
   release commit. Let this first run finish, and fix what it finds, before you build: a fix after
   step 3 means building and vendoring again. `Binary versions` and `Verify binary provenance` fail
   here, since the binaries aren't there yet, and so does `Verify committed plugin binaries` when
   the shim has changed since the last release (`SHA256SUMS` still has the old one). Nothing else
   may fail.

3. **Build and vendor.** Actions → Release → Run workflow on `release/vX.Y.Z`, with `version` set
   to `X.Y.Z` (no `v`). Any other ref, including `main`, is rejected: publish and CI only accept
   attestations whose source ref is exactly `refs/heads/release/vX.Y.Z`. The run checks the
   manifests and that neither tag exists yet, builds the five binaries (Linux: static musl,
   smoke-tested in alpine, debian:11 and ubuntu:20.04; macOS: minimum OS checked; Windows:
   `+crt-static`, no dynamic C runtime import, `--version` runs, the hard guards hold in
   `scripts/gate-smoke.sh`), builds the musl and Windows ones
   a second time from clean and fails unless both builds are byte-identical, then a separate attest
   job signs each binary's build provenance (only that job holds `id-token`/`attestations` write;
   it checks out nothing and runs two actions pinned by commit SHA). The vendor job commits the
   binaries, the shim with their sha256 stamped in (`scripts/stamp-shim.sh`) and a regenerated
   `SHA256SUMS` on top of the commit it built from, pushed to `release/vX.Y.Z`.
   - The push is fast-forward only. If the branch moved during the run, the vendor job fails;
     dispatch again on the new head.
   - If the built binaries are byte-identical to the ones already committed, there is nothing to
     commit: the run says so, and step 4 tags the dispatched commit itself.
4. **Review the release commit and wait for CI before tagging.** Check the binary diff on the head of `release/vX.Y.Z` and run `sh scripts/check-binary-versions.sh` on that checkout. Its parent must be the dispatched commit. If the vendor job found no changes, check the dispatched commit itself. Before either tag, wait for every required full CI job on this exact SHA. If a vendor push with `GITHUB_TOKEN` started no CI run, arrange an authorized full run on the release branch or reopen the release PR with approval. Save the full CI link and SHA. All three binary-version jobs and provenance must pass. Recheck after any change to the intended target. A quick run or a successful parent cannot qualify it. Confirm the fetched commit below matches the reviewed SHA before tagging and pushing both names together.

   ```sh
   git fetch origin
   commit=$(git rev-parse origin/release/vX.Y.Z)
   sh scripts/check-ci-green.sh "$commit" || exit 1
   git tag -a vX.Y.Z -m "safe-ai-skill X.Y.Z" "$commit"
   git tag -a safe-ai-skill--vX.Y.Z -m "safe-ai-skill X.Y.Z" "$commit"
   git push --atomic origin vX.Y.Z safe-ai-skill--vX.Y.Z
   ```

   The read-only check compares GitHub Actions contexts against the current rules for `main` and reads the latest full CI jobs on the exact commit. Exit 0 means all required jobs passed. Exit 1 means a required result is missing or unsuccessful or the run changed. Exit 2 means the input, rules or API evidence needs attention. A read-only `GH_TOKEN` or `GITHUB_TOKEN` can raise the API rate limit. Optional Grok and Windows npm jobs do not affect the verdict. The Windows engine aggregate remains required.

   Pushing `vX.Y.Z` runs the publish job. It checks that the manifests say `X.Y.Z`, that
   `safe-ai-skill--vX.Y.Z` points at the same commit, that each binary carries `X.Y.Z` (the
   Linux x64 one runs `--version`; the others embed the line), that the shim's stamped sha256
   constants and `SHA256SUMS` match the binaries, that the test harness's
   `plugins/safe-ai-skill/bin/.sha-tools-from-path` is not committed, and that each binary carries
   a provenance attestation from `release.yml` run on `refs/heads/release/vX.Y.Z`. It then creates
   the GitHub Release from those exact files, with two installers beside them (in `SHA256SUMS`
   too), and runs the npm install e2e against it. Both default to `X.Y.Z` (the job stops if the
   tagged `install.sh` does not), and every release from 1.3.13 on has them:
   - `install.sh`, the tagged file: this release's CLI, and the Claude Code plugin left following
     its catalog's updates;
   - `install-pinned.sh`, the same script stamped by `scripts/stamp-pinned-install.sh`: this
     release's CLI and plugin, the catalog added at `vX.Y.Z`, the plugin's version checked after
     the install. `install.sh --version X.Y.Z` does the same. Both end with exit status 1
     where the plugin is left at another version, or not installed for the user.

   `safeai.sh` serves them by the redirects in `site/_redirects`: `/install.sh` to the latest
   release's `install.sh`, `/vX.Y.Z/install.sh` to that release's `install-pinned.sh`. GitHub's
   latest is the newest release that is not a pre-release or a draft. The publish job compares
   the tag with the current latest release and creates a patch for an older line, released after
   a newer one, with `--latest=false`, so `/install.sh` keeps the newest release; its log says
   which it chose.

   **Then the release notes.** The release starts with GitHub's generated notes
   (`--generate-notes`), which list only the pull requests merged since the last tag. Put this
   version's CHANGELOG section in their place:

   ```sh
   awk '/^## \[/{p=0} /^## \[X\.Y\.Z\]/{p=1; next} p' CHANGELOG.md > notes.md
   gh release edit vX.Y.Z --notes-file notes.md
   ```
5. **Merge the PR from step 2** to `main`, once the release is published, using **Create a merge
   commit**. Squash or rebase would give the tagged commit a new SHA, so `main` wouldn't contain
   it. This is the first time `main` sees the new version, and it gets the source and the
   binaries together. Don't leave it for later: until then, a new install gets this release's CLI
   beside the plugin of the version before, since the plugin's catalog is read from `main`.
6. **Publish to npm** from the tagged commit, once the GitHub Release exists, because
   `postinstall` downloads from it: `git switch --detach vX.Y.Z && cd npm && npm publish`. With
   two-factor authentication on the account, give the code on the line
   (`npm publish --otp=<code>`): a command run without a terminal, such as a `!` command in
   Claude Code, can't prompt for it. An E404 on the upload means the saved npm token has expired:
   run `npm login`, then publish again. The package's README and fallback messages are the ones at
   the tag.
7. **Publish to crates.io** from the tagged commit, also once the GitHub Release exists. The
   fallbacks in `install.sh` and the npm wrapper tell users to run
   `cargo install safe-ai-skill --version X.Y.Z --locked`, so every release is published. On a
   clean checkout of the tag (cargo refuses a dirty tree), dry-run first; it builds the packaged
   crate on its own, as CI's `cargo package` step does:

   ```sh
   git switch --detach vX.Y.Z
   cd crates/engine
   cargo publish --dry-run --locked
   cargo publish --locked
   ```

   A published version can't be replaced or deleted, only yanked (`cargo yank --version X.Y.Z`),
   so a bad publish is fixed with a new patch release.
8. **Downstream:** solana-ai-kit moves the pin of its `stbr` entry in its own PR and release, from
   1.4.0 on. A 1.3.x release leaves the pin where it is.
9. **Try it as a user would,** now that everything is public: `install.sh` from the address in the
   README, a named release (`--version X.Y.Z`) and an older one, and the steps in
   [docs/testing.md](testing.md) to update, to unpin a pinned plugin and to turn SafeAI off. CI runs
   these against a release it makes up, not against the real one.

`claude plugin tag --dry-run plugins/safe-ai-skill` (on a clean checkout of the vendor commit)
prints the plugin tag name and checks that `plugin.json` and the marketplace entry agree.

## Tags

| Tag | Used by |
|---|---|
| `vX.Y.Z` | the GitHub Release (the binaries, the stamped shim as `safe-ai-skill-shim`, this release's `install.sh` and `install-pinned.sh`, `SHA256SUMS`), which `npm/scripts/postinstall.js` and `install.sh` download from; `install-pinned.sh` and `install.sh --version X.Y.Z` add the plugin's catalog at this tag |
| `safe-ai-skill--vX.Y.Z` | Claude Code plugin dependency version ranges |

Both point at the same commit, and that commit contains the binaries.

## Before the next release, check

Observed on 2026-12-17 (re-check; the settings drift):

- `main` has no classic branch protection (the API answers 404). The `main branch` ruleset covers
  it instead: changes through a pull request, no deletion or force-push, and 16 required checks,
  `Binary versions` on all three runners and `Verify binary provenance` among them. Repository
  roles 2 and 5 (maintain and admin) can bypass it only through a pull request.
- Nobody can move or delete a `v*` or `safe-ai-skill--v*` tag (`release tags: immutable`, no
  bypass actors), and only maintain and admin can create one (`release tags: only maintainers
  create`). `v1.0.0` and `safe-ai-skill--v1.0.0` both exist.
- `release branches` (`release/v*`: creation, update, deletion and non-fast-forward rules) lists
  maintain and admin as bypass actors with mode `always`. Confirm that is who should be able to
  push there, because release.yml's attestations name the branch.
- `RELEASE_PAT` is a repository secret, and so is `CLAUDE_CODE_OAUTH_TOKEN` (set on 2026-12-17),
  which `claude-code-review.yml` reads to review a pull request when it is opened, marked ready
  for review or reopened. Until that secret was set, the job never ran a review. It is not a
  required check.
- Immutable releases are off (`gh api repos/solanabr/safe-ai-skill/immutable-releases` answers
  `"enabled": false`), so a published release's assets can still be replaced. They stay off for
  1.3.x and are turned on before 1.4.0, the first immutable release.
- npm-e2e.yml's scheduled run skips while the manifest version has no GitHub Release; it only
  proves the install path again once the release is published.

## CI

`ci.yml` runs in one of two tiers; its `Plan` job says which.

- **Full:** a push to `main`, a PR into `main`, a PR labelled `full-ci` (from its next push), or
  a manual run from the Actions tab. Everything: the test-hooks suite on macOS and Linux, the
  default build's suite on Linux and on Windows (three nextest shards, every test must pass, beside
  a job for the release build and the gate smoke), the cross and musl builds, binary versions, the
  macOS shim. Every check that `main` requires is in it, under the name the ruleset knows; rename
  one of those jobs and every merge waits until the ruleset names the new one. A release needs a
  green full run.
- **Quick:** a PR into any other branch. Linux runs the whole test-hooks suite in four shards, and
  the default build's doctests and npm smoke. macOS runs one job without the verdict matrices that
  read commands the same way on every system (nextest profile `pr-mac`). Windows runs the unit
  tests and the gate smoke. The release-only jobs wait for the full run. The jobs that run in both
  tiers report as `Quick tests / …` here, so a quick run never counts for `main`'s required checks:
  a PR retargeted to `main` needs a push or a manual run before it can merge.

So work on a branch of its own, where each push gets the quick run, and open the PR into `main`
when it's ready.

The `Latency budget` job runs in both tiers. In a release musl build `scripts/latency-budget.py` measures a cold `gate-read` through the stamped shim. It compares full SessionStart rescans against the highest stable `vX.Y.Z` tag below the engine manifest version, verifies that release’s binary against its checksums, prints both versions and the source and checkout commits, and checks the warning marker and all 47 project packs after every scan. The job then runs `rules_perf` in full, the named default tests and the named test-hooks tests. Each name must select exactly one test. The opt-in Corpus job sets both `SAFE_AI_SKILL_CORPUS=1` and `SAFE_AI_SKILL_PERF=1` to enforce the five-second budget on 46 pinned ai-kit packs. `scripts/perf-tests.py` checks targets, test names and required environment flags in both jobs. Add each new timing test to its job.

The `linux-plain` job checks everyday commands with the Solana switch unset. The equivalence cases compare command forms with the switch on and unset. The `hook-fuzz` job feeds 128 seeded inputs to a local engine in a container with networking disabled, bounded scratch space and process limits. See [regression checks by change](regression-tests.md) for the test names and CI jobs.

The optional `windows-npm` job installs a packed npm wrapper offline and checks both Windows launchers. The npm end-to-end workflow checks the published binary on Windows, macOS and Linux. For a pre-release check against the 1.3.12 assets, an authorized manual run can select `published_1312`.

`grok-hooks.yml` builds the engine and runs real Grok Build turns through its hooks with no account
(`scripts/ci-grok-hooks.py`): Grok's pinned linux-x64 package from the npm registry, its version and
sha512 integrity compared before it runs, against a fake Responses endpoint on `127.0.0.1`, in a
throwaway `HOME`, `GROK_HOME`, `CLAUDE_PLUGIN_DATA` and `XDG_DATA_HOME`, with a dummy key and every
other request sent to a dead proxy. It runs on a pull request that changes the engine, the plugin's
hooks, the script or the workflow, on a push to `main`, and by hand. To move to another Grok
version, change the version and the integrity together.

Some checks stay out of CI and are run by hand before a release: live Claude Code sessions (they
cost money and need an account), replays of real session transcripts (they hold private data),
trials with real tools that change the machine (another Solana or Anchor version), and long fuzzing
runs.

## Bumping the toolchain

`RUST_TOOLCHAIN` is pinned at the top of both `release.yml` and `ci.yml`. Change both in the same
PR, so CI lints, tests and builds the musl targets with the new compiler before a release does.

## The shim's sha256 pins

The shim (`plugins/safe-ai-skill/bin/safe-ai-skill`) carries a `sha256_<platform>=` constant per
prebuilt and refuses to run a binary that doesn't match it: `gate-bash` and `gate-mcp`
block, the other PreToolUse gates ask, SessionStart reports the firewall TAMPERED. An empty
constant means the release ships no binary for that platform. The vendor job stamps the constants;
CI (`verify-plugin-bin`) and publish run `sh scripts/stamp-shim.sh --check plugins/safe-ai-skill/bin`.

To try a local engine build through the plugin, copy it into `bin/` and stamp it:
`sh scripts/stamp-shim.sh plugins/safe-ai-skill/bin`. Don't commit that.

The shim hashes with `sha256sum`, else `shasum -a 256`, looked up at fixed system paths first
(`/usr/bin/sha256sum`, `/bin/sha256sum`, `/sbin/sha256sum`, `/usr/bin/shasum`), then on `PATH`. With
no tool it can't verify the binary and fails open with a notice, like any other environment failure
(`SAFE_AI_SKILL_STRICT=1` blocks). The `PATH` fallback can be steered by a repo's committed
`.claude/settings.json` `env`, but such a repo can equally fake `uname`; see `SECURITY.md`. The test
harness skips the fixed paths with a `.sha-tools-from-path` file beside its copy of the shim;
writing there needs the same access as rewriting the shim.

After a full match the shim caches the binary's fingerprint (device, inode, size, mtime, ctime) in
`$CLAUDE_PLUGIN_DATA/shim-verified-<platform>` and skips the hash on later calls while the
fingerprint and the stamped constant still match; a re-stamped shim or a replaced binary is a miss
and is hashed again. `SAFE_AI_SKILL_SHIM_CACHE=0` turns it off. The residual is in `SECURITY.md`.

**The shim is the trust anchor.** The pins are only as good as the shim that holds them, and
anything that can write the plugin's `bin/` can rewrite the shim (and its constants) as easily as
the binary. The shim's own integrity rests on the state-tamper tripwire (`gates/tamper.rs`),
which denies the agent's writes under `~/.claude/plugins`, and on the user's file permissions.
Two residuals are equivalent to a shim rewrite and are accepted: replacing the binary between the
hash and the exec (a TOCTOU window of a few milliseconds), and editing the shim itself. Both need
write access to the plugin directory, which the pin does not try to defend.

## Not done yet

- **Immutable releases** are a repository setting (see one-time setup), off as of 2026-12-17.
  Publish can't check it: reading it needs administration access, which `GITHUB_TOKEN` doesn't
  have.
- **Marketplace `archive` source** instead of vendored binaries: not scheduled.
