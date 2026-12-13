#!/bin/sh
# ci-npm-smoke.sh <engine> <plat>: the npm launcher stub (npm/bin/cli.js) resolves and execs the
# binary. No network: it runs the given build, not a release download. Used by ci.yml.
set -eu
bin=$1
plat=$2
test -x "$bin"
mkdir -p npm/bin
cp "$bin" "npm/bin/safe-ai-skill-$plat"
node --check npm/bin/cli.js
node --check npm/scripts/postinstall.js
CLAUDE_PLUGIN_DATA="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/plugin-data"
export CLAUDE_PLUGIN_DATA
mkdir -p "$CLAUDE_PLUGIN_DATA"
out=$(node npm/bin/cli.js status)
echo "$out"
echo "$out" | grep -q '"command":"status"'

# Installed without its install script (npm 12 blocks the install scripts nobody approved, and
# --ignore-scripts skips them): the first run fetches the binary with postinstall.js's download
# and SHA256SUMS check. npm/test/fake-release.js serves the release assets from this build.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fake="$(pwd)/npm/test/fake-release.js"
(cd npm && npm pack --silent --pack-destination "$tmp" >/dev/null)
version=$(node -p 'require("./npm/package.json").version')
tarball="$tmp/stbr-safe-ai-skill-$version.tgz"
test -f "$tarball"
install_without_scripts() {
    HOME="$tmp/home" npm_config_cache="$tmp/cache" npm install --ignore-scripts --offline \
        --no-audit --no-fund --prefix "$tmp/$1" "$tarball" >/dev/null
    test -x "$tmp/$1/node_modules/.bin/safe-ai-skill"
    test ! -e "$tmp/$1/node_modules/@stbr/safe-ai-skill/bin/safe-ai-skill-$plat"
}

install_without_scripts ok
out=$(SAS_FAKE_RELEASE_BIN="$bin" SAS_FAKE_RELEASE_LOG="$tmp/urls" NODE_OPTIONS="--require=$fake" \
    "$tmp/ok/node_modules/.bin/safe-ai-skill" status 2>"$tmp/ok.err")
cat "$tmp/ok.err"
echo "$out" | grep -q '"command":"status"'
grep -q 'checksum verified' "$tmp/ok.err"
release="https://github.com/solanabr/safe-ai-skill/releases/download/v$version"
grep -qx "$release/safe-ai-skill-$plat" "$tmp/urls"
grep -qx "$release/SHA256SUMS" "$tmp/urls"
# The next run execs what the first one installed, with no download.
"$tmp/ok/node_modules/.bin/safe-ai-skill" status | grep -q '"command":"status"'

# A binary that does not match SHA256SUMS is neither installed nor run.
install_without_scripts bad
if SAS_FAKE_RELEASE_BIN="$bin" SAS_FAKE_RELEASE_BAD_SUM=1 NODE_OPTIONS="--require=$fake" \
    "$tmp/bad/node_modules/.bin/safe-ai-skill" status >"$tmp/bad.out" 2>&1; then
    cat "$tmp/bad.out"
    echo "a binary with the wrong checksum ran" >&2
    exit 1
fi
cat "$tmp/bad.out"
grep -q 'checksum mismatch' "$tmp/bad.out"
if grep -q '"command":"status"' "$tmp/bad.out"; then exit 1; fi
test "$(ls "$tmp/bad/node_modules/@stbr/safe-ai-skill/bin")" = "cli.js"
echo "npm launcher: no-install-script path OK"
