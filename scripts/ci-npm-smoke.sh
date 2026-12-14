#!/bin/sh
# ci-npm-smoke.sh <engine> <plat>: the npm launcher stub (npm/bin/cli.js) resolves and execs the
# binary. No network: it runs the given build, not a release download, and its proxy is a local
# fake. Used by ci.yml.
set -eu
# Nothing here may reach a proxy of the machine running it; the proxy check below sets its own.
unset HTTPS_PROXY https_proxy npm_config_https_proxy npm_config_proxy NO_PROXY no_proxy npm_config_noproxy
bin=$1
plat=$2
test -x "$bin"
mkdir -p npm/bin
cp "$bin" "npm/bin/safe-ai-skill-$plat"
node --check npm/bin/cli.js
node --check npm/scripts/postinstall.js
node --check npm/test/fake-proxy.js
node --test npm/test/proxy.test.js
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
proxy_pid=
trap 'if [ -n "$proxy_pid" ]; then kill "$proxy_pid" || :; fi; rm -rf "$tmp"' EXIT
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

# Behind a proxy (Claude Code's sandbox has no other way out) the download asks the proxy for a
# tunnel to github.com:443, with the proxy's credentials. A proxy that refuses fails the first run
# closed, and the credentials appear nowhere in what it prints.
install_without_scripts proxied
node npm/test/fake-proxy.js "$tmp/connects" refuse sas-user:sas-pass >"$tmp/proxy.port" &
proxy_pid=$!
tries=0
until [ -s "$tmp/proxy.port" ]; do
    tries=$((tries + 1))
    if [ "$tries" -gt 100 ]; then echo "the fake proxy did not start" >&2; exit 1; fi
    sleep 0.1
done
proxy="http://sas-user:sas-pass@127.0.0.1:$(cat "$tmp/proxy.port")"
if https_proxy="$proxy" "$tmp/proxied/node_modules/.bin/safe-ai-skill" status >"$tmp/proxied.out" 2>&1; then
    cat "$tmp/proxied.out"
    echo "the first run did not go through the proxy" >&2
    exit 1
fi
cat "$tmp/proxied.out"
grep -q 'refused a tunnel to github.com:443 (HTTP 403)' "$tmp/proxied.out"
grep -qx 'github.com:443 auth-ok' "$tmp/connects"
if grep -q 'sas-pass' "$tmp/proxied.out"; then echo "the proxy password was printed" >&2; exit 1; fi
test "$(ls "$tmp/proxied/node_modules/@stbr/safe-ai-skill/bin")" = "cli.js"
kill "$proxy_pid" || :
wait "$proxy_pid" 2>/dev/null || :
proxy_pid=
echo "npm launcher: proxy path OK"
