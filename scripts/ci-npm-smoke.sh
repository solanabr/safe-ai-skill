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
CLAUDE_PLUGIN_DATA="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/plugin-data"
export CLAUDE_PLUGIN_DATA
mkdir -p "$CLAUDE_PLUGIN_DATA"
out=$(node npm/bin/cli.js status)
echo "$out"
echo "$out" | grep -q '"command":"status"'
