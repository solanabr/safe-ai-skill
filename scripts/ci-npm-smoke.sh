#!/bin/sh
# ci-npm-smoke.sh <engine> <platform> uses a private package copy and local release fixtures.
set -eu
test -x "$1"
node --check npm/bin/cli.js
node --check npm/scripts/postinstall.js
node --check npm/test/fake-proxy.js
node --check npm/test/fake-release.js
node --check npm/test/install.js
node --test npm/test/index.js
node npm/test/install.js offline "$1" "$2"
