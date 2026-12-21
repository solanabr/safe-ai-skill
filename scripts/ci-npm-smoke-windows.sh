#!/usr/bin/env bash
# Run with Git Bash and a native Windows Node. Exercise both npm's .cmd and Bash shims.
set -euo pipefail
[[ "$(node -p 'process.platform')" == win32 ]]
# A native Windows child resolving bare bash can find the WSL launcher.
SAS_GIT_BASH=$(cygpath -m "$BASH")
export SAS_GIT_BASH
engine=$(cygpath -m "$1")
[[ "$engine" == *.exe ]]
sh scripts/ci-npm-smoke.sh "$engine" windows-x64.exe
