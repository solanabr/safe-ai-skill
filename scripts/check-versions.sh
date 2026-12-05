#!/bin/sh
# check-versions.sh — assert the release version is identical across all
# distribution manifests. Run in CI and before tagging a release.
#
# Usage: check-versions.sh [expected-version]
#   With an argument (e.g. 1.0.1, no "v"), every source must also equal it.
#   release.yml passes the version it builds and the tag it publishes.
#
# Sources checked:
#   npm/package.json                              "version": "X"
#   crates/engine/Cargo.toml                      version = "X"
#   crates/engine/Cargo.lock                      safe-ai-skill package version
#   plugins/safe-ai-skill/.claude-plugin/plugin.json   "version": "X"
#   .claude-plugin/marketplace.json               "version": "X"
#   README.md                                     badge/version-X-blue, git clone --branch vX
#   npm/README.md                                 git clone --branch vX
#   install.sh                                    ${SAFE_AI_SKILL_VERSION:-X}
#
# Exits non-zero (and prints the offending values) if any disagree.

set -eu

cd "$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"

fail=0
expected="${1:-}"

# Extract the first "version" string value from a JSON file.
json_version() {
  grep -m1 '"version"' "$1" | sed 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/'
}

npm_v="$(json_version npm/package.json)"
cargo_v="$(grep -m1 '^version' crates/engine/Cargo.toml | sed 's/.*"\([^"]*\)".*/\1/')"
# The "version" line right after `name = "safe-ai-skill"`. A stale lock makes the
# release's `cargo build --locked` fail.
lock_v="$(awk 'found && /^version = / { gsub(/^version = "|"$/, ""); print; exit }
  { found = ($0 == "name = \"safe-ai-skill\"") }' crates/engine/Cargo.lock)"
plugin_v="$(json_version plugins/safe-ai-skill/.claude-plugin/plugin.json)"
market_v="$(json_version .claude-plugin/marketplace.json)"
readme_v="$(grep -m1 'badge/version-' README.md | sed 's/.*badge\/version-\([0-9][^-]*\)-.*/\1/')"
# The tag that a README has people clone.
clone_version() { sed -n 's/.*git clone --branch v\([0-9.]*\) .*/\1/p' "$1" | head -n 1; }
clone_v="$(clone_version README.md)"
npm_clone_v="$(clone_version npm/README.md)"
install_v="$(grep -m1 '^VERSION=' install.sh | sed 's/.*:-\([^}]*\)}.*/\1/')"

printf '%-12s %s\n' "npm:"        "${npm_v}"
printf '%-12s %s\n' "cargo:"      "${cargo_v}"
printf '%-12s %s\n' "cargo.lock:" "${lock_v}"
printf '%-12s %s\n' "plugin:"     "${plugin_v}"
printf '%-12s %s\n' "marketplace:" "${market_v}"
printf '%-12s %s\n' "readme:"     "${readme_v}"
printf '%-12s %s\n' "clone:"      "${clone_v}"
printf '%-12s %s\n' "npm clone:"  "${npm_clone_v}"
printf '%-12s %s\n' "install.sh:" "${install_v}"

for v in "${cargo_v}" "${lock_v}" "${plugin_v}" "${market_v}" "${readme_v}" "${clone_v}" "${npm_clone_v}" "${install_v}"; do
  if [ "${v}" != "${npm_v}" ]; then
    fail=1
  fi
done

if [ -z "${npm_v}" ]; then
  echo "check-versions: could not parse npm version" >&2
  fail=1
fi

if [ -n "${expected}" ] && [ "${npm_v}" != "${expected}" ]; then
  echo "check-versions: manifests are at ${npm_v}, expected ${expected}." >&2
  fail=1
fi

if [ "${fail}" -ne 0 ]; then
  echo "check-versions: VERSION MISMATCH — all manifests must agree." >&2
  exit 1
fi

echo "check-versions: OK — all manifests at ${npm_v}."
