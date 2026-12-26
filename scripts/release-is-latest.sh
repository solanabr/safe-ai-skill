#!/bin/sh
# release-is-latest.sh — print `true` when the release of TAG is to be GitHub's latest, which is what
# safeai.sh/install.sh installs, and `false` for a patch to an older line released after a newer one.
#
# Usage: release-is-latest.sh <TAG>   (vX.Y.Z; needs gh, with GH_TOKEN or a login)
# Used by .github/workflows/release.yml; tested by crates/engine/tests/release_is_latest.rs.
#
# When gh cannot say which release is the latest (no network, a token GitHub refuses), it stops with
# status 1: taken for "no release yet", an older line's patch would become the latest.

set -eu

tag="$1"
said="$(mktemp)"
trap 'rm -f "${said}"' EXIT
if ! latest="$(gh release view --json tagName --jq .tagName 2>"${said}")"; then
  # What gh says when there is no release yet, and nothing else.
  if [ "$(cat "${said}")" != "release not found" ]; then
    echo "release-is-latest: gh cannot say which release is the latest:" >&2
    cat "${said}" >&2
    exit 1
  fi
  latest=""
elif [ -z "${latest}" ]; then
  echo "release-is-latest: gh names no tag for the latest release" >&2
  exit 1
fi

newest="$(printf '%s\n%s\n' "${latest#v}" "${tag#v}" | sort -V | tail -n 1)"
if [ -z "${latest}" ] || [ "${newest}" = "${tag#v}" ]; then is_latest=true; else is_latest=false; fi
echo "latest release: ${latest:-none}; ${tag} made latest: ${is_latest}" >&2
printf '%s\n' "${is_latest}"
