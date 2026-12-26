#!/bin/sh
# stamp-pinned-install.sh — write install-pinned.sh, the installer each release attaches beside
# install.sh: the same script with PIN_BY_DEFAULT=1, so that without --version it
# installs its own release's CLI and the plugin from the catalog at that release's tag. The plain
# install.sh leaves the plugin following its catalog's updates.
#
# Usage: stamp-pinned-install.sh <install.sh> <install-pinned.sh>
# Used by .github/workflows/release.yml and by crates/engine/tests/install_versions.rs.

set -eu

src="$1"
out="$2"
if [ "$(grep -cx 'PIN_BY_DEFAULT=0' "${src}")" != 1 ]; then
  echo "stamp-pinned-install: ${src} must hold the line PIN_BY_DEFAULT=0 exactly once" >&2
  exit 1
fi
sed 's/^PIN_BY_DEFAULT=0$/PIN_BY_DEFAULT=1/' "${src}" >"${out}"
# Nothing but that one line differs.
changed="$(diff "${src}" "${out}" | grep -c '^[<>]' || :)"
if [ "${changed}" != 2 ] || ! diff "${src}" "${out}" | grep -qx '> PIN_BY_DEFAULT=1'; then
  echo "stamp-pinned-install: ${out} differs from ${src} by more than PIN_BY_DEFAULT" >&2
  exit 1
fi
