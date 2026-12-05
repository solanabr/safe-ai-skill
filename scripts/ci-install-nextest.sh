#!/bin/sh
# ci-install-nextest.sh: cargo-nextest $NEXTEST_VERSION into $CARGO_HOME/bin, from its release on GitHub,
# checked against a SHA-256 pinned here. Does nothing when that version is installed already (the cache
# restored it). Used by ci.yml. A new version needs its sums below, from the release's .sha256 files.
set -eu
want=${NEXTEST_VERSION:?NEXTEST_VERSION is not set}
if cargo nextest --version 2>/dev/null | grep -qF "cargo-nextest $want "; then
  exit 0
fi
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
  Darwin-*) target=universal-apple-darwin ;;
  *) echo "::error::no cargo-nextest build is pinned for $(uname -sm)"; exit 1 ;;
esac
case "$want/$target" in
  0.9.151/x86_64-unknown-linux-gnu) sum=1d4ce302b820c41f4b89c5fb9bce45f0f0c94882c1cf08fc360caf08be6e7df4 ;;
  0.9.151/universal-apple-darwin) sum=d1d7d025d4bfc9fb154cd76aea3949bd78534829a0589abefa6e5dd4edb135dd ;;
  *) echo "::error::no sha256 is pinned for cargo-nextest $want on $target: add it to $0"; exit 1 ;;
esac
file=cargo-nextest-$want-$target.tar.gz
tmp=$(mktemp -d)
curl -fsSL --retry 3 -o "$tmp/$file" "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$want/$file"
if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$tmp/$file")
else
  got=$(shasum -a 256 "$tmp/$file")
fi
got=${got%% *}
if [ "$got" != "$sum" ]; then
  echo "::error::$file has sha256 $got, not the pinned $sum"
  exit 1
fi
bin=${CARGO_HOME:-$HOME/.cargo}/bin
mkdir -p "$bin"
tar xzf "$tmp/$file" -C "$bin" cargo-nextest
rm -rf "$tmp"
cargo nextest --version
