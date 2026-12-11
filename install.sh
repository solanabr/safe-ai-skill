#!/bin/sh
# install.sh — installer for safe-ai-skill: the Claude Code plugin and the CLI
#
# Downloads the prebuilt safe-ai-skill binary for the current platform from the
# GitHub Release matching $SAFE_AI_SKILL_VERSION (default: latest pinned below),
# verifies its SHA-256 against the release's published SHA256SUMS, and installs
# it to $SAFE_AI_SKILL_BIN_DIR (default: ~/.local/bin).
#
# Then, when `claude` is on PATH, it installs the Claude Code plugin, which is what
# runs the hooks: the same `claude plugin marketplace add` + `claude plugin install`
# a manual install runs. It leaves an already installed copy (for example
# safe-ai-skill@stbr from solana-ai-kit) alone, since two copies don't both run.
# SAFE_AI_SKILL_PLUGIN=0 installs the CLI only.
#
# From 1.3.0 a release also ships the plugin's POSIX shim (safe-ai-skill-shim). On
# macOS and Linux it is installed as `safe-ai-skill`, with the binary beside it as
# `safe-ai-skill-<platform>`: the shim checks the binary against the sha256 stamped in
# it and is the entry point Codex hooks need (it turns an engine failure into a block).
# A release without it, and Windows, get the binary alone as `safe-ai-skill`. Codex hook
# commands in $CODEX_HOME/hooks.json (else ~/.codex/hooks.json) that run `safe-ai-skill` by
# name are pointed at the installed shim's path; Codex then asks to approve them again.
#
# --solana turns on the Solana rules (mainnet asks, spend caps, grants, the Solana CLI and
# Anchor handling) for every project: it writes `solana: on` into ~/.safe-ai-skill/policy.yaml.
# They are off by default; a solana-ai-kit install turns them on for its project, with
# `solana: on` in the project's .safe-ai-skill/policy.yaml.
#
# This mirrors the npm postinstall path (npm/scripts/postinstall.js). It is the
# checksum-verified alternative to `curl <url> | bash`: it FAILS LOUDLY and
# installs nothing on a checksum mismatch or download error. A broken silent
# install is worse than a loud failing one for a security tool.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh
#   SAFE_AI_SKILL_BIN_DIR=/usr/local/bin sh install.sh
#   SAFE_AI_SKILL_VERSION=1.3.10 sh install.sh
#   curl -fsSL …/install.sh | SAFE_AI_SKILL_PLUGIN=0 sh     # CLI only, no hooks
#   curl -fsSL …/install.sh | sh -s -- --solana             # with the Solana rules on

set -eu

REPO="solanabr/safe-ai-skill"
# HTTPS, so adding the marketplace doesn't need a GitHub SSH key.
MARKETPLACE_URL="https://github.com/${REPO}.git"
PLUGIN_ID="safe-ai-skill@safe-ai-skill"
# Default version — scripts/check-versions.sh keeps it equal to every manifest.
VERSION="${SAFE_AI_SKILL_VERSION:-1.3.10}"
TAG="v${VERSION}"
RELEASE_BASE="https://github.com/${REPO}/releases/download/${TAG}"
BIN_DIR="${SAFE_AI_SKILL_BIN_DIR:-${HOME}/.local/bin}"

err() {
  printf 'safe-ai-skill: %s\n' "$1" >&2
}

fatal() {
  err "INSTALL FAILED — $1"
  exit 1
}

solana=0
for arg in "$@"; do
  case "${arg}" in
    --solana) solana=1 ;;
    *) fatal "unknown option ${arg} (the only option is --solana)." ;;
  esac
done

# solana_on: set `solana: on` in the user's config, keeping its other lines.
solana_on() {
  config_dir="${HOME}/.safe-ai-skill"
  config="${config_dir}/policy.yaml"
  mkdir -p "${config_dir}" || fatal "could not create ${config_dir}."
  if [ -f "${config}" ] && grep -q '^solana:' "${config}"; then
    tmp_config="${config}.install.$$"
    if ! sed 's/^solana:.*/solana: on/' "${config}" >"${tmp_config}"; then
      fatal "could not write ${config}."
    fi
    mv -f "${tmp_config}" "${config}" || fatal "could not write ${config}."
  else
    # A last line without its newline would run into the new one.
    if [ -s "${config}" ] && [ -n "$(tail -c 1 "${config}")" ]; then
      printf '\n' >>"${config}" || fatal "could not write ${config}."
    fi
    printf 'solana: on\n' >>"${config}" || fatal "could not write ${config}."
  fi
  err "the Solana rules are on for every project (solana: on in ${config})."
}

# ── platform detection ──────────────────────────────────────────────────────

detect_platform() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}" in
    Darwin)
      case "${arch}" in
        arm64) echo "darwin-arm64" ;;
        x86_64) echo "darwin-x64" ;;
        *) return 1 ;;
      esac
      ;;
    Linux)
      case "${arch}" in
        x86_64) echo "linux-x64" ;;
        aarch64 | arm64) echo "linux-arm64" ;;
        *) return 1 ;;
      esac
      ;;
    # Git Bash / MSYS2 / Cygwin. Windows on ARM runs the x64 build under emulation.
    MINGW* | MSYS* | CYGWIN*)
      case "${arch}" in
        x86_64 | amd64 | aarch64 | arm64) echo "windows-x64" ;;
        *) return 1 ;;
      esac
      ;;
    *)
      return 1
      ;;
  esac
}

# ── download (curl or wget) ─────────────────────────────────────────────────

download() {
  # download <url> <dest>
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    fatal "neither curl nor wget is available."
  fi
}

# ── sha256 (sha256sum or shasum) ────────────────────────────────────────────

sha256_of() {
  # sha256_of <file> → prints lowercase hex hash
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fatal "neither sha256sum nor shasum is available."
  fi
}

# ── main ────────────────────────────────────────────────────────────────────

plat="$(detect_platform)" || fatal "unsupported platform $(uname -s)/$(uname -m). Install via: cargo install safe-ai-skill --version ${VERSION} --locked"

ext=""
case "${plat}" in windows-*) ext=".exe" ;; esac
binary_name="safe-ai-skill-${plat}${ext}"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT INT TERM

err "downloading ${binary_name} from release ${TAG}…"
download "${RELEASE_BASE}/${binary_name}" "${tmp_dir}/${binary_name}" \
  || fatal "could not download ${RELEASE_BASE}/${binary_name}. Verify release ${TAG} exists, or use: cargo install safe-ai-skill --version ${VERSION} --locked"
download "${RELEASE_BASE}/SHA256SUMS" "${tmp_dir}/SHA256SUMS" \
  || fatal "could not download SHA256SUMS for ${TAG}."

# Expected hash for our binary from the published SHA256SUMS.
expected="$(grep " ${binary_name}\$" "${tmp_dir}/SHA256SUMS" | awk '{print $1}' | head -n1)"
[ -n "${expected}" ] || fatal "${binary_name} not found in SHA256SUMS."

actual="$(sha256_of "${tmp_dir}/${binary_name}")"
if [ "${actual}" != "${expected}" ]; then
  err "  expected: ${expected}"
  err "  got:      ${actual}"
  fatal "checksum mismatch for ${binary_name}. Do NOT use this binary; the artifact may be tampered or the release out of date."
fi

mkdir -p "${BIN_DIR}"
install_path="${BIN_DIR}/safe-ai-skill${ext}"

# place <src> <dest>: copy to a temp file beside <dest>, make it executable, then rename it
# over <dest>. A running hook never sees a half-written file, and a signed macOS binary is
# never rewritten in place.
place() {
  tmp_file="$(dirname "$2")/.$(basename "$2").install.$$"
  cp "$1" "${tmp_file}" || fatal "could not write ${tmp_file}."
  chmod 0755 "${tmp_file}" || fatal "could not chmod ${tmp_file}."
  mv -f "${tmp_file}" "$2" || fatal "could not install $2."
}

# codex_hooks_by_path: Codex hooks copied from the template before 1.3.9 run
# `safe-ai-skill adapt codex …` by name, so the first `safe-ai-skill` on PATH runs them. Point
# those commands in the user's Codex hooks file at the shim just installed; nothing else in
# the file changes. Under $HOME the path is written as `~/…`, as in the template.
codex_hooks_by_path() {
  hooks_file="${CODEX_HOME:-${HOME}/.codex}/hooks.json"
  [ -f "${hooks_file}" ] || return 0
  grep -q '"safe-ai-skill adapt codex ' "${hooks_file}" || return 0
  hook_program="${install_path}"
  # A literal ~ for the hook's shell to expand, as in the template.
  # shellcheck disable=SC2088
  case "${install_path}" in
    "${HOME}"/*) hook_program="~/${install_path#"${HOME}"/}" ;;
  esac
  manual="replace \`safe-ai-skill adapt codex\` in ${hooks_file} with the shim's path, quoted if it needs it, then approve the hooks again with /hooks in Codex."
  # shellcheck disable=SC2088
  case "${hook_program}" in
    /* | "~/"*) ;;
    *) err "the Codex hooks still run safe-ai-skill by name: ${install_path} is not an absolute path; ${manual}"; return 0 ;;
  esac
  case "${hook_program}" in
    *[!A-Za-z0-9/._~-]*) err "the Codex hooks still run safe-ai-skill by name: ${install_path} holds characters a hook command needs quoted; ${manual}"; return 0 ;;
  esac
  if [ -L "${hooks_file}" ]; then
    err "the Codex hooks still run safe-ai-skill by name: ${hooks_file} is a symlink, left as it is; ${manual}"
    return 0
  fi
  tmp_hooks="${hooks_file}.install.$$"
  if cp -p "${hooks_file}" "${tmp_hooks}" \
    && sed "s|\"safe-ai-skill adapt codex |\"${hook_program} adapt codex |g" "${hooks_file}" >"${tmp_hooks}" \
    && mv -f "${tmp_hooks}" "${hooks_file}"; then
    err "the Codex hooks in ${hooks_file} now run the shim by its path, ${hook_program}, not by name. Codex skips a changed hook until you approve it again: open /hooks in Codex, then run safe-ai-skill doctor --codex."
  else
    rm -f "${tmp_hooks}"
    err "could not rewrite ${hooks_file}, so the Codex hooks still run safe-ai-skill by name; ${manual}"
  fi
}

# codex_redaction_note: the template redacts secrets in Codex tool results from 1.3.9. A user's
# hooks file that runs safe-ai-skill without that group gets one note with the group to add;
# nothing is added to the file.
codex_redaction_note() {
  hooks_file="${CODEX_HOME:-${HOME}/.codex}/hooks.json"
  [ -f "${hooks_file}" ] || return 0
  grep -q 'adapt codex ' "${hooks_file}" || return 0
  grep -q 'adapt codex redact' "${hooks_file}" && return 0
  hook_program="${install_path}"
  # A literal ~ for the hook's shell to expand, as in the template.
  # shellcheck disable=SC2088
  case "${install_path}" in
    "${HOME}"/*) hook_program="~/${install_path#"${HOME}"/}" ;;
  esac
  case "${hook_program}" in
    *[!A-Za-z0-9/._~-]* | [!/~]*)
      err "the Codex hooks in ${hooks_file} don't redact secrets in tool results. To turn it on, add the PostToolUse group of adapters/codex/hooks.json to it with the shim's path, then approve it with /hooks in Codex."
      return 0
      ;;
  esac
  err "the Codex hooks in ${hooks_file} don't redact secrets in tool results. To turn it on, add this group to its \"hooks\" object, then approve it with /hooks in Codex:"
  err '  "PostToolUse": [{"matcher": "^(Bash|mcp__.*)$", "hooks": [{"type": "command", "command": "'"${hook_program}"' adapt codex redact --block-with-redaction || printf '"'"'%s\\n'"'"' '"'"'{\"decision\":\"block\",\"reason\":\"safe-ai-skill: the redaction hook could not run; result withheld.\"}'"'"'", "timeout": 10, "onFailure": "block"}]}]'
}

shim_expected=""
case "${plat}" in
  windows-*) ;;
  *) shim_expected="$(grep " safe-ai-skill-shim\$" "${tmp_dir}/SHA256SUMS" | awk '{print $1}' | head -n1)" ;;
esac
if [ -n "${shim_expected}" ]; then
  download "${RELEASE_BASE}/safe-ai-skill-shim" "${tmp_dir}/safe-ai-skill-shim" \
    || fatal "could not download ${RELEASE_BASE}/safe-ai-skill-shim."
  shim_actual="$(sha256_of "${tmp_dir}/safe-ai-skill-shim")"
  [ "${shim_actual}" = "${shim_expected}" ] \
    || fatal "checksum mismatch for safe-ai-skill-shim. Do NOT use it; the artifact may be tampered."
  # The binary first, so the shim never points at a missing or older one.
  place "${tmp_dir}/${binary_name}" "${BIN_DIR}/${binary_name}"
  place "${tmp_dir}/safe-ai-skill-shim" "${install_path}"
  err "installed safe-ai-skill ${VERSION} → ${install_path} (shim) + ${BIN_DIR}/${binary_name} (checksums verified)."
  codex_hooks_by_path
  codex_redaction_note
else
  place "${tmp_dir}/${binary_name}" "${install_path}"
  err "installed safe-ai-skill ${VERSION} → ${install_path} (checksum verified)."
fi

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) err "note: ${BIN_DIR} is not on your PATH. Add it, e.g.: export PATH=\"${BIN_DIR}:\$PATH\"" ;;
esac

if [ "${solana}" = "1" ]; then
  solana_on
fi

# ── Claude Code plugin (the hooks) ──────────────────────────────────────────

plugin_commands() {
  err "  claude plugin marketplace add ${MARKETPLACE_URL}"
  err "  claude plugin install ${PLUGIN_ID}"
}

if [ "${SAFE_AI_SKILL_PLUGIN:-1}" = "0" ]; then
  err "SAFE_AI_SKILL_PLUGIN=0: the Claude Code plugin was not installed, so no hooks run."
  exit 0
fi
if ! command -v claude >/dev/null 2>&1; then
  err "the hooks are NOT installed: claude (Claude Code) is not on PATH. Install Claude Code, then run:"
  plugin_commands
  exit 0
fi

installed="$(claude plugin list --json 2>/dev/null \
  | grep -o '"id": *"safe-ai-skill@[^"]*"' | head -n1 | sed 's/.*"\(safe-ai-skill@[^"]*\)"$/\1/')" || installed=""
if [ -n "${installed}" ]; then
  err "the Claude Code plugin is already installed as ${installed}; left as it is."
  exit 0
fi

log="${tmp_dir}/plugin.log"
if claude plugin marketplace add "${MARKETPLACE_URL}" >"${log}" 2>&1 \
  && claude plugin install "${PLUGIN_ID}" >>"${log}" 2>&1; then
  err "installed the Claude Code plugin ${PLUGIN_ID}: the hooks run from your next Claude Code session."
else
  cat "${log}" >&2
  err "INSTALL FAILED — the CLI is installed, but the Claude Code plugin is not, so no hooks run. Run:"
  plugin_commands
  exit 1
fi
