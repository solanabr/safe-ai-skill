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
# a manual install runs. A copy already installed for the user (this marketplace's, or
# another's such as safe-ai-skill@stbr from solana-ai-kit) is left alone, since two copies
# don't both run; so are copies installed only in some projects, where a copy for the user
# would be a second one or be listed twice: it says which, and how to install anyway.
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
#   SAFE_AI_SKILL_VERSION=1.3.13 sh install.sh
#   curl -fsSL …/install.sh | SAFE_AI_SKILL_PLUGIN=0 sh     # CLI only, no hooks
#   curl -fsSL …/install.sh | sh -s -- --solana             # with the Solana rules on

set -eu

REPO="solanabr/safe-ai-skill"
# HTTPS, so adding the marketplace doesn't need a GitHub SSH key.
MARKETPLACE_URL="https://github.com/${REPO}.git"
PLUGIN_ID="safe-ai-skill@safe-ai-skill"
# Default version — scripts/check-versions.sh keeps it equal to every manifest.
VERSION="${SAFE_AI_SKILL_VERSION:-1.3.13}"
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

# Accept only a plain top-level mapping. In particular, appending a key to a
# flow mapping, a quoted key or a whole YAML document can invalidate the file.
# Keep nested settings, comments and CRLFs. Do not replace a multiline value.
solana_policy() {
  LC_ALL=C awk '
    {
      cr = sub(/\r$/, "") ? "\r" : ""
      if (/\r/ || /^[ \t]*(---|\.\.\.)([ \t]|$)/) exit 1
      if (/^[ \t]*(#|$)/) { print $0 cr; next }
      if (/^ /) {
        if (key == "" || key == "solana") exit 1
      } else {
        if (!/^[A-Za-z_][A-Za-z0-9_-]*:([ \t]|$)/) exit 1
        key = $0
        sub(/:.*/, "", key)
        if (seen[key]++) exit 1
        if (key == "solana") {
          value = $0
          sub(/^solana:[ \t]*/, "", value)
          sub(/#.*/, "", value)
          if (value !~ /^([A-Za-z0-9_-]+|"[A-Za-z0-9_-]+"|\047[A-Za-z0-9_-]+\047)?[ \t]*$/) exit 1
          if (index($0, "#")) print substr($0, index($0, "#")) cr
          $0 = "solana: on"
        }
      }
      print $0 cr
    }
    END { if (!seen["solana"]) print "solana: on" cr }
  '
}

# Verify the staged file before replacing the original. The policy reader
# ignores files over 256 KiB, including one made too large by the added line.
solana_on() (
  config_dir="${HOME}/.safe-ai-skill"
  config="${config_dir}/policy.yaml"
  manual="add \`solana: on\` to it yourself"
  if ! mkdir -p "${config_dir}" || [ -L "${config}" ] || { [ -e "${config}" ] && [ ! -f "${config}" ]; }; then
    err "the Solana rules are NOT on: cannot safely edit ${config}; ${manual}"
    return 1
  fi
  tmp_config="$(mktemp "${config}.install.XXXXXX")" || {
    err "the Solana rules are NOT on: could not create a temporary file beside ${config}."
    return 1
  }
  trap 'rm -f "${tmp_config}"' EXIT
  input=/dev/null
  if [ -f "${config}" ]; then
    input="${config}"
    if ! [ "$(wc -c <"${config}")" -le 262144 ] || ! cp -p "${config}" "${tmp_config}"; then
      err "the Solana rules are NOT on: cannot copy ${config} (limit 256 KiB); ${manual}"
      return 1
    fi
  fi
  if ! solana_policy <"${input}" >"${tmp_config}"; then
    err "the Solana rules are NOT on: ${config} is not in the plain key: value form this installer edits; ${manual}"
    return 1
  fi
  if ! [ "$(wc -c <"${tmp_config}")" -le 262144 ] \
    || ! awk '/^solana: on\r?$/ { n++ } END { exit (n != 1) }' <"${tmp_config}" \
    || ! mv -f "${tmp_config}" "${config}"; then
    err "the Solana rules are NOT on: could not verify and save ${config} (limit 256 KiB); ${manual}"
    return 1
  fi
  err "the Solana rules are on for every project (solana: on in ${config})."
)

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
engine_stage=""
shim_stage=""
trap '
  if [ -n "${engine_stage}" ]; then rm -f "${engine_stage}" || :; fi
  if [ -n "${shim_stage}" ]; then rm -f "${shim_stage}" || :; fi
  rm -rf "${tmp_dir}" || :
' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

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

# Stage beside the destination so the final rename never rewrites a running binary in place.
stage() {
  cp "$1" "$2" || fatal "could not write $2."
  chmod 0755 "$2" || fatal "could not chmod $2."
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

# codex_groups_note: from 1.3.13 the template runs the prompt guard on UserPromptSubmit and writes
# the session report on SessionEnd. A user's hooks file that runs safe-ai-skill without either group
# gets one note with the groups to add; nothing is added to the file.
codex_groups_note() {
  hooks_file="${CODEX_HOME:-${HOME}/.codex}/hooks.json"
  [ -f "${hooks_file}" ] || return 0
  grep -q 'adapt codex ' "${hooks_file}" || return 0
  guard=1
  report=1
  grep -q 'adapt codex prompt-guard' "${hooks_file}" && guard=0
  grep -q 'adapt codex session-end' "${hooks_file}" && report=0
  guard_group="no UserPromptSubmit group (the prompt guard, which blocks a prompt that pastes a seed phrase or a private key)"
  report_group="no SessionEnd group (the session report the next session start recaps)"
  case "${guard}${report}" in
    11) what="${guard_group} and ${report_group}"; these="these groups"; them="them" ;;
    10) what="${guard_group}"; these="this group"; them="it" ;;
    01) what="${report_group}"; these="this group"; them="it" ;;
    *) return 0 ;;
  esac
  hook_program="${install_path}"
  # A literal ~ for the hook's shell to expand, as in the template.
  # shellcheck disable=SC2088
  case "${install_path}" in
    "${HOME}"/*) hook_program="~/${install_path#"${HOME}"/}" ;;
  esac
  case "${hook_program}" in
    *[!A-Za-z0-9/._~-]* | [!/~]*)
      err "the Codex hooks in ${hooks_file} have ${what}. To add ${them}, put ${these} of adapters/codex/hooks.json in it with the shim's path, then approve ${them} with /hooks in Codex."
      return 0
      ;;
  esac
  err "the Codex hooks in ${hooks_file} have ${what}. To add ${them}, put ${these} in its \"hooks\" object, then approve ${them} with /hooks in Codex:"
  if [ "${guard}" = 1 ]; then
    err '  "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "'"${hook_program}"' adapt codex prompt-guard", "timeout": 10}]}]'
  fi
  if [ "${report}" = 1 ]; then
    err '  "SessionEnd": [{"hooks": [{"type": "command", "command": "'"${hook_program}"' adapt codex session-end", "timeout": 3}]}]'
  fi
  return 0
}

shim_expected=""
engine_path="${install_path}"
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
  engine_path="${BIN_DIR}/${binary_name}"
fi

# Finish both copies and permission changes before replacing either installed file.
if [ -d "${engine_path}" ] || [ -d "${install_path}" ]; then
  fatal "a directory occupies an installation path in ${BIN_DIR}."
fi
engine_stage="$(mktemp "${BIN_DIR}/.${engine_path##*/}.install.XXXXXX")" || fatal "could not stage ${engine_path}."
stage "${tmp_dir}/${binary_name}" "${engine_stage}"
if [ -n "${shim_expected}" ]; then
  shim_stage="$(mktemp "${BIN_DIR}/.safe-ai-skill.install.XXXXXX")" || fatal "could not stage ${install_path}."
  stage "${tmp_dir}/safe-ai-skill-shim" "${shim_stage}"
fi

mv -f "${engine_stage}" "${engine_path}" || fatal "could not install ${engine_path}."
engine_stage=""
if [ -n "${shim_stage}" ]; then
  mv -f "${shim_stage}" "${install_path}" \
    || fatal "the engine was updated but the shim was not; both stop with a sha256 error until you run the installer again."
  shim_stage=""
  err "installed safe-ai-skill ${VERSION} → ${install_path} (shim) + ${BIN_DIR}/${binary_name} (checksums verified)."
  codex_hooks_by_path
  codex_redaction_note
  codex_groups_note
else
  err "installed safe-ai-skill ${VERSION} → ${install_path} (checksum verified)."
fi

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) err "note: ${BIN_DIR} is not on your PATH. Add it, e.g.: export PATH=\"${BIN_DIR}:\$PATH\"" ;;
esac

install_status=0
if [ "${solana}" = "1" ]; then
  solana_on || install_status=1
fi

# ── Claude Code plugin (the hooks) ──────────────────────────────────────────

plugin_commands() {
  err "  claude plugin marketplace add ${MARKETPLACE_URL}"
  err "  claude plugin install ${PLUGIN_ID}"
}

if [ "${SAFE_AI_SKILL_PLUGIN:-1}" = "0" ]; then
  err "SAFE_AI_SKILL_PLUGIN=0: the Claude Code plugin was not installed, so no hooks run."
  exit "${install_status}"
fi
if ! command -v claude >/dev/null 2>&1; then
  err "the hooks are NOT installed: claude (Claude Code) is not on PATH. Install Claude Code, then run:"
  plugin_commands
  exit "${install_status}"
fi

# Validate a complete array before trusting its selected fields. Each row
# returned to the shell contains only top-level values, separated by tabs.
# This installer cannot rely on jq, Python or Node being on PATH.
json_records() {
  LC_ALL=C awk -v keys="$1" '
    function token(    status, t) {
      while (1) {
        sub(/^[ \t\r]+/, "", buf)
        if (length(buf)) break
        status = getline buf
        if (status < 0) exit 1
        if (!status) return ""
      }
      if (!match(buf, /^([][{},:]|null|true|false|-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?|"([^"\\[:cntrl:]]|\\(["\\\/bfnrt]|u[[:xdigit:]][[:xdigit:]][[:xdigit:]][[:xdigit:]]))*")/)) exit 1
      t = substr(buf, 1, RLENGTH)
      buf = substr(buf, RLENGTH + 1)
      return t
    }
    function save(key, t) {
      if (key in rec) exit 1
      if (key == "enabled") {
        if (t != "true" && t != "false") exit 1
        rec[key] = t
      } else if (t == "null") rec[key] = ""
      else if (substr(t, 1, 1) == "\"") rec[key] = substr(t, 2, length(t) - 2)
      else exit 1
    }
    function group(open, depth,    end, t, key) {
      if (depth > 32) exit 1
      end = (open == "{" ? "}" : "]")
      t = token()
      if (t == end) return
      while (1) {
        if (open == "{") {
          if (substr(t, 1, 1) != "\"" || token() != ":") exit 1
          key = substr(t, 2, length(t) - 2)
          t = token()
          if (depth == 1) {
            # Never confuse an escaped spelling of id with an unknown field.
            if (index(key, "\\")) exit 1
            if (key in wanted) save(key, t)
          }
        }
        if (t == "[" || t == "{") group(t, depth + 1)
        else if (t == "" || index("]},:", t)) exit 1
        t = token()
        if (t == end) return
        if (t != ",") exit 1
        t = token()
      }
    }
    BEGIN {
      n = split(keys, field, " ")
      for (j = 1; j <= n; j++) wanted[field[j]] = 1
      if (token() != "[") exit 1
      t = token()
      if (t != "]") while (1) {
        if (t != "{") exit 1
        split("", rec)
        group(t, 1)
        if (field[1] == "id") {
          id = rec["id"]
          if (!length(id) || index(id, "\\") || rec["scope"] !~ /^[a-zA-Z_-]+$/) exit 1
          if (id == "safe-ai-skill" || (id ~ /^safe-ai-skill@/ && id !~ /^safe-ai-skill@[a-zA-Z0-9_.-]+$/)) exit 1
        }
        line = rec[field[1]]
        for (j = 2; j <= n; j++) line = line "\t" rec[field[j]]
        print line
        t = token()
        if (t == "]") break
        if (t != ",") exit 1
        t = token()
      }
      if (token() != "") exit 1
    }'
}

listing_failed() {
  err "INSTALL FAILED — could not read which copies of the plugin are installed, so none was added."
  err "The CLI is installed. Check claude plugin list before installing the plugin manually."
  plugin_commands
  exit 1
}

# Which copies of the plugin are installed, and where. Claude Code can install the same plugin
# from two marketplaces, and from two only one copy's hooks register, with no telling which
# (README "solana-ai-kit users"). So: this marketplace's copy for the user is left as it is; so
# is another marketplace's copy for the user (the kit's `stbr`). Copies installed only in some
# projects get nothing for the user either: another marketplace's would then be a second copy
# there, and this marketplace's is then listed twice there, once per scope (Claude Code 2.1.330,
# `claude plugin list`). Each case says how to install anyway.
if claude plugin list --json >"${tmp_dir}/plugins.json" 2>"${tmp_dir}/plugins.err"; then
  records="$(json_records 'id scope version projectPath enabled' <"${tmp_dir}/plugins.json")" || {
    err "claude plugin list --json did not return a valid JSON array of installed plugins."
    listing_failed
  }
else
  err "claude plugin list --json failed (exit $?)."
  cat "${tmp_dir}/plugins.err" >&2
  if grep -Eiq '(unknown|unrecognized|unsupported|invalid).*--json|--json.*(unknown|unrecognized|unsupported|invalid)' "${tmp_dir}/plugins.err"; then
    err "This Claude Code may be too old to list plugins. Check which claude is on PATH and update Claude Code."
  fi
  listing_failed
fi
nl='
'
tab="$(printf '\t')"
own_user="" own_version="" other_user="" projects="" other_project=""
while [ -n "${records}" ]; do
  rec="${records%%"${nl}"*}"
  case "${records}" in
    *"${nl}"*) records="${records#*"${nl}"}" ;;
    *) records="" ;;
  esac
  id="${rec%%"${tab}"*}" rest="${rec#*"${tab}"}"
  scope="${rest%%"${tab}"*}" rest="${rest#*"${tab}"}"
  ver="${rest%%"${tab}"*}" rest="${rest#*"${tab}"}"
  project="${rest%%"${tab}"*}" enabled="${rest#*"${tab}"}"
  case "${id}" in
    safe-ai-skill@*) ;;
    *) continue ;;
  esac
  if [ "${scope}" = user ]; then
    if [ "${enabled}" = false ]; then
      err "${id} is disabled, so its hooks don't run. To turn it on, run claude plugin enable ${id} --scope user"
    fi
    if [ "${id}" = "${PLUGIN_ID}" ]; then own_user=1 own_version="${ver}"; else other_user="${id}"; fi
  else
    projects="${projects}${nl}  ${id} (${scope} scope) in ${project:-a project}"
    if [ "${id}" != "${PLUGIN_ID}" ]; then other_project=1; fi
  fi
done

# marketplace_source <name>: where `claude plugin marketplace list` says <name> comes from.
marketplace_source() {
  markets="$(claude plugin marketplace list --json 2>/dev/null | json_records 'name source repo url path')" || markets=""
  while [ -n "${markets}" ]; do
    rec="${markets%%"${nl}"*}"
    case "${markets}" in
      *"${nl}"*) markets="${markets#*"${nl}"}" ;;
      *) markets="" ;;
    esac
    [ "${rec%%"${tab}"*}" = "$1" ] || continue
    rest="${rec#*"${tab}"}"
    kind="${rest%%"${tab}"*}" rest="${rest#*"${tab}"}"
    repo="${rest%%"${tab}"*}" rest="${rest#*"${tab}"}"
    url="${rest%%"${tab}"*}" path="${rest#*"${tab}"}"
    printf '%s' "${repo:-${url:-${path:-${kind}}}}"
    return 0
  done
}

if [ -n "${own_user}" ]; then
  err "the Claude Code plugin is already installed for your user as ${PLUGIN_ID}${own_version:+ ${own_version}}; left as it is."
  if [ -n "${own_version}" ] && [ "${own_version}" != "${VERSION}" ]; then
    err "To update it to ${VERSION}, run:"
    err "  claude plugin marketplace update safe-ai-skill"
    err "  claude plugin update ${PLUGIN_ID}"
  fi
  exit "${install_status}"
fi
if [ -n "${other_user}" ]; then
  from="$(marketplace_source "${other_user#safe-ai-skill@}")"
  err "the Claude Code plugin is already installed for your user as ${other_user}${from:+, from ${from}}; left as it is, since with two copies installed only one copy's hooks register."
  err "To move to ${PLUGIN_ID}, read https://github.com/${REPO}/blob/main/docs/upgrading.md#moving-from-safe-ai-skillstbr first."
  exit "${install_status}"
fi
if [ -n "${projects}" ]; then
  if [ -n "${other_project}" ]; then
    err "the Claude Code plugin was NOT installed for your user: these projects have another marketplace's copy:${projects}"
    err "Outside them no hooks run. A copy for your user would be a second copy in those projects, and with two copies only one copy's hooks register there. To install it anyway, run:"
  else
    err "the Claude Code plugin was NOT installed for your user: it is installed in these projects only:${projects}"
    err "Outside them no hooks run. Installed for your user too, Claude Code lists it twice in those projects, once per scope. To install it for your user anyway, run:"
  fi
  plugin_commands
  exit "${install_status}"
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
exit "${install_status}"
