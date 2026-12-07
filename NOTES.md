# CHANGELOG lines for fix/review-reader-137-07-12-2026 (review items H4, H5, M8)

For `## [Unreleased]` → `### Fixed`. Each one extends an entry already there (named in brackets); fold them in or keep them as their own lines.

- **`env` options are read in clusters** (`-iS`, `-vS`, `-uX -iS`, `--split-string=`), so the command an `-S` string carries is judged wherever its `S` stands.
- [extends "A curl or wget that reads its options from a file"] **So is one whose startup file the line points elsewhere or writes**: `CURL_HOME=`, `XDG_CONFIG_HOME=` or `HOME=` given to curl or exported on the line, `WGETRC=` or `HOME=` given to wget, or a `.curlrc` or `.wgetrc` the line writes. It asks as `curl -K` or `wget --config` of that file does. `curl -q` and `wget --no-config` are as before.
- [extends "Commands that ssh settings have this machine run are judged as commands"] ssh's options after the host (`ssh host -o ProxyCommand=…`), rsync's `-e` inside a cluster (`-avze '…'`, `-e…`), and the files a config named with `-F` includes (`Include`, with `~`, paths in `~/.ssh` and patterns) count too.
- [extends "Env files published through `gh` or told to `sftp` are judged as their upload"] An upload told with sftp's batch prefixes (`-put`, `@put`), ftp's `send` and `append`, or after lftp's `&&` and `||` counts too.

For `### Changed` (decision 68):

- **The agent may run `safe-ai-skill add`** (`add skill`, `add mcp`, `add repo`, with their options), at every tier. It grades a source and prints the command that installs it; it pins nothing and runs nothing, and that command is judged when it runs (`claude mcp add` stays denied to the agent). `install`, `verify approve|trust`, `confirm` and `revoke` stay the user's.
