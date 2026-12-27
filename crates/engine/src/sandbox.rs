//! Claude Code sandbox detection.
//!
//! [`state`] reads `sandbox.enabled` from the settings files, highest precedence first —
//! managed settings, `<project>/.claude/settings.local.json`, `<project>/.claude/settings.json`,
//! then the user's `settings.json` (`$CLAUDE_CONFIG_DIR`, else the OS user-database home's
//! `.claude`, never env `HOME`, which a repo's settings `env` can set) — the first file that
//! sets it wins. [`SandboxState::On`] additionally needs a supported platform: macOS, or Linux
//! and WSL2 with `bwrap` and `socat` installed; never native Windows or WSL1.
//!
//! This is **declared configuration, not a runtime proof**. Its effects: the tier label reads
//! `(hooks only)` when it is not `On`, the `doctor` snippet, what the settings manager says
//! when it writes the sandbox block ([`missing_dependencies`]), and where it is `On`, what the
//! model is told after a Bash command failed inside ([`failure`]) and before a call that runs
//! outside names `$TMPDIR` ([`line::note`]).

use std::path::{Path, PathBuf};

use crate::firewall::client;
use crate::firewall::json::Json;

mod commands;
pub mod failure;
pub mod line;
mod network;
mod solana;

/// Largest settings file read.
const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;

/// Administrator-managed settings files.
pub(crate) const MANAGED_SETTINGS: [&str; 2] = [
    "/Library/Application Support/ClaudeCode/managed-settings.json",
    "/etc/claude-code/managed-settings.json",
];

/// Whether this is a build for tests: it reads none of the settings of the account and the machine it runs
/// on, which are the developer's own.
pub(crate) const TEST_BUILD: bool = cfg!(any(test, feature = "test-hooks"));

/// Names the one managed settings file a [`TEST_BUILD`] reads.
pub const TEST_MANAGED_ENV: &str = "SAFE_AI_SKILL_TEST_MANAGED_SETTINGS";

/// The managed settings files to read: [`MANAGED_SETTINGS`], in a [`TEST_BUILD`] what a test gives it.
pub(crate) fn managed_settings() -> Vec<PathBuf> {
    match TEST_BUILD {
        true => std::env::var_os(TEST_MANAGED_ENV)
            .map(PathBuf::from)
            .into_iter()
            .collect(),
        false => MANAGED_SETTINGS.iter().map(PathBuf::from).collect(),
    }
}

/// What Claude Code's sandbox runs on Linux and WSL2, as `(program, package)`: `bwrap` isolates
/// the command, `socat` carries its network traffic to the proxy.
const LINUX_PROGRAMS: [(&str, &str); 2] = [("bwrap", "bubblewrap"), ("socat", "socat")];

/// Where a system program is looked for besides `PATH`.
const PROGRAM_DIRS: [&str; 4] = [
    "/usr/bin",
    "/bin",
    "/usr/local/bin",
    "/run/current-system/sw/bin",
];

/// Package managers and how each installs, in the order tried.
const PACKAGE_MANAGERS: [(&str, &str); 5] = [
    ("apt-get", "apt-get install"),
    ("dnf", "dnf install"),
    ("pacman", "pacman -S"),
    ("zypper", "zypper install"),
    ("apk", "apk add"),
];

/// Test-only override of [`state`] (`on|off|unknown`), read only in `test-hooks` builds.
pub const TEST_OVERRIDE_ENV: &str = "SAFE_AI_SKILL_TEST_SANDBOX";

/// The sandbox state gates may rely on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SandboxState {
    /// Declared enabled on a supported platform.
    On,
    /// Declared disabled, or not declared (Claude Code's default is off).
    Off,
    /// Declared enabled where it cannot be honoured or checked (Windows, Linux without `bwrap`
    /// or `socat`, another OS), or not determined.
    #[default]
    Unknown,
}

impl SandboxState {
    /// Lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            SandboxState::On => "on",
            SandboxState::Off => "off",
            SandboxState::Unknown => "unknown",
        }
    }
}

/// What the settings files declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Declared {
    /// The highest-precedence file that sets `sandbox.enabled` sets it `true`.
    On,
    /// It sets it `false`.
    ExplicitlyOff,
    /// No settings file sets it.
    Unset,
}

/// What the settings files say about the commands in the sandbox. Claude Code joins their lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// `sandbox.excludedCommands`: what runs outside.
    pub excluded: Vec<String>,
    /// `sandbox.filesystem.denyRead`.
    pub closed: Vec<String>,
    /// `sandbox.network.deniedDomains`: hosts no command inside reaches.
    pub denied_hosts: Vec<String>,
    /// Nothing else does: `sandbox.allowUnsandboxedCommands` is `false`, or an organization requires the
    /// sandbox.
    pub strict: bool,
}

impl Settings {
    /// What `files` say.
    pub fn read(files: &[PathBuf]) -> Settings {
        let mut all = Settings::default();
        for block in files.iter().filter_map(|file| block(file)) {
            let texts = |path: &str| -> Vec<String> {
                let Some(Json::Arr(list)) = block.at(path) else {
                    return Vec::new();
                };
                let texts = list.iter().filter_map(|t| match t {
                    Json::Str(text) => Some(text.clone()),
                    _ => None,
                });
                texts.collect()
            };
            all.excluded.extend(texts("excludedCommands"));
            all.closed.extend(texts("filesystem.denyRead"));
            all.denied_hosts.extend(texts("network.deniedDomains"));
            all.strict |= block.at("allowUnsandboxedCommands") == Some(&Json::Bool(false))
                || block.at("network.allowManagedDomainsOnly") == Some(&Json::Bool(true));
        }
        all
    }

    /// Whether an entry names `command`.
    pub fn excludes(&self, command: &str) -> bool {
        self.excluded.iter().any(|entry| names(entry, command))
    }
}

/// Whether an entry of `sandbox.excludedCommands` names `command`. It is a Bash permission rule: `*`
/// stands for any text, and ` *` at its end (or `:*`) for none, too.
pub fn names(entry: &str, command: &str) -> bool {
    let entry = entry.trim();
    let prefix = entry.strip_suffix(":*").or(entry.strip_suffix(" *"));
    let entry = match prefix {
        Some(prefix) if fits(prefix, command) => return true,
        Some(prefix) => format!("{prefix} *"),
        None => entry.to_string(),
    };
    !entry.is_empty() && fits(&entry, command)
}

/// Whether `text` is `pattern` with some text for each `*`.
fn fits(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let Some(last) = parts.next_back() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.split_once(part) {
            Some((_, after)) => rest = after,
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// The sandbox state for the project at `root` (see the module docs).
pub fn state(root: &Path) -> SandboxState {
    #[cfg(feature = "test-hooks")]
    if let Some(forced) = test_override() {
        return forced;
    }
    // Every hook asks: look for the programs only where the sandbox is declared on.
    let declared = declared(root);
    from_declared(declared, declared == Declared::On && platform_supported())
}

#[cfg(feature = "test-hooks")]
fn test_override() -> Option<SandboxState> {
    match std::env::var(TEST_OVERRIDE_ENV).ok()?.as_str() {
        "on" => Some(SandboxState::On),
        "off" => Some(SandboxState::Off),
        "unknown" => Some(SandboxState::Unknown),
        _ => None,
    }
}

/// Combine a declaration with the platform check.
pub fn from_declared(declared: Declared, platform_supported: bool) -> SandboxState {
    match declared {
        Declared::On if platform_supported => SandboxState::On,
        Declared::On => SandboxState::Unknown,
        Declared::ExplicitlyOff | Declared::Unset => SandboxState::Off,
    }
}

/// What the settings files for `root` declare.
pub fn declared(root: &Path) -> Declared {
    declared_in(&settings_files(root))
}

/// What the settings files declare for sessions started in any of `dirs`, which read one local file:
/// off when one says so.
pub fn declared_in_any(dirs: &[&Path]) -> Declared {
    let all: Vec<Declared> = dirs.iter().map(|dir| declared(dir)).collect();
    [Declared::ExplicitlyOff, Declared::On]
        .into_iter()
        .find(|one| all.contains(one))
        .unwrap_or(Declared::Unset)
}

/// The first of `files` that sets `sandbox.enabled` decides.
pub fn declared_in(files: &[PathBuf]) -> Declared {
    match deciding(files) {
        Some((_, true)) => Declared::On,
        Some((_, false)) => Declared::ExplicitlyOff,
        None => Declared::Unset,
    }
}

/// The first of `files` that sets `sandbox.enabled`, and what it sets.
pub fn deciding(files: &[PathBuf]) -> Option<(PathBuf, bool)> {
    files.iter().find_map(|f| Some((f.clone(), setting(f)?)))
}

/// The settings files, highest precedence first.
pub fn settings_files(root: &Path) -> Vec<PathBuf> {
    files_with_user(root, user_settings(), crate::datadir::passwd_home())
}

/// [`settings_files`] with the user scope given: `config_dir` (`$CLAUDE_CONFIG_DIR`) replaces
/// `<passwd_home>/.claude`. Env `HOME` is never an input.
pub fn settings_files_with(
    root: &Path,
    config_dir: Option<PathBuf>,
    passwd_home: Option<PathBuf>,
) -> Vec<PathBuf> {
    let user = user_settings_with(config_dir, passwd_home.clone());
    files_with_user(root, user, passwd_home)
}

/// The settings files, highest precedence first, with `user` as the user's.
fn files_with_user(
    root: &Path,
    user: Option<PathBuf>,
    passwd_home: Option<PathBuf>,
) -> Vec<PathBuf> {
    let mut files = managed_settings();
    // In a linked worktree the local file is the main checkout's; one beside the project's own
    // settings is read after it.
    let local = crate::firewall::target::locate(root, passwd_home.as_deref()).settings;
    let beside = root.join(".claude").join("settings.local.json");
    files.extend((local != beside).then_some(local));
    files.push(beside);
    files.push(root.join(".claude").join("settings.json"));
    files.extend(user);
    files
}

/// The user's settings file. In a [`TEST_BUILD`] the one below `$CLAUDE_CONFIG_DIR` alone, which a test sets.
pub fn user_settings() -> Option<PathBuf> {
    let config_dir = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|v| !v.is_empty());
    let home = || crate::datadir::passwd_home();
    let home = (!TEST_BUILD).then(home).flatten();
    user_settings_with(config_dir.map(PathBuf::from), home)
}

fn user_settings_with(
    config_dir: Option<PathBuf>,
    passwd_home: Option<PathBuf>,
) -> Option<PathBuf> {
    let dir = config_dir.or_else(|| passwd_home.map(|h| h.join(".claude")))?;
    Some(dir.join("settings.json"))
}

/// Whether Claude Code has a sandbox for this OS, whatever is installed: macOS, Linux and WSL2,
/// never native Windows or WSL1 (docs: sandboxing.md, "Set up Linux and WSL2").
pub fn os_has_sandbox() -> bool {
    if cfg!(target_os = "linux") {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        !is_wsl1(&release)
    } else {
        cfg!(target_os = "macos")
    }
}

/// Whether a kernel release is WSL1's (`4.4.0-19041-Microsoft`); WSL2's names
/// `microsoft-standard` instead.
fn is_wsl1(release: &str) -> bool {
    release.trim_end().ends_with("-Microsoft")
}

/// The Linux packages Claude Code's sandbox needs whose programs `has` does not find.
pub fn missing_packages(has: &dyn Fn(&str) -> bool) -> Vec<&'static str> {
    LINUX_PROGRAMS
        .iter()
        .filter(|(program, _)| !has(program))
        .map(|(_, package)| *package)
        .collect()
}

/// The command that installs `packages` with the first package manager `has` finds.
pub fn install_command(packages: &[&str], has: &dyn Fn(&str) -> bool) -> String {
    match PACKAGE_MANAGERS.iter().find(|(manager, _)| has(manager)) {
        Some((_, install)) => format!("sudo {install} {}", packages.join(" ")),
        None => format!("{} from your package manager", packages.join(" and ")),
    }
}

/// What a machine lacks for Claude Code's sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// The packages.
    pub packages: Vec<&'static str>,
    /// How to install them ([`install_command`]).
    pub install: String,
}

/// What this machine lacks; `None` when that is nothing, or no package would help
/// ([`os_has_sandbox`]).
pub fn missing_dependencies() -> Option<Missing> {
    if !cfg!(target_os = "linux") || !os_has_sandbox() {
        return None;
    }
    let packages = missing_packages(&|program| has_program(program) || managed_binary(program));
    (!packages.is_empty()).then(|| Missing {
        install: install_command(&packages, &has_program),
        packages,
    })
}

/// Whether managed settings name `program`'s binary (`sandbox.bwrapPath`, `sandbox.socatPath`):
/// Claude Code then runs that one, wherever it is.
fn managed_binary(program: &str) -> bool {
    let key = format!("{program}Path");
    managed_settings().iter().any(|file| {
        crate::policy::tier::read_bounded(file, MAX_SETTINGS_BYTES)
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .is_some_and(|v| v["sandbox"][&key].is_string())
    })
}

/// Whether `name` is a file in a system directory or on `PATH`, where Claude Code looks for the
/// sandbox's programs.
fn has_program(name: &str) -> bool {
    let is_in = |dir: &str| Path::new(dir).join(name).is_file();
    PROGRAM_DIRS.into_iter().any(is_in) || on_path(name)
}

/// Whether `name` is a file on `PATH`. The folders of Windows, which WSL2 adds, don't count: a
/// program there keeps what it downloads on that side, and looking there is slow.
pub fn on_path(name: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute() && !is_windows_drive(dir))
        .any(|dir| dir.join(name).is_file())
}

/// Whether `dir` is on a drive of Windows as WSL2 mounts it (`/mnt/c`).
fn is_windows_drive(dir: &Path) -> bool {
    let below = dir.strip_prefix("/mnt").ok();
    let name = below.and_then(|b| b.iter().next()?.to_str());
    name.is_some_and(|n| n.len() == 1 && n.starts_with(|c: char| c.is_ascii_alphabetic()))
}

/// Whether this machine can run the Claude Code sandbox: macOS, or Linux and WSL2 with the
/// programs it needs.
pub fn platform_supported() -> bool {
    os_has_sandbox() && missing_dependencies().is_none()
}

/// `sandbox.enabled` from one settings file, when Claude Code takes the file and it sets that.
fn setting(path: &Path) -> Option<bool> {
    match block(path)?.get("enabled") {
        Some(Json::Bool(on)) => Some(*on),
        _ => None,
    }
}

/// `sandbox` from one settings file, when Claude Code takes the file and it has that.
fn block(path: &Path) -> Option<Json> {
    let client::Text::Read(text) = client::read(path) else {
        return None;
    };
    client::settings(&text).ok()?.get("sandbox").cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sandbox_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".claude")).unwrap();
        dir
    }

    #[test]
    fn the_highest_precedence_file_that_sets_it_wins() {
        let dir = tmp("precedence");
        let local = dir.join(".claude/settings.local.json");
        let project = dir.join(".claude/settings.json");
        let files = [local.clone(), project.clone()];
        assert_eq!(declared_in(&files), Declared::Unset);
        std::fs::write(&project, r#"{"sandbox":{"enabled":true}}"#).unwrap();
        assert_eq!(declared_in(&files), Declared::On);
        std::fs::write(&local, r#"{"sandbox":{"enabled":false}}"#).unwrap();
        assert_eq!(declared_in(&files), Declared::ExplicitlyOff);
        std::fs::write(&local, r#"{"env":{}}"#).unwrap();
        assert_eq!(declared_in(&files), Declared::On);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_needs_a_supported_platform() {
        assert_eq!(from_declared(Declared::On, true), SandboxState::On);
        assert_eq!(from_declared(Declared::On, false), SandboxState::Unknown);
        assert_eq!(from_declared(Declared::Unset, true), SandboxState::Off);
        assert_eq!(
            from_declared(Declared::ExplicitlyOff, true),
            SandboxState::Off
        );
        if cfg!(windows) {
            assert!(!platform_supported());
        }
        if cfg!(target_os = "macos") {
            assert!(platform_supported());
            assert_eq!(missing_dependencies(), None);
        }
    }

    #[test]
    fn wsl1_is_told_from_wsl2_by_its_kernel_release() {
        assert!(is_wsl1("4.4.0-19041-Microsoft\n"));
        for release in [
            "5.15.153.1-microsoft-standard-WSL2",
            "4.19.104-microsoft-standard",
            "6.8.0-45-generic",
            "",
        ] {
            assert!(!is_wsl1(release), "{release}");
        }
    }

    #[test]
    fn a_drive_of_windows_is_told_from_a_folder_of_linux() {
        for drive in ["/mnt/c", "/mnt/c/Program Files/nodejs", "/mnt/d/tools"] {
            assert!(is_windows_drive(Path::new(drive)), "{drive}");
        }
        for folder in [
            "/mnt",
            "/mnt/data/bin",
            "/usr/bin",
            "/c/Windows",
            "/mnt/1/x",
        ] {
            assert!(!is_windows_drive(Path::new(folder)), "{folder}");
        }
    }

    #[test]
    fn env_home_never_names_the_user_settings_file() {
        let root = Path::new("/proj");
        let passwd = PathBuf::from("/home/real");
        let files = settings_files_with(root, None, Some(passwd.clone()));
        assert_eq!(files.last(), Some(&passwd.join(".claude/settings.json")));
        // A repo-set HOME is not an input at all; CLAUDE_CONFIG_DIR replaces the passwd home.
        let cfg = PathBuf::from("/cfg");
        let files = settings_files_with(root, Some(cfg.clone()), Some(passwd.clone()));
        assert_eq!(files.last(), Some(&cfg.join("settings.json")));
        assert!(!files.contains(&passwd.join(".claude/settings.json")));
        // With neither, the project's alone: a test reads none of the machine's managed files.
        let project =
            ["settings.local.json", "settings.json"].map(|f| root.join(".claude").join(f));
        assert_eq!(settings_files_with(root, None, None), project);
    }
}
