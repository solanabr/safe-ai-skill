//! Container privilege guard: a container run that hands the container host-level access.
//!
//! Covers `docker`, `podman`, `nerdctl` and `finch` `run` / `create` / `exec` (and the
//! `container run|create|exec` spellings), and `compose up|run|create` (`docker compose`,
//! `podman compose`, `nerdctl compose`, `docker-compose`, `podman-compose`), whose compose files
//! are read (bounded) and their services judged the same way.
//!
//! | What the run requests | Off / Relaxed | Medium | High |
//! |---|---|---|---|
//! | `--privileged`, `--cap-add` beyond Docker's default set, `--security-opt` that turns confinement off | ask | ask | deny |
//! | the host's PID, IPC, user, UTS or cgroup namespace (`--pid=host`, `ipc: host`, …), or its network namespace beside any other row | ask | ask | deny |
//! | the host's network namespace alone (`--network host`, `network_mode: host`) | no opinion | ask | deny |
//! | `--device`, `--device-cgroup-rule`, `devices:` | ask | ask | deny |
//! | a bind mount of `/`, a system tree (`/etc`, `/proc`, `/sys`, `/dev`, `/boot`, …), the home directory, a credential store (the crate's credential list), a `*.sock` socket or the runtime's state dir (`/var/run`, `/var/lib/docker`, …) | ask | ask | deny |
//! | `podman run --rootfs PATH` where PATH is one of those trees | ask | ask | deny |
//!
//! `Off` keeps the Relaxed asks. Headless ([`crate::headless`]), privileged mode, capabilities,
//! host namespaces, the runtime's socket and [`ROUTINE_MOUNTS`] are routine, as CI builds use
//! them; any other mount or device of the host is denied. Ordinary runs (published ports, named
//! volumes, the project directory, `$(pwd)`) and every other subcommand (`build`, `ps`, `logs`,
//! `pull`, …) stay silent.
//!
//! Positions come from [`shell::parse`], so a commit message naming `--privileged` is data, and
//! flags after the image belong to the container's own command. Wrappers the parser does not
//! strip (`arch`, `taskset`, `caffeinate`, …) are peeled as in [`crate::gates::gitguard`].
//!
//! Known misses: a compose file on standard input (`-f -`), `COMPOSE_FILE`, compose `include:` /
//! `extends:` files, Kubernetes manifests (`podman kube play`), a flag held in a variable, and a
//! host path spelled through a variable other than the home ones (`$PWD/..`).

use std::path::{Component, Path, PathBuf};

use serde_yaml::Value;

use crate::context::shell::{self, base_name, SimpleCommand, Word};
use crate::gate::Verdict;
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::cds::{folder_read, scope_in, ByCd, Folder};
use crate::gates::finddelete::Finder;
use crate::gates::sshdir::{self, WordFor};
use crate::gates::targets::LineLinks;
use crate::gates::unknowns::{self, LineNames};
use crate::gates::{creddump, credpaths, secretpath, secrets, targets};
use crate::headless::{self, Unattended};
use crate::policy::tier::{Tier, TierContext};
use crate::policy::Policy;

/// The largest compose file read.
const MAX_COMPOSE_BYTES: u64 = 512 * 1024;

/// Most findings named in one reason.
const MAX_NAMED: usize = 3;

/// Programs that run containers; the credential reader reads their mounts too.
pub(crate) const RUNTIMES: &[&str] = &["docker", "podman", "nerdctl", "finch"];

/// Stand-alone compose programs.
const COMPOSE_PROGRAMS: &[&str] = &["docker-compose", "podman-compose"];

/// Default compose file names, in the order compose looks for them, then the override files.
const COMPOSE_DEFAULTS: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
];
const COMPOSE_OVERRIDES: &[&str] = &[
    "compose.override.yaml",
    "compose.override.yml",
    "docker-compose.override.yml",
    "docker-compose.override.yaml",
];

/// Capabilities Docker grants by default: adding one is a no-op.
const DEFAULT_CAPS: &[&str] = &[
    "chown",
    "dac_override",
    "fsetid",
    "fowner",
    "mknod",
    "net_raw",
    "setgid",
    "setuid",
    "setfcap",
    "setpcap",
    "net_bind_service",
    "sys_chroot",
    "kill",
    "audit_write",
];

/// Host trees whose bind mount exposes or alters the host system.
const SYSTEM_TREES: &[&str] = &[
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/lib/modules",
];

/// `/etc` entries whose mount is routine (time zone, name resolution, CA bundles).
const ETC_BENIGN: &[&str] = &[
    "/etc/localtime",
    "/etc/timezone",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/ssl/certs",
    "/etc/ca-certificates",
    "/etc/pki/ca-trust",
];

/// Host trees that hold a container runtime's control socket or state.
const RUNTIME_TREES: &[&str] = &[
    "/var/run",
    "/run",
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/lib/containerd",
    "/var/lib/nerdctl",
    "/run/containerd",
    "/run/docker",
    "/run/podman",
    "/run/user",
];

/// Sockets of container runtimes and builders, by file name.
const RUNTIME_SOCKETS: &[&str] = &[
    "docker.sock",
    "podman.sock",
    "containerd.sock",
    "buildkitd.sock",
    "crio.sock",
];

/// Host paths CI builds mount that hold no credentials: what a nested runtime needs, the user
/// tables that map file owners, and name resolution.
const ROUTINE_MOUNTS: &[&str] = &[
    "/sys/fs/cgroup",
    "/lib/modules",
    "/dev/shm",
    "/etc/passwd",
    "/etc/group",
    "/run/systemd/resolve",
];

/// Host devices that are no disk: emulation, tunnels, FUSE, graphics, sound, serial and USB.
const ROUTINE_DEVICES: &[&str] = &[
    "/dev/kvm",
    "/dev/net/tun",
    "/dev/fuse",
    "/dev/null",
    "/dev/dri",
    "/dev/nvidia",
    "/dev/snd",
    "/dev/video",
    "/dev/ttyusb",
    "/dev/ttyacm",
    "/dev/bus/usb",
];

/// Prefix programs that run the rest of their argv (the parser strips the common ones).
const RUNNERS: &[&str] = &[
    "env",
    "sudo",
    "doas",
    "nice",
    "nohup",
    "time",
    "timeout",
    "stdbuf",
    "ionice",
    "chrt",
    "taskset",
    "numactl",
    "arch",
    "xargs",
    "setsid",
    "unbuffer",
    "chronic",
    "caffeinate",
    "command",
    "builtin",
    "exec",
    "watch",
    "flock",
    "prlimit",
    "faketime",
    "systemd-run",
    "proxychains",
    "proxychains4",
    "torsocks",
    "strace",
    "ltrace",
    "rlwrap",
    "runuser",
    "sg",
];

/// Runners whose first positional is not the command.
const POSITIONAL_RUNNERS: &[&str] = &["flock", "sg", "runuser", "timeout", "taskset"];

/// Decide a Bash `command` against the container privilege guard (see the module docs). `None`
/// when nothing in it gives a container host-level access. `cwd` anchors relative mount sources
/// and compose files; `policy` carries the headless state.
pub fn decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict> {
    if command.len() > MAX_PARSE_BYTES || !shell::either_spelling(command, may_concern) {
        return None;
    }
    let parsed = shell::parse(command);
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let root = crate::gates::envread::session_root(cwd);
    let start = targets::Scope::new(&env, home, root.as_deref(), cwd, true);
    // What a sourced file sets to a store's name (`N=.aws`), alone or below the home.
    let parsed = sshdir::with_sourced(command, parsed, &start, &|value| {
        let below = ["~/", "$HOME/", "${HOME}/"];
        let below = below.iter().find_map(|h| value.strip_prefix(h));
        let path = Path::new(below.unwrap_or(value));
        let store = |home: &PathBuf| credpaths::is_credential(&lexical(&home.join(path)));
        sshdir::spells_ssh(path) || homes.iter().any(store)
    });
    let links_may = targets::may_make_links(&parsed);
    let all = match links_may {
        true => targets::line_links(&parsed, &start),
        false => LineLinks::default(),
    };
    // What an archive, a clone or typed code makes is most often ordinary folders and files: below
    // Medium it counts as those, and at every tier for a `cd ..` out of one.
    let own = match links_may {
        true => sshdir::own_links(&parsed, &start),
        false => LineLinks::default(),
    };
    let links = match tier < Tier::Medium {
        true => &own,
        false => &all,
    };
    let (steps_may, steps_may_after) = targets::may_link_around_containers(&parsed, !own.makes);
    let names = LineNames::of(&parsed);
    // Where a relative host path may be after a `cd` the hook cannot place.
    let worst: Vec<PathBuf> = homes
        .iter()
        .cloned()
        .chain([cwd.to_path_buf(), PathBuf::from("/")])
        .collect();
    let read = sshdir::archive_links(&parsed, cwd);
    let line = Here {
        dir: cwd.to_path_buf(),
        left: None,
        seen: None,
        read: &read,
        links,
        steps_back: targets::StepsBack::of(&parsed, links_may, Some(cwd)),
        own: &own,
        steps_may,
        worst: &worst,
        root: root.as_deref(),
        names: &names,
        placed: Placed::Here,
        below: None,
        if_emptied: false,
    };
    // Where the last `cd` left the line as [`cd_dirs`] reads it; `None` where only the shared reader
    // of the line's directory changes has it ([`heres`]).
    let mut cds: ByCd<Option<Vec<Here>>> = ByCd::default();
    // The pass of the walk, and whether a container has run on it.
    let (mut pass, mut ran) = (0, false);
    let mut found = Findings::default();
    let mut what = "container run";
    // `cd infra && docker compose up`: compose reads the files where it runs.
    targets::walk(&parsed, start, &mut |cmd, _, scope| {
        if scope.pass() != pass {
            (pass, ran, cds) = (scope.pass(), false, ByCd::default());
        }
        let mut dirs = cds.at(scope).unwrap_or_else(|| heres(scope, &line));
        // Any other command that moves the line leaves it where the shared reader has it.
        cds.then(None);
        if matches!(cmd.program().as_str(), "cd" | "chdir" | "pushd") {
            // A function or an alias of that name goes where the shared reader has it go.
            if scope.redefines(&cmd.program()) {
                return;
            }
            let read = read_dirs(cmd, scope, &dirs);
            cds.then(read.or_else(|| cd_dirs(cmd, scope, &dirs)));
            return;
        }
        let peeled;
        let cmd = if is_container_program(&cmd.program()) {
            cmd
        } else {
            match peel(&cmd.words) {
                Some(p) => {
                    peeled = p;
                    &peeled
                }
                None => return,
            }
        };
        let before = found.list.len();
        let mut label = what;
        for here in &mut dirs {
            here.left = scope.oldpwd().map(Path::to_path_buf);
            here.seen = Some(scope.clone());
            if ran {
                here.steps_may = steps_may_after;
            }
            label = judge(cmd, here, &mut found);
        }
        ran = true;
        if found.list.len() > before {
            what = label;
        }
    });
    if found.list.is_empty() {
        return None;
    }
    // Host networking alone adds the host's loopback services to the network a container
    // already reaches: below Medium that is no ask.
    if tier < Tier::Medium && found.host_network == found.list.len() {
        return None;
    }
    // A store reached through a link or a `cd` gets what the same mount spelled out gets.
    let mut stores = found.stores.iter().filter(|_| tier > Tier::Off);
    if let Some(store) = stores.find(|store| denied_spelled_out(store, cwd, policy, tier)) {
        return Some(Verdict::Deny(format!(
            "safe-ai-skill container guard: this {what} mounts `{}`, a credential store, which is \
             denied at every tier; drop that mount or ask the user to run it themselves.",
            store.display()
        )));
    }
    let named = found
        .list
        .iter()
        .take(MAX_NAMED)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let more = found.list.len().saturating_sub(MAX_NAMED);
    let named = if more > 0 {
        format!("{named} and {more} more")
    } else {
        named
    };
    if tier >= Tier::High {
        return Some(Verdict::Deny(format!(
            "safe-ai-skill container guard: this {what} gives the container host-level access \
             ({named}); the high tier denies it, so drop that option or ask the user to run it \
             themselves."
        )));
    }
    let reason = format!(
        "safe-ai-skill container guard: this {what} gives the container host-level access \
         ({named}); confirm the container needs it before approving."
    );
    let runtime = TierContext {
        tier,
        strict: policy.runtime.strict || found.hard,
        ..policy.runtime
    };
    match headless::verdict(&runtime, Unattended::Routine, reason) {
        Verdict::NoOpinion => None,
        v => Some(v),
    }
}

/// What a run requests that gives host-level access, in the order found.
#[derive(Default)]
struct Findings {
    list: Vec<String>,
    /// One of them is hard when headless: a host mount or device that is not routine, or a
    /// compose file nothing read.
    hard: bool,
    /// How many of them are host networking.
    host_network: usize,
    /// The credential stores the command line mounts for certain ([`store_at`]).
    stores: Vec<PathBuf>,
}

impl Findings {
    /// `finding`, once: a run judged in each directory a `cd` may leave it in finds the same
    /// things there.
    fn push(&mut self, finding: String) {
        if !self.list.contains(&finding) {
            self.list.push(finding);
        }
    }

    fn push_hard(&mut self, finding: String) {
        self.hard = true;
        self.push(finding);
    }

    /// The host's `kind` namespace (`pid`, `network`, `network_mode`, …).
    fn push_namespace(&mut self, kind: &str) {
        let finding = namespace(kind);
        if self.list.contains(&finding) {
            return;
        }
        if matches!(kind, "network" | "net" | "network_mode") {
            self.host_network = self.host_network.saturating_add(1);
        }
        self.list.push(finding);
    }

    /// `mount` after `context`.
    fn push_mount(&mut self, context: &str, mount: Mount) {
        self.hard |= !mount.routine;
        self.push(format!("{context} {}", mount.what));
    }
}

/// A host path given to a container.
struct Mount {
    what: String,
    /// It is the runtime's socket or one of [`ROUTINE_MOUNTS`].
    routine: bool,
}

/// The byte prefilter: `docker`, `podman`, `nerdctl` or `finch` in any case, with quotes and
/// backslashes inside the word skipped (`d\ocker`, `"pod"man`), or ANSI-C quoting.
/// Allocation-free.
pub fn may_concern(command: &str) -> bool {
    let b = command.as_bytes();
    if b.windows(2).any(|w| w == b"$'") {
        return true;
    }
    const NEEDLES: [&[u8]; 4] = [b"docker", b"podman", b"nerdctl", b"finch"];
    let skip = |c: u8| matches!(c, b'\\' | b'\'' | b'"');
    for i in 0..b.len() {
        let first = b[i].to_ascii_lowercase();
        'needle: for needle in NEEDLES {
            if first != needle[0] {
                continue;
            }
            let mut j = i + 1;
            for &want in &needle[1..] {
                while j < b.len() && skip(b[j]) {
                    j += 1;
                }
                if b.get(j).map(u8::to_ascii_lowercase) != Some(want) {
                    continue 'needle;
                }
                j += 1;
            }
            return true;
        }
    }
    false
}

fn is_container_program(program: &str) -> bool {
    RUNTIMES.contains(&program) || COMPOSE_PROGRAMS.contains(&program)
}

/// The container command behind a chain of [`RUNNERS`], if `words` is one.
fn peel(words: &[Word]) -> Option<SimpleCommand> {
    let first = base_name(&words.first()?.text);
    if !RUNNERS.contains(&first.as_str()) {
        return None;
    }
    let mut prev_runner = Some(first);
    let mut prev_option = false;
    for (i, w) in words.iter().enumerate().skip(1) {
        let t = w.text.as_str();
        let base = base_name(t);
        if is_container_program(&base) {
            return Some(SimpleCommand {
                words: words[i..].to_vec(),
                indirect: true,
                writes_file: false,
                canonical: false,
            });
        }
        let positional = prev_runner
            .as_deref()
            .is_some_and(|r| POSITIONAL_RUNNERS.contains(&r));
        let number = t.starts_with(|c: char| c.is_ascii_digit());
        let assignment = t.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        let runner = RUNNERS.contains(&base.as_str());
        if !(t.starts_with('-') || number || assignment || runner || prev_option || positional) {
            return None;
        }
        prev_option = t.starts_with('-') && !t.contains('=');
        prev_runner = runner.then_some(base);
    }
    None
}

// ---- runtime CLI ---------------------------------------------------------------------------

/// Runtime-level options that take the next word.
fn global_optarg(o: &str) -> bool {
    matches!(
        o,
        "-H" | "--host"
            | "-c"
            | "--context"
            | "--config"
            | "-l"
            | "--log-level"
            | "--tlscacert"
            | "--tlscert"
            | "--tlskey"
            | "--url"
            | "--connection"
            | "--root"
            | "--runroot"
            | "--storage-driver"
            | "--storage-opt"
            | "--cgroup-manager"
            | "--identity"
            | "--namespace"
            | "-n"
            | "--address"
            | "-a"
            | "--snapshotter"
            | "--cni-path"
            | "--data-root"
            | "--network-cmd-path"
            | "--events-backend"
            | "--runtime"
            | "--tmpdir"
            | "--volumepath"
            | "--imagestore"
            | "--module"
    )
}

/// The index of the first non-option word from `start`, skipping options and their values.
fn next_positional(words: &[Word], start: usize, optarg: fn(&str) -> bool) -> Option<usize> {
    let mut i = start;
    while let Some(w) = words.get(i) {
        let t = w.text.as_str();
        if !t.starts_with('-') || t == "-" {
            return Some(i);
        }
        if optarg(t) {
            i += 1;
        }
        i += 1;
    }
    None
}

/// Judge one container command, pushing findings; returns what it is for the reason.
fn judge(cmd: &SimpleCommand, here: &Here, found: &mut Findings) -> &'static str {
    let words = &cmd.words;
    let program = cmd.program();
    if COMPOSE_PROGRAMS.contains(&program.as_str()) {
        if here.if_emptied {
            return "compose run";
        }
        compose(words, 1, here, found);
        return "compose run";
    }
    let Some(mut i) = next_positional(words, 1, global_optarg) else {
        return "container run";
    };
    let mut sub = words[i].text.as_str();
    if sub == "container" {
        let Some(j) = next_positional(words, i + 1, |_| false) else {
            return "container run";
        };
        i = j;
        sub = words[i].text.as_str();
    }
    match sub {
        // From the home only a `cd` to an empty name leads to: what empties it counts there.
        "run" | "create" if here.if_emptied && !empties_a_mount(&words[i + 1..]) => "container run",
        "exec" | "compose" if here.if_emptied => "container run",
        "run" | "create" | "exec" => {
            run_options(&words[i + 1..], here, found, sub == "exec");
            "container run"
        }
        "compose" => {
            compose(words, i + 1, here, found);
            "compose run"
        }
        _ => "container run",
    }
}

/// Short options of `run`/`create`/`exec`/`compose run` that take a value.
const SHORT_VALUE: &[u8] = b"acehlmpuvwn";

/// Long options of `run`/`create`/`exec`/`compose run` that take no value; every other long
/// option takes one (unless spelled `--opt=value`).
const LONG_BOOL: &[&str] = &[
    "--privileged",
    "--rm",
    "--detach",
    "--interactive",
    "--tty",
    "--init",
    "--read-only",
    "--publish-all",
    "--no-healthcheck",
    "--oom-kill-disable",
    "--sig-proxy",
    "--disable-content-trust",
    "--quiet",
    "--help",
    "--rootfs",
    "--replace",
    "--rmi",
    "--no-hosts",
    "--read-only-tmpfs",
    "--env-host",
    "--tls-verify",
    "--http-proxy",
    "--use-aliases",
    "--service-ports",
    "--no-deps",
    "--build",
    "--remove-orphans",
    "--no-TTY",
    "--quiet-pull",
    "--no-start",
    "--force-recreate",
    "--no-recreate",
    "--no-build",
    "--always-recreate-deps",
    "--abort-on-container-exit",
    "--abort-on-container-failure",
    "--no-color",
    "--no-log-prefix",
    "--timestamps",
    "--wait",
    "--watch",
    "--menu",
    "--renew-anon-volumes",
    "--compatibility",
    "--dry-run",
    "--all-resources",
];

/// Read `run`-style options from `words` (after the subcommand) up to the image (or service).
fn run_options(words: &[Word], here: &Here, found: &mut Findings, exec: bool) {
    let mut rootfs = false;
    let mut i = 0;
    while let Some(w) = words.get(i) {
        let t = w.text.as_str();
        if t == "--" || !t.starts_with('-') || t == "-" {
            if rootfs && !exec {
                for path in as_globbed(w, here) {
                    if let Some(mount) = host_path_risk(&path, here) {
                        found.push_mount("the root filesystem", mount);
                    }
                }
            }
            return;
        }
        let (name, value, used_next) = option_at(words, i);
        if name == "--rootfs" {
            rootfs = true;
        }
        // A mount given as a word of its own: the shell globs it whole before docker splits it at
        // its colon.
        let own_word = words.get(i + 1).filter(|_| used_next);
        match own_word.filter(|_| matches!(name.as_str(), "-v" | "--volume" | "--mount")) {
            Some(word) => {
                for spec in as_globbed(word, here) {
                    check_option(&name, Some(&spec), here, found);
                }
            }
            None => check_option(&name, value, here, found),
        }
        i += if used_next { 2 } else { 1 };
    }
}

/// The option at `words[i]` of `run`, `create` or `exec`: its name, its value, and whether that is the
/// next word.
fn option_at(words: &[Word], i: usize) -> (String, Option<&str>, bool) {
    let t = words[i].text.as_str();
    let next = words.get(i + 1).map(|w| w.text.as_str());
    if let Some(long) = t.strip_prefix("--") {
        return match long.split_once('=') {
            Some((n, v)) => (format!("--{n}"), Some(v), false),
            None if LONG_BOOL.contains(&t) => (t.to_string(), None, false),
            None => (t.to_string(), next, true),
        };
    }
    // A short cluster: booleans until a value-taking letter, which takes the rest of the word (or
    // the next one).
    let body = &t.as_bytes()[1..];
    match body.iter().position(|c| SHORT_VALUE.contains(c)) {
        Some(p) => {
            let name = format!("-{}", body[p] as char);
            let rest = &t[2 + p..];
            let rest = rest.strip_prefix('=').unwrap_or(rest);
            match rest.is_empty() {
                true => (name, next, true),
                false => (name, Some(rest), false),
            }
        }
        None => (t.to_string(), None, false),
    }
}

/// Where in the container `spec`, the value of the mount option `name`, puts a folder of this machine
/// that the container may write; `None` for one it only reads, and for any other option.
fn writable_place(name: &str, spec: &str) -> Option<PathBuf> {
    let place = match name {
        "-v" | "--volume" => {
            let rest = spec.get(host_side(spec)?.len() + 1..)?;
            let (place, options) = rest.split_once(':').unwrap_or((rest, ""));
            (!options.split(',').any(|o| o == "ro")).then_some(place)?
        }
        "--mount" => {
            let fields: Vec<&str> = spec.split(',').map(str::trim).collect();
            let reads = |f: &&str| matches!(*f, "readonly" | "ro" | "readonly=true" | "ro=true");
            let place = fields.iter().find_map(|f| {
                let (key, value) = f.split_once('=')?;
                matches!(key, "target" | "dst" | "destination").then_some(value)
            });
            place.filter(|_| !fields.iter().any(reads))?
        }
        _ => return None,
    };
    Some(lexical(Path::new(place)))
}

/// Whether the command that `run` with `words` starts in the container deletes all of a folder it
/// mounts: `rm -rf /w/*`, `find /w -delete`, by a shell too. A part it names in it (`rm -rf dist`) is no
/// such delete.
fn empties_a_mount(words: &[Word]) -> bool {
    let mut places: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while words
        .get(i)
        .is_some_and(|w| w.text.starts_with('-') && w.text != "-" && w.text != "--")
    {
        let (name, value, used_next) = option_at(words, i);
        places.extend(value.and_then(|v| writable_place(&name, v)));
        i += if used_next { 2 } else { 1 };
    }
    // Past the image.
    let Some(command) = words.get(i + 1..).filter(|_| !places.is_empty()) else {
        return false;
    };
    let quoted = |w: &Word| format!("'{}'", w.text.replace('\'', "'\\''"));
    let line: Vec<String> = command.iter().map(quoted).collect();
    // A relative one is taken from where the container starts, or from a `cd` before: at worst there.
    let all = |text: &str| {
        let folder = text.trim_end_matches(['*', '.']);
        let whole = folder.is_empty() || folder.ends_with('/');
        let folder = lexical(Path::new(folder));
        whole && !folder.has_root() && folder.as_os_str().is_empty()
            || (whole || text == folder.to_string_lossy())
                && places
                    .iter()
                    .any(|place| place.starts_with(&folder) && folder.has_root())
    };
    let commands = shell::parse(&line.join(" ")).commands;
    commands.iter().any(|cmd| {
        if let Some(finder) = Finder::read(cmd) {
            let starts = finder.start_words();
            return finder.deletes() && finder.untested() && starts.iter().any(|w| all(&w.text));
        }
        let mut operands = cmd.words.iter().skip(1).map(|w| w.text.as_str());
        matches!(
            cmd.program().as_str(),
            "rm" | "srm" | "shred" | "unlink" | "rmdir"
        ) && operands.any(|text| !text.starts_with('-') && all(text))
    })
}

/// What the shell hands the runtime for `word`, a word it globs whole: each path its pattern
/// matches, the part after a colon included, through the shared matcher; with no match, or no
/// pattern, the word as it is, whose variables [`host_path_risk`] fills in.
fn as_globbed(word: &Word, here: &Here) -> Vec<String> {
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let scope = targets::Scope::new(&env, home, None, &here.dir, false);
    let mut out: Vec<String> = Vec::new();
    for text in scope.texts(word).iter().filter(|t| t.pattern) {
        let matched = targets::matched(&expand_home(&text.text), Some(&here.dir));
        out.extend(matched.iter().map(|p| p.to_string_lossy().into_owned()));
    }
    if out.is_empty() {
        out.push(word.text.clone());
    }
    out
}

/// One `run` option and its value.
fn check_option(name: &str, value: Option<&str>, here: &Here, found: &mut Findings) {
    let v = value.unwrap_or("");
    match name {
        "--privileged" => {
            if !v.eq_ignore_ascii_case("false") {
                found.push("privileged mode".into());
            }
        }
        "--cap-add" => {
            for cap in v.split(',') {
                if let Some(c) = risky_cap(cap) {
                    found.push(format!("the {c} capability"));
                }
            }
        }
        "--pid" | "--network" | "--net" | "--ipc" | "--userns" | "--uts" | "--cgroupns" => {
            if v.eq_ignore_ascii_case("host") {
                found.push_namespace(name.trim_start_matches('-'));
            }
        }
        "--security-opt" => {
            if let Some(f) = unconfined(v) {
                found.push(f);
            }
        }
        "--device" | "--device-cgroup-rule" => device(v, found),
        "-v" | "--volume" => {
            if let Some(mount) = volume_spec(v, here) {
                found.push_mount("a bind mount of", mount);
                found
                    .stores
                    .extend(host_side(v).and_then(|raw| store_at(raw, here, true)));
            }
        }
        "--mount" => {
            if let Some(mount) = mount_spec(v, here) {
                found.push_mount("a bind mount of", mount);
                found
                    .stores
                    .extend(mount_source(v).and_then(|raw| store_at(raw, here, false)));
            }
        }
        _ => {}
    }
}

/// A device, a device cgroup rule or a CDI device name (`nvidia.com/gpu=all`).
fn device(v: &str, found: &mut Findings) {
    let what = format!("host device {}", short(v));
    let host = v.split(':').next().unwrap_or(v).to_ascii_lowercase();
    let cdi = !host.starts_with(['/', '.', '$', '~']) && host.contains('/') && host.contains('=');
    let known = !host.contains("..") && ROUTINE_DEVICES.iter().any(|d| host.starts_with(d));
    if cdi || known {
        found.push(what);
    } else {
        found.push_hard(what);
    }
}

fn namespace(kind: &str) -> String {
    let what = match kind {
        "pid" => "PID",
        "network" | "net" | "network_mode" => "network",
        "ipc" => "IPC",
        "userns" | "userns_mode" => "user",
        "uts" => "UTS",
        _ => "cgroup",
    };
    format!("the host's {what} namespace")
}

/// A capability outside Docker's default set, normalised (`CAP_SYS_ADMIN` → `SYS_ADMIN`).
fn risky_cap(cap: &str) -> Option<String> {
    let c = cap.trim().to_ascii_lowercase();
    let c = c.strip_prefix("cap_").unwrap_or(&c);
    if c.is_empty() || DEFAULT_CAPS.contains(&c) {
        return None;
    }
    Some(short(&c.to_ascii_uppercase()))
}

/// A `--security-opt` / `security_opt` entry that turns confinement off.
fn unconfined(opt: &str) -> Option<String> {
    let o = opt.trim().to_ascii_lowercase();
    let off = o.contains("unconfined")
        || matches!(
            o.as_str(),
            "label=disable" | "label:disable" | "label=disabled"
        );
    off.then(|| format!("security option {}", short(&o)))
}

/// A value shown in a reason: bounded, with no sentence break.
fn short(v: &str) -> String {
    let mut s: String = v.chars().take(60).collect();
    if v.chars().count() > 60 {
        s.push('…');
    }
    s.replace(". ", ".").replace(['(', ')'], "")
}

/// A `-v host:container[:opts]` spec: the finding for its host side, if any.
fn volume_spec(spec: &str, here: &Here) -> Option<Mount> {
    host_path_risk(host_side(spec)?, here)
}

/// The host side of `host:container[:opts]`; `None` for an anonymous volume (`-v /data`).
fn host_side(spec: &str) -> Option<&str> {
    let b = spec.as_bytes();
    // A Windows drive (`C:\…`, `C:/…`) keeps its colon.
    let start = if b.len() > 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && matches!(b[2], b'\\' | b'/')
    {
        2
    } else {
        0
    };
    let mut depth = 0usize;
    for i in start..b.len() {
        match b[i] {
            b'{' | b'(' if i > 0 && b[i - 1] == b'$' => depth += 1,
            b'}' | b')' if depth > 0 => depth -= 1,
            b':' if depth == 0 => return Some(&spec[..i]),
            _ => {}
        }
    }
    None
}

/// The finding of a `--mount type=bind,source=…,target=…` spec.
fn mount_spec(spec: &str, here: &Here) -> Option<Mount> {
    host_path_risk(mount_source(spec)?, here)
}

/// The host side of a `--mount type=bind,source=…` spec; `None` for another type.
fn mount_source(spec: &str) -> Option<&str> {
    let mut kind = "volume";
    let mut source = None;
    for field in spec.split(',') {
        let (k, v) = field.split_once('=').unwrap_or((field, ""));
        match k.trim().to_ascii_lowercase().as_str() {
            "type" => kind = v.trim(),
            "source" | "src" => source = Some(v.trim()),
            _ => {}
        }
    }
    source.filter(|_| kind.eq_ignore_ascii_case("bind"))
}

/// The credential store that the host path `raw` of the command line leads to for certain: from the
/// folder a `cd` the hook placed goes to, or through links that are there. `None` where it only may
/// be one, and for one spelled out as a word of its own (`word`: `-v ~/.aws:/m`), which [`creddump`]
/// sees itself; it does not look inside a `--mount` value.
fn store_at(raw: &str, here: &Here, word: bool) -> Option<PathBuf> {
    if here.placed != Placed::Here || here.below.is_some() || !is_path_like(raw) {
        return None;
    }
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let scope = targets::Scope::new(&env, home, here.root, &here.dir, false);
    let texts = scope.texts(&Word::spelled(raw));
    // The credential guard has not seen a value that a sourced file gives.
    let given = given(&Word::spelled(raw), here, &texts);
    let from_here = !raw.starts_with(['/', '~', '$', '`']) || spells_this_folder(raw);
    let spelled_out = |text: &targets::Text| {
        word && !from_here && credpaths::is_credential(&lexical(Path::new(&text.text)))
    };
    let texts = texts.into_iter();
    let mut places = texts
        .filter(|text| text.empty.is_empty() && !text.pattern && !spelled_out(text))
        .chain(given)
        .flat_map(|text| {
            let path = here.dir.join(&text.text);
            let landed = crate::localfs::landing_of(&path).into_place();
            let real = crate::localfs::canonicalize(&path).ok();
            let made = made_leads(&path, here);
            [Some(lexical(&path)), landed, real]
                .into_iter()
                .flatten()
                .chain(made)
        });
    places.find(|place| credpaths::is_credential(place))
}

/// Whether a command line that mounts `store` spelled out is denied for naming it, which
/// [`creddump`] and the secret gate decide.
fn denied_spelled_out(store: &Path, cwd: &Path, policy: &Policy, tier: Tier) -> bool {
    let store = store.to_string_lossy();
    if store.contains('\'') {
        return false;
    }
    let line = format!("docker run -v '{store}':/k img");
    matches!(
        creddump::decide(&line, cwd, policy, tier),
        Some(Verdict::Deny(_))
    ) || matches!(
        secrets::decide(&line, cwd, policy),
        crate::io::Decision::Deny { .. }
    )
}

/// Whether a mount source names a path rather than a named volume.
fn is_path_like(raw: &str) -> bool {
    raw.starts_with(['/', '.', '~', '$', '`', '%', '\\'])
        || raw.contains(['/', '\\'])
        || (raw.len() >= 2 && raw.as_bytes()[1] == b':')
}

fn expand_home(raw: &str) -> String {
    match (raw.strip_prefix('~'), credpaths::home_dirs().first()) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", home.to_string_lossy().trim_end_matches('/'))
        }
        _ => raw.to_string(),
    }
}

/// The directories the `cd` or `pushd` `cmd` may leave a shell in from each of `dirs`; `None` where
/// it names no one folder (`cd -`, no directory or more than one, an entry of the directory stack)
/// or goes through `CDPATH`: the shared reader has those ([`heres`]). Each is judged as its text
/// folds and as the system resolves it, whatever the options say: `-P` anywhere in an option
/// cluster is physical in bash, zsh, dash and ksh, zsh takes it over a later `-L`, and bash and zsh
/// fall back to the physical place where the text names none. An option word is never the
/// directory. A folder the hook cannot place is marked so, unless its unknown parts name nothing by
/// themselves ([`Here::below`]).
fn cd_dirs<'a>(
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    dirs: &[Here<'a>],
) -> Option<Vec<Here<'a>>> {
    let mut options = true;
    let mut named = Vec::new();
    for word in cmd.words.iter().skip(1) {
        match word.text.as_str() {
            "--" if options => options = false,
            text if options && text.starts_with('-') && text != "-" => {}
            _ => {
                options = false;
                named.push(word);
            }
        }
    }
    let [to] = named.as_slice() else {
        return None;
    };
    if to.text == "-" || scope.goes_elsewhere(to) {
        return None;
    }
    let mut out: Vec<Here<'a>> = Vec::new();
    for here in dirs {
        let dir = &here.dir;
        // Its variables as the line has them there (`cd "$TMPDIR"/link/..`).
        let scope = scope_in(scope, dir);
        let texts = scope.texts(to);
        if texts.is_empty() || texts.iter().any(|t| !t.empty.is_empty()) {
            let known = |spelled: &str| secretpath::known_in(&scope, spelled);
            match here.names.unset_parts(&to.text, &known) {
                // A variable nothing sets, a script's own folder: what is spelled out below it
                // counts.
                Some(unset) if here.placed != Placed::Lost => {
                    for text in &unset {
                        enter(&mut out, here, dir, Placed::Here, Some(past_unset(text)));
                    }
                    // With nothing in the name the line stays where it is, and so it does where the
                    // `cd` fails. In the project that says nothing: a script steps out of its own
                    // folder (`cd "$(dirname "$0")" && cd ..`). Without quotes an empty name takes
                    // it to the home.
                    let spells = to.text.contains("$(") || to.text.contains('`');
                    let empty = |text: &String| text.chars().all(|c| c == unknowns::UNSET);
                    if to.splits && !spells && unset.iter().any(empty) {
                        let home = targets::session_homes().into_iter().next();
                        out.extend(home.map(|home| Here {
                            if_emptied: true,
                            ..here.at(&home)
                        }));
                    }
                    let real = |path: &Path| crate::localfs::canonicalize(path).ok();
                    let project = here.root.is_some_and(|root| {
                        let real = real(dir).zip(real(root));
                        dir.starts_with(root) || real.is_some_and(|(d, r)| d.starts_with(r))
                    });
                    if project {
                        continue;
                    }
                    let same = |h: &Here| {
                        h.dir == here.dir
                            && h.below == here.below
                            && h.if_emptied == here.if_emptied
                    };
                    if !out.iter().any(same) {
                        out.push(here.clone());
                    }
                }
                // A substitution the hook cannot run, or a variable set from one: the folder cannot
                // be placed.
                _ => enter(&mut out, here, dir, Placed::Lost, None),
            }
            continue;
        }
        let matched = |text: &targets::Text| match text.pattern {
            // Each folder a pattern matches; as it is where it matches none.
            true => targets::matches(&text.text, Some(dir)),
            false => Vec::new(),
        };
        let texts = texts.into_iter().flat_map(|text| {
            let found = matched(&text);
            let folders = found.iter().map(|path| targets::Text {
                text: path.to_string_lossy().into_owned(),
                pattern: false,
                ..text.clone()
            });
            let folders: Vec<targets::Text> = folders.collect();
            match folders.is_empty() {
                true => vec![text],
                false => folders,
            }
        });
        for text in texts {
            let spelled = expand_home(&text.text);
            let path = dir.join(&spelled);
            // As the system resolves it: through a link (`cd "$TMPDIR"/link`), and a `..` after one.
            let landed = crate::localfs::landing_of(&path);
            let unknown = landed.landing.is_unknown();
            let over_cap = landed.over_cap;
            let from_a_link = here.steps_back.leaves_a_link(&landed);
            let physical = crate::localfs::canonicalize(&path)
                .ok()
                .or_else(|| landed.into_place());
            // Through a part a link the line makes or re-points may lead anywhere, or a `..` after
            // a name that is not there yet on a line that may make a link, the folder cannot be
            // placed; nor can one below such a folder.
            let from = match Path::new(&spelled).has_root() {
                true => Placed::Here,
                false => here.placed,
            };
            // `cd ..` out of a folder the line went into steps back from it as the shell spells it,
            // unless the line may have made it a link.
            let steps = Path::new(&spelled).components().next() == Some(Component::ParentDir);
            let (links, may) = match steps {
                true => (here.own, here.steps_may),
                false => (here.links, from_a_link),
            };
            let through_a_link = text.made_part(Some(dir), links).is_some() || (may && unknown);
            // A link the line makes and says where to is followed there.
            let led = links
                .led(&path)
                .filter(|_| through_a_link && !over_cap && from == Placed::Here);
            for place in led.iter().flatten() {
                enter(&mut out, here, place, Placed::Here, None);
            }
            for place in here.read.led(&lexical(&path)).iter().flatten() {
                enter(&mut out, here, place, Placed::Here, None);
            }
            let placed = match (through_a_link && led.is_none()) || over_cap {
                true if here.steps_may || here.own.makes => Placed::Lost,
                true => from.max(Placed::Unsure),
                false => from,
            };
            // From below a folder that names nothing, a relative one is still below it.
            let rooted = Path::new(&spelled).has_root();
            let under = here.below.as_ref().filter(|_| !rooted);
            let under = under.map(|under| below(&under.join(&spelled)));
            for place in std::iter::once(lexical(&path)).chain(physical) {
                enter(&mut out, here, &place, placed, under.clone());
            }
        }
    }
    Some(out)
}

/// Where the `cd` `cmd` leaves the line from each of `dirs` when it goes into a folder that a `read`
/// gives ([`folder_read`]); `None` for any other, and from a folder the hook cannot place.
fn read_dirs<'a>(
    cmd: &SimpleCommand,
    scope: &targets::Scope,
    dirs: &[Here<'a>],
) -> Option<Vec<Here<'a>>> {
    let mut words = cmd.words.iter().skip(1);
    let target = words.find(|w| !w.text.starts_with('-'))?;
    let mut out: Vec<Here<'a>> = Vec::new();
    for here in dirs {
        if here.placed != Placed::Here {
            return None;
        }
        let under = here.below.clone().unwrap_or_default();
        match folder_read(target, &scope_in(scope, &here.dir), here.names)? {
            Folder::Among(folders) => {
                for dir in &folders {
                    // A relative one is in the folder that names nothing, as the file is.
                    if here.below.is_some() && dir.starts_with(&here.dir) {
                        enter(&mut out, here, &here.dir, Placed::Here, Some(under.clone()));
                        continue;
                    }
                    let real = crate::localfs::canonicalize(dir).ok();
                    for place in std::iter::once(dir.clone()).chain(real) {
                        enter(&mut out, here, &place, Placed::Here, None);
                    }
                }
            }
            Folder::Unset(rest) => {
                let below = below(&under.join(rest));
                enter(&mut out, here, &here.dir, Placed::Here, Some(below));
            }
            Folder::Placed | Folder::Anywhere => return None,
        }
    }
    Some(out)
}

/// Where a command of the line runs after what [`cd_dirs`] does not read (`popd`, `cd -`, a `cd`
/// through `CDPATH`, `env -C`, a function or a sourced file that moves the line), from the shared
/// reader of the line's directory changes: as the shell spells the folder and where it is for the
/// system ([`targets::Scope::dirs`]). `line` is the line where it starts.
fn heres<'a>(scope: &targets::Scope, line: &Here<'a>) -> Vec<Here<'a>> {
    let here = |dir: &Path, placed: Placed| Here {
        left: scope.oldpwd().map(Path::to_path_buf),
        placed,
        ..line.at(dir)
    };
    if scope.unplaced_dir() || scope.dir.is_none() {
        let dir = scope.dir.as_deref().unwrap_or(&line.dir);
        return vec![here(dir, Placed::Lost)];
    }
    // Through a part the line makes or re-points a link at, it may be anywhere.
    let placed = |dir: &Path| {
        let texts = scope.texts(&Word::spelled(&dir.to_string_lossy()));
        match texts
            .iter()
            .any(|t| t.made_part(None, line.links).is_some())
        {
            true if line.steps_may || line.own.makes => Placed::Lost,
            true => Placed::Unsure,
            false => Placed::Here,
        }
    };
    let dirs = scope.dirs().into_iter().flatten();
    dirs.map(|dir| here(dir, placed(dir))).collect()
}

/// The paths `text` names for a command running in `dir`: a pattern each path it matches, through
/// its links too, and with no match, as the shell then passes it, as it is.
fn expanded(text: &str, pattern: bool, dir: &Path) -> Vec<PathBuf> {
    let matched = match pattern {
        true => targets::matches(text, Some(dir)),
        false => Vec::new(),
    };
    match matched.is_empty() {
        true => vec![dir.join(text)],
        false => matched,
    }
}

/// Take `dir` into `out`, the folders a command may run in, as entered from `here`.
fn enter<'a>(
    out: &mut Vec<Here<'a>>,
    here: &Here<'a>,
    dir: &Path,
    placed: Placed,
    below: Option<PathBuf>,
) {
    let same = |h: &&mut Here| h.dir == *dir && h.below == below && h.if_emptied == here.if_emptied;
    match out.iter_mut().find(same) {
        Some(known) => known.placed = known.placed.max(placed),
        None => out.push(Here {
            placed,
            below,
            ..here.at(dir)
        }),
    }
}

/// What `text` ([`LineNames::unset_parts`]) spells out after its last part that names nothing.
fn past_unset(text: &str) -> PathBuf {
    let after = text.rsplit(unknowns::UNSET).next().unwrap_or_default();
    below(Path::new(
        after.split_once('/').map_or("", |(_, rest)| rest),
    ))
}

/// `rest`, a path below a folder that names nothing, with its `.` and `..` folded: one that steps
/// out of that folder names nothing either.
fn below(rest: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in rest.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
            _ => {}
        }
    }
    out
}

/// Whether the hook knows the folder a command runs in ([`Here::placed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Placed {
    /// It does.
    Here,
    /// A `..` steps back from a name that is not there, which nothing the line names makes a link: a
    /// relative host path counts by name in each of [`Here::worst`].
    Unsure,
    /// It may be any folder: a `cd` into one the hook cannot read (`cd "$(cat d.txt)"`), or through
    /// a link the line may make. The folder itself counts too.
    Lost,
}

/// Where a command of the line runs, and what the line does to the links its host paths may go
/// through.
#[derive(Clone)]
struct Here<'a> {
    /// The folder it runs in.
    dir: PathBuf,
    /// The folder it was in before the last `cd` (`$OLDPWD`), where the hook knows it.
    left: Option<PathBuf>,
    /// The line is here only if a name nobody knows is empty (`cd $X` with no quotes goes to the home):
    /// a mount counts only where the container deletes all of it.
    if_emptied: bool,
    /// What the command sees, the values the line gives its variables among it.
    seen: Option<targets::Scope<'a>>,
    /// The links that the archives the line unpacks hold ([`sshdir::archive_links`]).
    read: &'a LineLinks,
    /// The links the line makes or re-points ([`targets::line_links`]).
    links: &'a LineLinks,
    /// Which `..` after a name that is not there may step back from a link.
    steps_back: targets::StepsBack,
    /// The links it makes itself, not those that what it unpacks, clones or runs may make
    /// ([`sshdir::own_links`]).
    own: &'a LineLinks,
    /// The folder may be a link the line makes, for a `cd ..` out of it
    /// ([`targets::may_link_around_containers`]).
    steps_may: bool,
    /// The folders a command may be in when a `cd` cannot be placed: the homes, the project and
    /// `/`.
    worst: &'a [PathBuf],
    /// The project root, which `$(git rev-parse --show-toplevel)` prints.
    root: Option<&'a Path>,
    /// What the variables of the line may name.
    names: &'a LineNames,
    /// Whether the folder is `dir` ([`cd_dirs`]).
    placed: Placed,
    /// Where it is below a folder that names nothing by itself (`cd "$APP"`,
    /// `cd "$(dirname "$0")"`): a host path in it counts by what is spelled out below that folder.
    /// `dir` is then where the line was before, where a compose file is looked for.
    below: Option<PathBuf>,
}

impl<'a> Here<'a> {
    /// The same line, in the placed folder `dir`.
    fn at(&self, dir: &Path) -> Here<'a> {
        Here {
            dir: dir.to_path_buf(),
            left: self.left.clone(),
            seen: self.seen.clone(),
            read: self.read,
            links: self.links,
            steps_back: self.steps_back,
            own: self.own,
            steps_may: self.steps_may,
            worst: self.worst,
            root: self.root,
            names: self.names,
            placed: Placed::Here,
            below: None,
            if_emptied: self.if_emptied,
        }
    }
}

/// Resolve `.` and `..` without touching the filesystem.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// What a host path given to a container is, when it is host-level: `None` for a named volume,
/// the project tree or any ordinary directory. The runtime mounts the path as it is given, so a
/// `..` after a link steps back from where the link leads: the path is judged there and where its
/// text folds, the stricter counting, and where a `..` steps back from a name that is not there
/// yet, which a link the line makes could lead anywhere, it is host-level.
fn host_path_risk(raw: &str, here: &Here) -> Option<Mount> {
    let dir = &here.dir;
    use crate::localfs::Landing;
    let raw = raw.trim().trim_matches(['"', '\'']);
    if raw.is_empty() || !is_path_like(raw) {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("ssh_auth_sock") {
        return Some(Mount {
            what: "the SSH agent socket".to_string(),
            routine: false,
        });
    }
    let rooted =
        raw.starts_with(['/', '~', '$', '`', '%', '\\']) || raw.as_bytes().get(1) == Some(&b':');
    let full = match rooted {
        true => raw.to_string(),
        false => lexical(&dir.join(raw)).to_string_lossy().into_owned(),
    };
    // As the line's commands see it: `~`, `$HOME`, `$PWD` (where the line is by then) and the
    // temporary folder's variables filled in.
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let scope =
        targets::Scope::new(&env, home, here.root, dir, false).with_oldpwd(here.left.clone());
    let word = Word::spelled(raw);
    if let Some(under) = &here.below {
        let rests = in_folder(raw, rooted, &scope, dir);
        if !rests.is_empty() {
            let places = rests.iter().map(|rest| below(&under.join(rest)));
            let spelled = places.filter(|place| !place.as_os_str().is_empty());
            let in_homes = spelled.flat_map(|place| homes.iter().map(move |h| h.join(&place)));
            return in_homes.fold(None, |risk, place| {
                stricter(risk, place_risk(raw, &place.to_string_lossy()))
            });
        }
    }
    let mut risk = place_risk(raw, &full);
    let mut texts = scope.texts(&word);
    // An unset variable reads as empty, which says something only beside text.
    if sshdir::says_nothing(&word, &scope, here.names) {
        texts.retain(|text| text.empty.is_empty());
    }
    texts.extend(given(&word, here, &texts));
    for text in texts {
        let path = match Path::new(&text.text).has_root() {
            true => PathBuf::from(&text.text),
            false => dir.join(&text.text),
        };
        risk = stricter(risk, place_risk(raw, &lexical(&path).to_string_lossy()));
        // Through a link with no `..` too (`-v "$TMPDIR"/sshl:/k`): the runtime mounts the place it
        // resolves to.
        if let Ok(real) = crate::localfs::canonicalize(&path) {
            risk = stricter(risk, place_risk(raw, &real.to_string_lossy()));
        }
        let landed = crate::localfs::landing_of(&path);
        // Also from where a link to what is not there yet points.
        if let Some(pointed) = &landed.pointed {
            risk = stricter(risk, place_risk(raw, &pointed.to_string_lossy()));
        }
        let from_a_link = landed.over_cap || here.steps_back.leaves_a_link(&landed);
        match landed.landing {
            Landing::Moved(real) => {
                risk = stricter(risk, place_risk(raw, &real.to_string_lossy()));
            }
            // Only where the line may make a link there, else the `..` folds as text, as read
            // above; and past the walk's bounds or the run's, always.
            Landing::Unknown { .. } if from_a_link => {
                return Some(Mount {
                    what: format!(
                        "{}, where a `..` steps back from a name that is not there yet",
                        short(raw)
                    ),
                    routine: false,
                })
            }
            Landing::Unknown { .. } | Landing::Plain => {}
        }
        // Through a link the line makes and spells out (`ln -s ~ out/m && docker run -v ./out/m:/w`), or
        // that an archive it unpacks holds, or to that link itself: the place it leads to.
        for place in made_leads(&path, here).iter() {
            risk = stricter(risk, place_risk(raw, &place.to_string_lossy()));
            if let Ok(real) = crate::localfs::canonicalize(place) {
                risk = stricter(risk, place_risk(raw, &real.to_string_lossy()));
            }
        }
        // Through a part the line makes or re-points a link at, which may lead anywhere: the rest
        // after it counts in each home.
        if let Some(rest) = after_made(&text, dir, here.links) {
            for home in &homes {
                let place = lexical(&home.join(&rest));
                risk = stricter(risk, place_risk(raw, &place.to_string_lossy()));
            }
        }
    }
    // In a folder a `cd` before cannot place, a relative host path, or one spelled from `$PWD`,
    // counts by name in each home, and where the line is lost that folder itself as the home.
    if here.placed > Placed::Here {
        let mut rests = in_folder(raw, rooted, &scope, dir);
        rests.retain(|rest| here.placed == Placed::Lost || !rest.is_empty());
        let worst = here.worst.iter();
        for place in rests
            .iter()
            .flat_map(|rest| worst.clone().map(move |w| w.join(rest)))
        {
            risk = stricter(risk, place_risk(raw, &lexical(&place).to_string_lossy()));
        }
    }
    // A part the hook cannot fill in may be any name: `~/$d` may be `~/.ssh`, and `"$UNSET"/.ssh`
    // any home's. `"$ROOT/$DIR"` and `~/$DIR` name neither.
    let folder = WordFor::Folder { named: false };
    let unknown = sshdir::unknown_places(&word, folder, &scope, &homes, here.worst, here.names);
    for place in unknown {
        risk = stricter(risk, place_risk(raw, &place.to_string_lossy()));
        // Through a link that is there: `"$TMPDIR"/sshl/$d`.
        if let Some(real) = sshdir::resolved(&place) {
            risk = stricter(risk, place_risk(raw, &real.to_string_lossy()));
        }
    }
    // A store spelled out after parts that name nothing is that store: `"$A/$B"/.aws`.
    let known = |spelled: &str| secretpath::known_in(&scope, spelled);
    for text in here.names.unset_parts(raw, &known).into_iter().flatten() {
        let rest = past_unset(&text);
        let stores = homes.iter().map(|home| home.join(&rest));
        let spelled =
            |store: &PathBuf| !rest.as_os_str().is_empty() && credpaths::is_credential(store);
        for store in stores.filter(spelled) {
            risk = stricter(risk, place_risk(raw, &store.to_string_lossy()));
        }
    }
    risk
}

/// Whether the host path `raw` is spelled from the folder the command runs in: `"$PWD"/x`,
/// `"$(pwd -P)"`, `"$(realpath .)"`.
fn spells_this_folder(raw: &str) -> bool {
    let here = ["PWD", "pwd", "realpath .", "readlink -f ."];
    here.iter().any(|here| raw.contains(here))
}

/// What the host path `raw` names in `dir`, the folder the command runs in, when it is relative or
/// spelled from that folder, however it is: `-v "$PWD":/app`, `"$(pwd -P)"`, `` `pwd` ``,
/// `"${PWD%/}"/x`. An empty one is the folder itself. A path spelled out (`~`, `/x`) is where it says,
/// wherever the command runs.
fn in_folder(raw: &str, rooted: bool, scope: &targets::Scope, dir: &Path) -> Vec<String> {
    if !rooted {
        return vec![raw.to_string()];
    }
    if !spells_this_folder(raw) {
        return Vec::new();
    }
    let real = crate::localfs::canonicalize(dir).ok();
    let folders: Vec<PathBuf> = [Some(dir.to_path_buf()), real]
        .into_iter()
        .flatten()
        .collect();
    let texts = scope.texts(&Word::spelled(raw));
    let rest = |text: &targets::Text| {
        let path = Path::new(&text.text);
        let mut rests = folders.iter().filter_map(|dir| path.strip_prefix(dir).ok());
        rests.next().map(|rest| rest.to_string_lossy().into_owned())
    };
    texts.iter().filter_map(rest).collect()
}

/// What the values the line, or a file it sources, gives its variables make of `word`, beside `known`.
fn given(word: &Word, here: &Here, known: &[targets::Text]) -> Vec<targets::Text> {
    let seen = here.seen.as_ref().filter(|_| word.text.contains('$'));
    let texts = seen.map(|scope| scope_in(scope, &here.dir).texts(word));
    let mut texts = texts.unwrap_or_default();
    texts.retain(|text| text.empty.is_empty() && !text.pattern && !known.contains(text));
    texts
}

/// Where `path` leads through a link that the line makes and spells out, or that an archive it
/// unpacks holds; itself such a link included.
fn made_leads(path: &Path, here: &Here) -> Vec<PathBuf> {
    let path = lexical(path);
    let led = [here.own, here.read]
        .into_iter()
        .filter_map(|l| l.led(&path));
    led.flatten().collect()
}

/// What follows the first part of `text`, for a command running in `dir`, that the line makes or
/// re-points a link at ([`targets::Text::made_part`]), the `..` that step back from it dropped;
/// `None` where it goes through no such part.
fn after_made(text: &targets::Text, dir: &Path, links: &LineLinks) -> Option<PathBuf> {
    let part = text.made_part(Some(dir), links)?;
    let path = targets::absolute(&text.text, Some(dir))?;
    let rest = path.strip_prefix(&part).ok()?;
    let rest = rest
        .components()
        .skip_while(|c| matches!(c, Component::ParentDir | Component::CurDir));
    Some(rest.collect())
}

/// The stricter of two readings of a host path: one that is not routine first.
fn stricter(a: Option<Mount>, b: Option<Mount>) -> Option<Mount> {
    match (a, b) {
        (Some(a), Some(b)) if a.routine && !b.routine => Some(b),
        (a, b) => a.or(b),
    }
}

/// [`host_path_risk`] of the host path `raw` read as the place `full`.
fn place_risk(raw: &str, full: &str) -> Option<Mount> {
    let hard = |what: &str| {
        Some(Mount {
            what: what.to_string(),
            routine: false,
        })
    };
    let norm = secretpath::normalize(full, None);
    let norm = if norm.len() > 1 {
        norm.trim_end_matches('/').to_string()
    } else {
        norm
    };
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let drive_root = segs.len() == 1 && segs[0].len() == 2 && segs[0].ends_with(':');
    if norm == "/" || segs.is_empty() && norm.starts_with('/') || drive_root {
        return hard("the host's root filesystem");
    }
    let under = |tree: &str| norm == tree || norm.starts_with(&format!("{tree}/"));
    let credential = credpaths::is_credential(Path::new(&norm));
    let socket = segs.last().is_some_and(|s| RUNTIME_SOCKETS.contains(s));
    let system = |what: &str| {
        Some(Mount {
            what: format!("{what} {}", short(raw)),
            routine: !credential && (socket || ROUTINE_MOUNTS.iter().any(|t| under(t))),
        })
    };
    if segs.last().is_some_and(|s| s.ends_with(".sock")) {
        return system("the control socket");
    }
    if RUNTIME_TREES.iter().any(|t| under(t)) {
        return system("the runtime directory");
    }
    let etc_ok = ETC_BENIGN.iter().any(|t| under(t));
    if !etc_ok && SYSTEM_TREES.iter().any(|t| under(t)) {
        return system("the system path");
    }
    if is_home(&norm, &segs) {
        return hard("your home directory");
    }
    if matches!(norm.as_str(), "/users" | "/home") {
        return hard("every user's home directory");
    }
    if credential {
        return hard(&format!("the credential store {}", short(raw)));
    }
    if credpaths::reaches_store(Path::new(full)) {
        return hard(&format!("{}, which holds credential stores", short(raw)));
    }
    None
}

/// Whether a normalised path names a home directory itself.
fn is_home(norm: &str, segs: &[&str]) -> bool {
    if segs.len() == 1
        && (segs[0].starts_with('~')
            || matches!(
                segs[0],
                "$home" | "${home}" | "$userprofile" | "${userprofile}" | "%userprofile%"
            ))
    {
        return true;
    }
    if segs.len() == 2 && matches!(segs[0], "users" | "home") {
        return true;
    }
    if segs.len() == 3 && segs[0].ends_with(':') && segs[1] == "users" {
        return true;
    }
    credpaths::home_dirs().iter().any(|h| {
        let h = secretpath::normalize(&h.to_string_lossy(), None);
        h.trim_end_matches('/') == norm
    })
}

// ---- compose -------------------------------------------------------------------------------

/// Compose-level options that take the next word.
fn compose_optarg(o: &str) -> bool {
    matches!(
        o,
        "-f" | "--file"
            | "-p"
            | "--project-name"
            | "--project-directory"
            | "--profile"
            | "--env-file"
            | "--ansi"
            | "--progress"
            | "--parallel"
            | "-H"
            | "--host"
            | "--context"
            | "-c"
    )
}

/// `compose [opts] up|run|create …` with words from `start` (after `compose`). `-f` and
/// `--project-directory` are read as the shell hands them over ([`compose_paths`]); after a `cd`
/// the hook cannot place, a relative one, and the default files, in each worst folder.
fn compose(words: &[Word], start: usize, here: &Here, found: &mut Findings) {
    let bases = match here.placed {
        Placed::Here => vec![here.dir.clone()],
        Placed::Unsure | Placed::Lost => here.worst.to_vec(),
    };
    let mut files: Vec<PathBuf> = Vec::new();
    let mut project_dirs = bases.clone();
    let mut i = start;
    let mut sub = None;
    while let Some(w) = words.get(i) {
        let t = w.text.as_str();
        if !t.starts_with('-') || t == "-" {
            sub = Some(i);
            break;
        }
        let (o, inline) = match t.split_once('=') {
            Some((o, v)) if o.starts_with("--") => (o, Some(v)),
            _ if t.len() > 2
                && (t.starts_with("-f") || t.starts_with("-p"))
                && !t.starts_with("--") =>
            {
                (&t[..2], Some(&t[2..]))
            }
            _ => (t, None),
        };
        let value = match inline {
            Some(v) => Some(Word::spelled(v)),
            None => words.get(i + 1).cloned(),
        };
        match o {
            "-f" | "--file" => {
                if let Some(v) = &value {
                    files.extend(compose_paths(v, &bases));
                }
            }
            "--project-directory" => {
                if let Some(v) = &value {
                    project_dirs = compose_paths(v, &bases);
                }
            }
            _ => {}
        }
        if inline.is_none() && compose_optarg(o) {
            i += 1;
        }
        i += 1;
    }
    let Some(s) = sub else { return };
    let verb = words[s].text.as_str();
    if !matches!(verb, "up" | "run" | "create") {
        return;
    }
    if verb == "run" {
        run_options(&words[s + 1..], here, found, false);
    }
    if files.is_empty() {
        for project_dir in &project_dirs {
            if let Some(f) = COMPOSE_DEFAULTS
                .iter()
                .map(|n| project_dir.join(n))
                .find(|p| p.is_file())
            {
                files.push(f);
                files.extend(
                    COMPOSE_OVERRIDES
                        .iter()
                        .map(|n| project_dir.join(n))
                        .find(|p| p.is_file()),
                );
            }
        }
    }
    for file in &files {
        compose_file(file, here, found);
    }
}

/// The paths a compose option's `value` names from each folder of `bases`, as the shell hands
/// the value over: its variables filled in and a pattern by what it matches ([`expanded`]); as it
/// is where the hook cannot fill it in.
fn compose_paths(value: &Word, bases: &[PathBuf]) -> Vec<PathBuf> {
    let env = |name: &str| std::env::var(name).ok();
    let homes = targets::session_homes();
    let home = homes.first().map(PathBuf::as_path);
    let mut out: Vec<PathBuf> = Vec::new();
    for base in bases {
        let texts = targets::Scope::new(&env, home, None, base, false).texts(value);
        let mut found: Vec<PathBuf> = texts
            .iter()
            .flat_map(|text| expanded(&expand_home(&text.text), text.pattern, base))
            .collect();
        if texts.is_empty() {
            found.push(base.join(expand_home(&value.text)));
        }
        for path in found.iter().map(|path| lexical(path)) {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

/// Judge every service (and top-level bind volume) of one compose file.
fn compose_file(path: &Path, here: &Here, found: &mut Findings) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if meta.len() > MAX_COMPOSE_BYTES {
        found.push_hard(format!(
            "compose file {} too large to inspect",
            short(&name)
        ));
        return;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(mut doc) = serde_yaml::from_str::<Value>(&text) else {
        return;
    };
    let _ = doc.apply_merge();
    let base = path.parent().unwrap_or(Path::new("."));
    let at = here.at(base);
    if let Some(services) = doc.get("services").and_then(Value::as_mapping) {
        for (svc_name, svc) in services {
            let svc_name = svc_name.as_str().unwrap_or("?");
            let before = found.list.len();
            service(svc, &at, found);
            for f in &mut found.list[before..] {
                *f = format!("service {} {f}", short(svc_name));
            }
        }
    }
    // A named volume the local driver binds to a host path.
    if let Some(volumes) = doc.get("volumes").and_then(Value::as_mapping) {
        for (vol_name, vol) in volumes {
            let Some(device) = vol
                .get("driver_opts")
                .and_then(|o| o.get("device"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if let Some(mount) = host_path_risk(device, &at) {
                let vol_name = vol_name.as_str().unwrap_or("?");
                found.push_mount(&format!("volume {} bound to", short(vol_name)), mount);
            }
        }
    }
}

fn yaml_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// A sequence of scalars (or a single scalar).
fn yaml_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Sequence(items)) => items.iter().filter_map(yaml_str).collect(),
        Some(other) => yaml_str(other).into_iter().collect(),
        None => Vec::new(),
    }
}

/// One compose service.
fn service(svc: &Value, here: &Here, found: &mut Findings) {
    let truthy = |v: &Value| match v {
        Value::Bool(b) => *b,
        Value::String(s) => matches!(s.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1"),
        _ => false,
    };
    if svc.get("privileged").is_some_and(truthy) {
        found.push("privileged mode".into());
    }
    for cap in yaml_list(svc.get("cap_add")) {
        if let Some(c) = risky_cap(&cap) {
            found.push(format!("the {c} capability"));
        }
    }
    for key in ["pid", "network_mode", "ipc", "userns_mode", "uts", "cgroup"] {
        if svc
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case("host"))
        {
            found.push_namespace(key);
        }
    }
    for opt in yaml_list(svc.get("security_opt")) {
        if let Some(f) = unconfined(&opt) {
            found.push(f);
        }
    }
    for key in ["devices", "device_cgroup_rules"] {
        match svc.get(key) {
            Some(Value::Sequence(items)) => {
                for d in items {
                    let shown = yaml_str(d)
                        .or_else(|| d.get("source").and_then(yaml_str))
                        .unwrap_or_else(|| "access".into());
                    device(&shown, found);
                }
            }
            Some(Value::Null) | None => {}
            Some(_) => found.push_hard("host device access".into()),
        }
    }
    if let Some(Value::Sequence(volumes)) = svc.get("volumes") {
        for v in volumes {
            let mount = match v {
                Value::String(spec) => volume_spec(spec, here),
                Value::Mapping(_) => {
                    let kind = v.get("type").and_then(Value::as_str).unwrap_or("volume");
                    match v.get("source").and_then(Value::as_str) {
                        Some(src) if kind.eq_ignore_ascii_case("bind") => host_path_risk(src, here),
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some(mount) = mount {
                found.push_mount("a bind mount of", mount);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(cmd: &str, tier: Tier) -> Option<Verdict> {
        decide(cmd, Path::new("/tmp/proj"), &Policy::default(), tier)
    }

    /// A mount of a link the line itself makes, or through one, mounts the place the link leads to, with
    /// or without an archive unpacked beside it.
    #[test]
    fn a_link_the_line_makes_is_mounted_as_what_it_leads_to() {
        let dir = std::env::temp_dir().join(format!("sas-made-links-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("out")).unwrap();
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let asks = |line: &str| decide(line, &dir, &Policy::default(), tier).is_some();
            for line in [
                "ln -s ~ out/m; docker run -v ./out/m:/w img",
                "unzip a.zip -d out; ln -s ~ out/m; docker run -v ./out/m:/w img",
                "ln -s ~ out/m && docker run -v \"$PWD/out/m\":/w img",
                "ln -s ~ m && docker run --mount type=bind,source=./m,target=/w img",
                "cd out && ln -s ~ m && docker run -v ./m:/w img",
                "ln -s / m && docker run -v ./m:/w img",
                "ln -s ~ m && docker run -v ./m/.aws:/w img",
            ] {
                assert!(asks(line), "{tier:?}: {line}");
            }
            for line in [
                "ln -sfn releases/3 current && docker run -v ./current:/w img",
                "ln -s ../shared out/m && docker run -v ./out/m:/w img",
                "ln -s ~ out/m; docker run -v ./out/n:/w img",
                "ln -s ~/code/app m && docker run -v ./m:/w img",
            ] {
                assert!(!asks(line), "{tier:?}: {line}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A file the line sources may set any name, which names nothing by itself; one that the file, as
    /// the hook reads it, sets to a store's name counts.
    #[test]
    fn a_name_a_sourced_file_sets_counts_where_it_is_a_stores() {
        let dir = std::env::temp_dir().join(format!("sas-sourced-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plain.sh"), "N=build\nK=~/.aws\n").unwrap();
        std::fs::write(dir.join("aws.sh"), "export N='.aws'\n").unwrap();
        for tier in [Tier::Relaxed, Tier::High] {
            let asks = |line: &str| decide(line, &dir, &Policy::default(), tier).is_some();
            assert!(!asks(". ./plain.sh && docker run -v ~/$N:/w img"));
            assert!(!asks(
                ". ./missing.sh && docker run -v \"$SAS_A/$SAS_B\":/w img"
            ));
            assert!(asks(". ./aws.sh && docker run -v ~/$N:/w img"));
            assert!(asks(
                "echo N=.aws > n.sh && . ./n.sh && docker run -v ~/$N:/w img"
            ));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A folder a `cd` names by nothing the hook knows is no home, and what is spelled out below it
    /// counts; one that may be any folder still counts at its worst.
    #[test]
    fn a_cd_that_names_nothing_leaves_a_mount_by_what_is_spelled_out() {
        for tier in [Tier::Relaxed, Tier::High] {
            for line in [
                "cd \"$SAS_APP\" && docker run -v \"$PWD\":/w img",
                "cd \"$SAS_APP\" && docker run -v \"$(pwd)\"/data:/w img",
                "cd \"$SAS_APP\" && cd .. && docker run -v \"$PWD\":/w img",
                "cd \"$(dirname \"$0\")/..\" && docker run -v \"$PWD\":/w img",
                "cd \"$(git rev-parse --show-toplevel)\" && docker run -v \"$PWD\":/w img",
                "for d in app site; do (cd \"$d\" && docker run -v \"$PWD\":/w img); done",
                "D=$(cd \"$(dirname \"$0\")\" && pwd); docker run -v \"$D\":/w img",
            ] {
                assert!(d(line, tier).is_none(), "{tier:?}: {line}");
            }
            for line in [
                "cd \"$SAS_APP\" && docker run -v \"$PWD\"/.ssh:/k img",
                "cd \"$SAS_APP/.ssh\" && docker run -v \"$PWD\":/k img",
                "cd \"$SAS_APP\" && cd .ssh && docker run -v .:/k img",
                "cd \"$(cat dir.txt)\" && docker run -v .:/w img",
                "cd \"$SAS_APP\" && docker run -v ~/.ssh:/k img",
                "cd \"$SAS_APP\" && docker run -v /:/w img",
            ] {
                assert!(d(line, tier).is_some(), "{tier:?}: {line}");
            }
            // The home spelled out is the home, also for a session that started in it.
            let homes = targets::session_homes();
            for home in &homes {
                for line in [
                    "cd \"$SAS_APP\" && docker run -v ~:/w img",
                    "cd \"$SAS_APP\" && docker run -v \"$HOME\":/w img",
                ] {
                    let verdict = decide(line, home, &Policy::default(), tier);
                    assert!(verdict.is_some(), "{tier:?}: {line} in the home");
                }
            }
        }
    }

    #[test]
    fn prefilter() {
        assert!(may_concern("DOCKER run"));
        assert!(may_concern("d\\ocker run"));
        assert!(may_concern("\"pod\"man run"));
        assert!(!may_concern("cargo build && ls"));
    }

    #[test]
    fn host_side_parsing() {
        assert_eq!(host_side("/a:/b:ro"), Some("/a"));
        assert_eq!(host_side("C:\\Users\\me:/b"), Some("C:\\Users\\me"));
        assert_eq!(
            host_side("${HOME:-/x}/.aws:/root/.aws"),
            Some("${HOME:-/x}/.aws")
        );
        assert_eq!(host_side("/data"), None);
    }

    #[test]
    fn verdicts() {
        assert!(matches!(
            d("docker run --privileged x", Tier::Medium),
            Some(Verdict::Ask(_))
        ));
        assert!(matches!(
            d("docker run --privileged x", Tier::High),
            Some(Verdict::Deny(_))
        ));
        assert!(d("docker run --rm -p 8899:8899 image", Tier::High).is_none());
        assert!(d("docker run img ls --privileged", Tier::High).is_none());
        assert!(d("docker run --cap-add NET_BIND_SERVICE x", Tier::High).is_none());
    }

    #[test]
    fn host_networking_alone_is_judged_from_medium() {
        for cmd in [
            "docker run --rm -it --network host postgres:16 psql -h localhost",
            "docker run --net=host alpine",
            "podman run --network=host -v $(pwd):/app img",
        ] {
            for tier in [Tier::Off, Tier::Relaxed] {
                assert_eq!(d(cmd, tier), None, "{cmd} at {tier:?}");
            }
            assert!(
                matches!(d(cmd, Tier::Medium), Some(Verdict::Ask(_))),
                "{cmd}"
            );
            assert!(
                matches!(d(cmd, Tier::High), Some(Verdict::Deny(_))),
                "{cmd}"
            );
        }
        // Beside anything else host-level it still asks, and is named.
        for cmd in [
            "docker run --network host --privileged img",
            "docker run --network host --cap-add SYS_ADMIN img",
            "docker run --network host --device /dev/kvm img",
            "docker run --network host -v /var/run/docker.sock:/var/run/docker.sock img",
            "docker run --network host -v /run/containerd/containerd.sock:/run/containerd/containerd.sock img",
            "docker run --network host -v /:/host img",
            "docker run --network host -v $HOME:/home/me img",
            "docker run --network host --pid host img",
            "docker run --network host --device \"/dev/x the host's network namespace\" img",
        ] {
            for tier in [Tier::Off, Tier::Relaxed] {
                match d(cmd, tier) {
                    Some(Verdict::Ask(r)) => {
                        assert!(r.contains("the host's network namespace"), "{cmd}: {r}")
                    }
                    other => panic!("{cmd} at {tier:?}: {other:?}"),
                }
            }
        }
    }
}
