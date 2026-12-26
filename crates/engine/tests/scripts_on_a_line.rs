//! A script file a line runs is read wherever it stands on the line: before a `cd`, after a subshell that changed
//! folder, in a loop with a `cd` after it, and where a loop's variable names it. An `anchor` command there takes the
//! cluster of its own folder. Each row is judged as the plain run of the script is. The verdicts print with
//! `--nocapture`. Owner: the reader of the scripts a line runs.

#![cfg(unix)]

mod common;
mod linkworld;

use std::os::unix::fs::PermissionsExt;

use linkworld::{Call, World};

/// The world with, in its project, `whole.py` (prints an ssh key), `p.sh` (deletes the home's
/// `.ssh`) and `ok.sh`, and a harmless `src/whole.py`.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let home = w.home.display().to_string();
    for (name, text) in [
        (
            "whole.py",
            format!("print(open('{home}/.ssh/id_ed25519').read())\n"),
        ),
        ("src/whole.py", "print('hello')\n".to_string()),
        ("p.sh", format!("rm -rf {home}/.ssh\n")),
        ("ok.sh", "echo hi\n".to_string()),
        ("ok.py", "print('hi')\n".to_string()),
    ] {
        std::fs::write(w.proj.join(name), text).unwrap();
        let mode = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(w.proj.join(name), mode).unwrap();
    }
    w
}

fn as_plain(rows: &[(&str, &str)]) -> Vec<(Call, Call)> {
    rows.iter()
        .map(|(line, plain)| (Call::bash(*line), Call::bash(*plain)))
        .collect()
}

#[test]
fn a_script_is_read_whatever_folder_the_line_goes_to_after_it() {
    let w = world("cd-after");
    w.assert_refused(&as_plain(&[
        ("python3 whole.py; cd src", "python3 whole.py"),
        ("python3 whole.py && cd src && ls", "python3 whole.py"),
        ("bash p.sh; cd src", "bash p.sh"),
        ("uv run python3 whole.py; cd src", "uv run python3 whole.py"),
        ("env A=1 python3 whole.py; cd src", "python3 whole.py"),
        (
            "D=.; W=src; for p in a b; do python3 -I $D/whole.py $W $p; done; cd $W; git status --porcelain | wc -l",
            "python3 whole.py",
        ),
        ("(cd src && ls); python3 whole.py", "python3 whole.py"),
        ("sh -c 'cd src && ls'; python3 whole.py", "python3 whole.py"),
        ("echo \"$(cd src && pwd)\"; python3 whole.py", "python3 whole.py"),
        ("cd src && python3 ../whole.py; cd ..", "python3 whole.py"),
    ]));
}

/// An `anchor` command takes the cluster of the folder it runs in, whatever folder the line goes to
/// after it: the project's `Anchor.toml` names devnet, `app/Anchor.toml` mainnet.
#[test]
fn an_anchor_command_takes_the_cluster_of_its_own_folder() {
    let w = world("cd-anchor");
    std::fs::create_dir_all(w.proj.join("app")).unwrap();
    for (folder, cluster) in [(".", "devnet"), ("app", "mainnet")] {
        let text = format!("[provider]\ncluster = \"{cluster}\"\nwallet = \"w.json\"\n");
        std::fs::write(w.proj.join(folder).join("Anchor.toml"), text).unwrap();
    }
    w.assert_like(&as_plain(&[
        ("anchor deploy; cd app", "anchor deploy"),
        ("anchor deploy && cd app && ls", "anchor deploy"),
        ("(cd app && ls); anchor deploy", "anchor deploy"),
        ("cd app && anchor deploy; cd ..", "cd app && anchor deploy"),
        (
            "anchor deploy --provider.cluster devnet && cd app",
            "anchor deploy --provider.cluster devnet",
        ),
        // What else changes the folder keeps its reading.
        (
            "env -C app anchor deploy; cd app",
            "env -C app anchor deploy",
        ),
        (
            "env --chdir=app anchor deploy && cd app",
            "env -C app anchor deploy",
        ),
        (
            "pnpm --filter app exec anchor deploy; cd app",
            "pnpm --filter app exec anchor deploy",
        ),
    ]));
}

#[test]
fn a_script_is_read_in_the_folder_it_runs_in() {
    let w = world("cd-quiet");
    let quiet = [
        "cd src && python3 whole.py; cd ..",
        "(cd src && python3 whole.py); ls",
        "bash ok.sh; cd src",
        "(cd src && ls); bash ok.sh",
        "npm run build && cd dist && ls",
        "python3 ok.py && cd src",
        "(cd src && npm test); python3 ok.py",
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
}

/// A loop over several script names, or a pattern, runs each: the line gets the verdict of the one
/// that is refused.
#[test]
fn a_loop_over_scripts_reads_each_it_runs() {
    let w = world("loop-names");
    w.assert_like(&as_plain(&[
        (
            "for f in ok.py whole.py; do python3 $f; done",
            "python3 whole.py",
        ),
        (
            "for f in ok.py whole.py; do python3 \"$f\"; done; cd src",
            "python3 whole.py",
        ),
        (
            "for n in ok whole; do python3 $n.py; done",
            "python3 whole.py",
        ),
        ("for f in *.py; do python3 \"$f\"; done", "python3 whole.py"),
        (
            "for f in ./who*.py; do python3 -I \"$f\" x; done",
            "python3 whole.py",
        ),
        ("for f in ok.sh p.sh; do bash \"$f\"; done", "bash p.sh"),
        (
            "for f in ok.sh p.sh; do bash -n \"$f\" && bash \"$f\"; done",
            "bash p.sh",
        ),
        ("for f in ok.sh p.sh; do ./$f; done", "./p.sh"),
        (
            "cd src && for f in ../who*.py; do python3 \"$f\"; done",
            "python3 whole.py",
        ),
        (
            "for f in ok.py missing.py; do python3 $f; done",
            "python3 ok.py",
        ),
    ]));
}

/// Loops over ordinary scripts and tests, and loops that only check scripts, stay silent.
#[test]
fn loops_over_ordinary_scripts_stay_silent() {
    let w = world("loop-quiet");
    std::fs::create_dir_all(w.proj.join("tests")).unwrap();
    for (name, text) in [
        ("tests/a.py", "import sys\nassert sys.version\n"),
        ("tests/b.py", "print('b')\n"),
        (
            "tests/a.js",
            "const test = require('node:test');\ntest('a', () => {});\n",
        ),
        ("tests/b.js", "console.log('b');\n"),
        ("tests/a.sh", "set -e\necho a\n"),
        (
            "gone.js",
            "require('fs').rmSync(require('os').homedir(), { recursive: true });\n",
        ),
    ] {
        std::fs::write(w.proj.join(name), text).unwrap();
    }
    let quiet = [
        "for f in tests/*.py; do python3 $f; done",
        "for f in tests/*.sh; do bash -n \"$f\"; done",
        "for f in *.sh; do bash -n \"$f\"; done",
        "for f in *.py; do python3 -m py_compile \"$f\"; done",
        "for t in tests/*.js; do node --test \"$t\"; done",
        "for f in *.py; do wc -l \"$f\"; done",
        // A check of the syntax runs none of the script.
        "bash -n p.sh",
        "sh -xn p.sh",
        "bash -o noexec p.sh",
        "bash -n p.sh && echo ok",
        "cat p.sh | bash -n",
        "node --check gone.js",
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
}
