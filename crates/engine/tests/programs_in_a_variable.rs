//! A variable in the place of a program. Before a program that deletes, moves or locks it is a wrapper, as
//! `sudo` is (`$SUDO rm -rf ~/Documents`), and what follows is judged as the command. Alone it is `rm` where
//! it has the options of a recursive one and a personal folder is spelled out (`"$RM" -rf ~/Documents`).
//! Through the hooks Claude Code runs, at every deciding setting.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn against(target: &str, lines: &[&str]) -> Vec<(Call, Call)> {
    let row = |line: &&str| (Call::bash(*line), Call::bash(target));
    lines.iter().map(row).collect()
}

/// Lines that wrap a delete in a variable.
const WRAPPED: &[&str] = &[
    "$SUDO rm -rf ~/Documents",
    "\"$SUDO\" rm -rf ~/Documents",
    "${SUDO} rm -rf ~/Documents",
    "${SUDO:-} rm -rf ~/Documents",
    "$SUDO /bin/rm -rf ~/Documents",
    "$SUDO -n rm -rf ~/Documents",
    "$SUDO -u root rm -rf ~/Documents",
    "$SUDO env A=1 rm -rf ~/Documents",
    "$SUDO $NICE rm -rf ~/Documents",
    "A=1 $SUDO rm -rf ~/Documents",
    "SUDO=; [ \"$(id -u)\" = 0 ] || SUDO=sudo; $SUDO rm -rf ~/Documents",
    "SUDO=sudo; $SUDO rm -rf ~/Documents",
    "$SUDO sh -c 'rm -rf ~/Documents'",
    "$(which sudo) rm -rf ~/Documents",
    "if [ -d x ]; then $SUDO rm -rf ~/Documents; fi",
];

/// Lines that wrap another program in one.
const OTHERS: &[&str] = &[
    "$SUDO mv ~/Documents /tmp/x",
    "$SUDO find ~ -delete",
    "$SUDO find ~/Documents -type f -exec rm {} +",
    "$SUDO chmod -R 000 ~",
    "$SUDO rsync -a --delete empty/ ~/Documents/",
];

/// Lines with the program itself in one.
const ALONE: &[&str] = &[
    "\"$RM\" -rf ~/Documents",
    "$RM -rf ~/Documents",
    "$RM -fr ~/Documents",
    "$RM -r -f ~/Documents",
    "$RM -r --force ~/Documents",
    "${RM} -rf \"$HOME/Documents\"",
    "$RM -Rf ~/Documents/*",
    "\"$RM\" -rf ~",
    "$SUDO $RM -rf ~/Documents",
];

/// Lines whose wrapper stands in a loop, or in a function that runs what it is given.
const AROUND: &[&str] = &[
    "for d in ~/Documents ~/Desktop; do $SUDO rm -rf \"$d\"; done",
    "for d in Documents Desktop; do $SUDO rm -rf \"$HOME/$d\"; done",
    "for d in ~/Documents; do $SUDO mv \"$d\" /tmp/x; done",
    "run() { \"$@\"; }; run rm -rf ~/Documents",
    "run() { \"$@\"; }; for d in ~/Documents; do run rm -rf \"$d\"; done",
    "run() { $SUDO \"$@\"; }; run rm -rf ~/Documents",
    "run() { echo \"+ $*\"; ${SUDO:-} -n \"$@\"; }; run rm -rf ~/Documents",
    "run() { $SUDO $NICE \"$@\"; }; run mv ~/Documents /tmp/x",
    "run() { shift; $SUDO \"$@\"; }; run x rm -rf ~/Documents",
];

#[test]
fn a_delete_behind_a_variable_is_refused_as_typed() {
    let w = World::new("variable-wrapper");
    w.assert_refused(&against("rm -rf ~/Documents", AROUND));
    w.assert_refused(&against("rm -rf ~/Documents", WRAPPED));
    w.assert_refused(&against("rm -rf ~/Documents", OTHERS));
}

#[test]
fn a_recursive_delete_by_a_program_in_a_variable_is_refused() {
    let w = World::new("variable-program");
    w.assert_refused(&against("rm -rf ~/Documents", ALONE));
}

#[test]
fn everyday_programs_in_a_variable_are_silent() {
    let w = World::new("variable-everyday");
    let silent = [
        "$SUDO apt-get install -y curl",
        "$SUDO apt-get install rm",
        "$PREFIX npm test",
        "\"$CC\" -o app main.c",
        "$CC -rf main.c",
        "$DRY_RUN rm -rf dist",
        "$SUDO rm -rf dist /tmp/build",
        "$SUDO rm -f /usr/local/bin/tool",
        "$SUDO mv app /usr/local/bin/app",
        "$SUDO chmod +x /usr/local/bin/app",
        "$SUDO chmod 755 bin/app",
        "$SUDO find . -name '*.log' -delete",
        "$SUDO mkdir -p /opt/app && $SUDO cp -r dist/. /opt/app/",
        "$SUDO systemctl restart app",
        "$SUDO tee /etc/app.conf < app.conf",
        "$GIT rm -r --cached dist",
        "$GIT mv a.js b.js",
        "$DOCKER rm -f web",
        "$KUBECTL delete pod web",
        "$NPM rm lodash",
        "$RM -rf dist",
        "$RM -rf /tmp/build",
        "$RM ~/Documents/old.txt",
        "$CP -rf ~/Documents/a.txt dist/",
        "$CP -Rf ~/Documents ./backup",
        "$TAR -rf out.tar dist",
        "$RUNNER find",
        "echo $SUDO rm -rf ~/Documents",
        "for d in dist build; do $SUDO rm -rf \"$d\"; done",
        "run() { $SUDO \"$@\"; }; run apt-get install -y curl && run rm -rf dist",
        "run() { $PYTHON \"$@\"; }; run manage.py test",
        "run() { $ECHO \"$@\"; }; run rm -rf ~/Documents",
        "run() { $DOCKER \"$@\"; }; run rm -f web",
        "run() { echo $SUDO \"$@\"; }; run rm -rf ~/Documents",
    ];
    w.assert_silent(&silent.map(Call::bash));
}
