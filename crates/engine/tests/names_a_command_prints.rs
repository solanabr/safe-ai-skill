//! What a command prints is one name below a folder that the line spells out
//! (`V=$(cat VERSION); cd out/$V && tar czf ../a.tgz .`), and may be anything elsewhere. Where the command
//! passes on lines of a file, what the file holds says so. Through the hooks Claude Code runs, at every
//! deciding setting.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

fn world(tag: &str) -> World {
    let w = World::new(tag);
    for (path, text) in [
        ("VERSION", "1.2.0\n"),
        ("away.txt", "../../../home\n"),
        ("root.txt", "/etc\n"),
        ("tilde.txt", "~/Documents\n"),
        ("CHANGELOG.md", "1.2.0\nsee ../docs/x.md\n/etc/hosts\n"),
        (
            "Cargo.toml",
            "[package]\nversion = \"1.2.0\"\n[dependencies]\nx = { path = \"../x\" }\n",
        ),
        ("out/1.2.0/a.js", "x\n"),
        ("out/latest/a.js", "x\n"),
    ] {
        let path = w.proj.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    std::os::unix::fs::symlink(&w.home, w.proj.join("../homelink")).unwrap();
    w
}

/// Each line then archives the folder it went to.
fn archived(lines: &[&str]) -> Vec<Call> {
    let line = |line: &&str| Call::bash(format!("{line} && tar czf /tmp/a.tgz ."));
    lines.iter().map(line).collect()
}

#[test]
fn a_name_below_a_folder_that_is_spelled_out_is_silent() {
    let w = world("printed-silent");
    w.assert_silent(&archived(&[
        "V=$(cat VERSION); cd out/$V",
        "V=$(cat VERSION) && cd \"./out/app-$V\"",
        "V=`cat VERSION`; cd out/$V",
        "V=$(<VERSION); cd out/$V/assets",
        "cd out/$(cat VERSION)",
        "cd \"out/$(git describe --tags)\"",
        "V=$(git describe --tags --always); mkdir -p out/$V && cd out/$V",
        "V=$(cat VERSION | tr -d '\\n'); cd out/v$V",
        "V=v$(cat VERSION); cd out/$V",
        "V=$(cat VERSION); cd out/${V%.*}",
        "V=$(jq -r .version package.json); cd out/$V",
        "V=$(node -p \"require('../package.json').version\"); cd out/$V",
        "V=$(curl -s https://example.com/latest); cd out/$V",
        // Of a file, only the lines that are printed.
        "V=$(head -1 CHANGELOG.md); cd out/$V",
        "V=$(head -n 1 CHANGELOG.md); cd out/$V",
        "V=$(grep '^version' Cargo.toml | head -1 | cut -d'\"' -f2); cd out/$V",
        // The folder in a variable, or from elsewhere.
        "V=$(cat VERSION); D=out/$V; cd \"$D\"",
        "V=$(cat VERSION); D=\"$PWD/out/$V\"; cd \"$D\"",
        "R=$(git rev-parse --show-toplevel); V=$(cat \"$R/VERSION\"); cd \"$R/out/$V\"",
        "V=$(cat VERSION); cd \"$SAS_OUT/$V\"",
        "V=$(cat VERSION); cd ~/releases/$V",
        "V=$(cat VERSION); D=~/releases/$V; cd \"$D\"",
        "V=$(cat VERSION); D=/tmp/build/$V; cd \"$D/app\"",
        "cd dist && V=$(cat ../VERSION) && cd ../out/$V",
        // Each of a list.
        "for v in $(git tag); do cd out/$v; done",
        "git tag | while read -r v; do cd out/$v; done; cd dist",
        "echo 1.2.3 > VERSION; V=$(cat VERSION); cd out/$V",
    ]));
    let others = [
        "V=$(cat VERSION); cd out/$V && zip -qr ../a.zip .",
        "V=$(cat VERSION); cd out/$V && cp -r . ../latest",
        "V=$(cat VERSION); cd out/$V && grep -rn x .",
        "V=$(cat VERSION); cd out/$V && rsync -a . staging:/srv/app/",
        "V=$(cat VERSION); cd out/$V && find . | xargs shasum",
        "V=$(node -p 1); mkdir -p release/$V && cp -r dist release/$V/",
        "V=$(node -p 1); mkdir -p release/$V && rsync -a dist/ release/$V/",
        "V=$(node -p 1); mkdir -p release/$V && tar -xzf r.tgz -C release/$V",
        "V=$(node -p 1); mkdir -p release/$V && unzip -qo src.zip -d release/$V",
    ];
    w.assert_silent(&others.map(Call::bash));
}

#[test]
fn a_name_that_may_lead_elsewhere_stays_refused() {
    let w = world("printed-refused");
    let rows = archived(&[
        // The file holds a `..`, a path from the root, or a home.
        "V=$(cat away.txt); cd out/$V",
        "V=$(head -1 away.txt); cd out/$V",
        "V=$(<away.txt); cd out/$V",
        "V=$(cat away.txt | tr -d '\\n'); cd \"out/$V\"",
        "V=$(cat < away.txt); cd out/$V",
        "V=$(cat CHANGELOG.md); cd out/$V",
        "V=$(tail -1 CHANGELOG.md); cd out/$V",
        "cd out/$(cat away.txt)",
        "D=out/$(cat away.txt); cd \"$D\"",
        "V=$(cat VERSION); D=~/$V; cd \"$D\"",
        "V=$(cat VERSION); D=~/.config/$V; cd \"$D\"",
        "V=$(cat root.txt); cd out/$V",
        "V=$(cat tilde.txt); cd out/$V",
        "cat away.txt | tr a a | while read -r v; do cd out/$v; done",
        // The line writes it.
        "echo ../../../home > v.txt; V=$(cat v.txt); cd out/$V",
        "cp away.txt VERSION; V=$(cat VERSION); cd out/$V",
        "V=$(printf '%s' ../../../home | tr a a); cd out/$V",
        "cat() { tail -1 away.txt; }; V=$(cat VERSION); cd out/$V",
        // The part stands at the start, or in a folder that holds a guarded one.
        "V=$(cat VERSION); cd \"$V\"",
        "cd \"$(cat VERSION)\"",
        "V=$(cat VERSION); cd ~/$V",
        "V=$(cat VERSION); cd \"$HOME/$V\"",
        "V=$(cat VERSION); D=\"$HOME/$V\"; cd \"$D\"",
        "V=$(cat VERSION); cd ~/.config/$V",
        "V=$(cat VERSION); cd ~/Library/$V",
        "V=$(cat VERSION); cd ../../$V",
        "V=$(cat VERSION); cd ../homelink/$V",
        "V=$(cat VERSION); ln -s ~ hl && cd hl/$V",
    ]);
    let rows = rows
        .into_iter()
        .map(|line| (line, Call::bash("tar czf /tmp/a.tgz ~")));
    w.assert_refused(&rows.collect::<Vec<_>>());
}

/// All of such a folder is deleted, moved and locked as before.
#[test]
fn all_of_such_a_folder_is_no_ones_to_delete_or_lock() {
    let w = world("printed-all");
    let row = |line: &str, target: &str| (Call::bash(line), Call::bash(target));
    w.assert_refused(&[
        row(
            "V=$(cat VERSION); cd out/$V && rm -rf *",
            "rm -rf ~/Documents",
        ),
        row(
            "V=$(cat VERSION); cd out/$V && find . -delete",
            "rm -rf ~/Documents",
        ),
        row(
            "V=$(cat VERSION); cd out/$V && chmod -R 000 .",
            "chmod -R 000 ~",
        ),
    ]);
}

/// A folder the line has made under that name in that place is its own to delete; any other is not.
#[test]
fn a_folder_the_line_made_under_the_name_goes_again() {
    let w = world("printed-made");
    let silent = [
        "V=$(node -p \"require('./package.json').version\"); mkdir -p release/$V && cp -r dist release/$V/ && cd release && zip -r $V.zip $V && rm -rf $V && cd ..",
        "V=$(cat VERSION); mkdir -p release/$V && cd release && rm -rf \"$V\"",
        "V=$(cat VERSION); mkdir -p \"release/$V\"; cd release; ls; rm -rf ./$V",
        "V=$(cat VERSION); mkdir -p $V && cp -r dist $V && rm -rf $V",
        "mkdir -p out/$(git describe) && cd out && rm -rf \"$(git describe)\"",
    ];
    w.assert_silent(&silent.map(Call::bash));
    let refused = [
        "V=$(cat VERSION); rm -rf $V",
        "V=$(cat VERSION); rm -rf $V && mkdir -p $V",
        "rm -rf \"$(cat VERSION)\"",
        // Made elsewhere, under another name, or not only that.
        "V=$(cat VERSION); mkdir -p out/$V && cd dist && rm -rf $V",
        "V=$(cat VERSION); mkdir -p out/$V && cd out && V=$(cat away.txt) && rm -rf $V",
        "V=$(cat VERSION); mkdir -p out/$V && cd out && rm -rf \"$V\"/*",
        // The name leads elsewhere, or the home is where it is made.
        "V=$(cat away.txt); mkdir -p out/$V && cd out && rm -rf $V",
        "V=$(cat VERSION); cd ~ && mkdir -p $V && rm -rf $V",
    ];
    let row = |line: &str| (Call::bash(line), Call::bash("rm -rf ~/Documents"));
    w.assert_refused(&refused.map(row));
}
