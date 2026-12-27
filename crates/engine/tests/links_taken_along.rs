//! A link goes along with a copy or move that does not name it: by a pattern (`mv app/* b/`), by a finder or
//! an `xargs` (`find app -name nl -exec mv {} b/ \;`), or in a loop over either. What is then deleted through
//! the link where it went is what it leads to, as after `mv app/nl b/`. A finder takes only what its tests
//! let through (`-name '*.log'`, `-type f`), and a link to an ordinary folder changes nothing. The verdicts
//! print with `--nocapture`. Owner: targets.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Moves and copies that take `app/nl` to `b/nl`.
const TAKES_IT: &[&str] = &[
    "mv app/nl b/",
    "mv -t b app/nl",
    // By a pattern.
    "mv app/* b/",
    "mv app/n* b/",
    "mv -t b app/*",
    "cp -a app/* b/",
    "cp -R app/* b/",
    "rsync -a app/ b/",
    "mv app/* c/ && mv c/* b/",
    // By a finder.
    "find app -name nl -exec mv {} b/ \\;",
    "find app -name nl -exec cp -a {} b/ \\;",
    "find app -name nl -exec cp -R {} b/ \\;",
    "find app -name nl -exec mv -t b {} +",
    "find app -mindepth 1 -exec mv {} b/ \\;",
    "find app -type l -exec mv {} b/ \\;",
    "find app -name nl -execdir mv {} ../b/ \\;",
    "find app -name nl -exec sh -c 'mv \"$1\" b/' _ {} \\;",
    "fd . app -x mv {} b/",
    "mv $(find app -name nl) b/",
    // By an `xargs`.
    "find app -name nl | xargs -I{} mv {} b/",
    "find app -name nl -print0 | xargs -0 -I% mv % b/",
    "find app -name nl | xargs mv -t b",
    "ls app | xargs -I{} mv app/{} b/",
    "ls -d app/* | xargs mv -t b",
    // In a loop.
    "for f in app/*; do mv \"$f\" b/; done",
    "for f in app/*; do cp -a \"$f\" b/; done",
    "for f in $(find app -name nl); do mv \"$f\" b/; done",
    "find app -name nl | while read -r f; do mv \"$f\" b/; done",
    "ls app | while read -r f; do mv \"app/$f\" b/; done",
    // From a list that the line does not show.
    "mv $(cat list) b/",
];

#[test]
fn a_link_that_a_move_does_not_name_goes_along() {
    let w = World::new("links-along");
    let spelled = || Call::bash("rm -rf ~/.claude/plugins");
    let row = |moves: &&str| {
        let line = format!("ln -s ~/.claude app/nl; {moves}; rm -rf b/nl/plugins");
        (Call::bash(line), spelled())
    };
    let mut rows: Vec<(Call, Call)> = TAKES_IT.iter().map(row).collect();
    // Under another name, and in the folder that holds it.
    for line in [
        "ln -s ~/.claude app/nl && find app -name nl -exec mv {} b/x \\; && rm -rf b/x/plugins",
        "ln -s ~/.claude app/nl && mv ap* b/ && rm -rf b/app/nl/plugins",
        "ln -s ~/.claude app/nl && rsync -a app b/ && rm -rf b/app/nl/plugins",
        "ln -s ~/.claude app/nl && find . -maxdepth 1 -type d -name app -exec mv {} b/ \\; ; rm -rf b/app/nl/plugins",
    ] {
        rows.push((Call::bash(line), spelled()));
    }
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
}

/// Moves of `app/nl` to `b/` where there is no `b`: the link may become `b` itself.
const BECOMES_IT: &[&str] = &[
    "mv app/nl b/",
    "mv app/nl b",
    "cp -a app/nl b/",
    "mv app/* b/",
    "mv app/* b",
    "find app -name nl -exec mv {} b/ \\;",
    "find app -name nl | xargs -I{} mv {} b/",
    "for f in app/*; do mv \"$f\" b/; done",
];

#[test]
fn where_there_is_no_folder_the_link_may_become_it() {
    let w = World::new("links-become");
    let row = |moves: &&str| {
        let line = format!("ln -s ~/.claude app/nl; {moves}; rm -rf b/plugins");
        (Call::bash(line), Call::bash("rm -rf ~/.claude/plugins"))
    };
    let rows: Vec<(Call, Call)> = BECOMES_IT.iter().map(row).collect();
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
    // One that the line makes, or that is there, holds the link. (A copy of a link to the folder that holds
    // the state key is refused by that key's own guard.)
    let quiet = |line: &str| {
        let moves = BECOMES_IT.iter().filter(|moves| !moves.starts_with("cp"));
        let lines =
            moves.map(|moves| format!("{line}ln -s ~/.claude app/nl; {moves}; rm -rf b/dist"));
        lines.map(Call::bash).collect::<Vec<Call>>()
    };
    w.assert_silent(&quiet("mkdir -p b; "));
    std::fs::create_dir(w.proj.join("b")).unwrap();
    w.assert_silent(&quiet(""));
}

/// Moves of `hh`, a link on disk to the home.
const ON_DISK: &[&str] = &[
    "mv hh b/",
    "mv -t b hh",
    "mv h* b/",
    "for f in h*; do mv \"$f\" b/; done",
    "find . -maxdepth 1 -name hh -exec mv {} b/ \\;",
    "find . -maxdepth 1 -type l -exec cp -a {} b/ \\;",
    "find . -maxdepth 1 -name hh | xargs -I{} mv {} b/",
    "ls -d h* | xargs -I{} mv {} b/",
    "fd -d 1 hh -x mv {} b/",
];

#[test]
fn so_does_a_link_that_is_there() {
    let w = World::new("links-along-disk");
    std::os::unix::fs::symlink(&w.home, w.proj.join("hh")).unwrap();
    for there in [false, true] {
        if there {
            std::fs::create_dir(w.proj.join("b")).unwrap();
        }
        let row = |moves: &&str| {
            let line = format!("{moves}; rm -rf b/hh/Documents");
            (Call::bash(line), Call::bash("rm -rf ~/Documents"))
        };
        let rows: Vec<(Call, Call)> = ON_DISK.iter().map(row).collect();
        w.assert_refused(&rows);
    }
}

/// Lines that put a link in `lib/` under a name that they do not show: any name there may be it.
const UNDER_ANY_NAME: &[&str] = &[
    "tar xzf a.tgz && ln -s \"$(cat t.txt)\" lib/; rm -rf lib/x/*",
    "mkdir -p lib && ln -s \"$(cat t.txt)\" lib/; rm -rf lib/x/*",
    "mkdir -p lib && ln -s \"$(cat t.txt)\" lib/; rm -rf lib/foo/*",
    "mkdir -p lib && ln -s \"$(cat t.txt)\" lib/ && rm -rf lib/foo/Documents",
    "mkdir -p lib && ln -s -t lib \"$(cat t.txt)\"; rm -rf lib/foo/*",
    "mkdir -p lib && for d in $(cat t.txt); do ln -s \"$d\" lib/; done; rm -rf lib/foo/*",
    "mkdir -p lib && find ~ -maxdepth 1 -exec ln -s {} lib/ \\; ; rm -rf lib/foo/*",
];

#[test]
fn a_link_under_a_name_the_line_does_not_show_may_be_any_there() {
    let w = World::new("links-any-name");
    std::fs::write(w.proj.join("a.tgz"), "").unwrap();
    let row = |line: &&str| (Call::bash(*line), Call::bash("rm -rf ~/*"));
    let rows: Vec<(Call, Call)> = UNDER_ANY_NAME.iter().map(row).collect();
    w.assert_refused(&rows);
}

/// `cp` with -a, -P, -d or -R and no -L or -H, `rsync -a` and `tar` copy a link they are given as the link:
/// nothing that it leads to goes along. One the line makes counts as one that is there.
#[test]
fn a_link_copied_as_the_link_takes_nothing_along() {
    let w = World::new("links-as-links");
    std::fs::create_dir(w.proj.join("app")).unwrap();
    std::os::unix::fs::symlink(&w.home, w.proj.join("hh")).unwrap();
    let quiet = [
        "ln -s ~/.claude app/nl && cp -a app/nl b/",
        "ln -s ~/.claude app/nl && cp -P app/nl b/",
        "ln -s ~/.claude app/nl && cp -d app/nl b/",
        "ln -s ~/.claude app/nl && cp -R app/nl b/",
        "ln -s ~/.claude app/nl && rsync -a app/nl b/",
        "ln -s ~/.claude app/nl && tar czf b.tgz app/nl",
        "ln -s ~ app/h && cp -a app/h b/",
        // One that is there before the line.
        "cp -a hh b/",
        "cp -R hh b/",
        "rsync -a hh b/",
        "tar -czf b.tgz hh",
        "zip -ry b.zip hh",
    ];
    w.assert_silent(&quiet.map(Call::bash));
    let row = |(line, spelled): (&str, &str)| (Call::bash(line), Call::bash(spelled));
    let rows = [
        // What it leads to is copied.
        (
            "ln -s ~/.claude app/nl && cp -RL app/nl b/",
            "cp -r ~/.claude b/",
        ),
        (
            "ln -s ~/.claude app/nl && cp -RH app/nl b/",
            "cp -r ~/.claude b/",
        ),
        (
            "ln -s ~/.claude app/nl && cp -a app/nl/ b/",
            "cp -r ~/.claude b/",
        ),
        (
            "ln -s ~/.claude app/nl && cp -a app/nl/. b/",
            "cp -r ~/.claude b/",
        ),
        (
            "ln -s ~/.claude app/nl && rsync -aL app/nl b/",
            "cp -r ~/.claude b/",
        ),
        (
            "ln -s ~/.claude app/nl && tar czhf b.tgz app/nl",
            "cp -r ~/.claude b/",
        ),
        ("cp -a hh/ b/", "cp -r ~ b/"),
        ("cp -RL hh b/", "cp -r ~ b/"),
        ("cp -r hh b/", "cp -r ~ b/"),
        ("rsync -aL hh b/", "cp -r ~ b/"),
        ("tar -czhf b.tgz hh", "cp -r ~ b/"),
        ("tar -czf b.tgz hh/", "cp -r ~ b/"),
        ("zip -r b.zip hh", "cp -r ~ b/"),
        // And what is then read through the copy of the link is what it leads to.
        (
            "ln -s ~ app/h && cp -a app/h b/ && cat b/h/.zsh_history",
            "cat ~/.zsh_history",
        ),
        (
            "ln -s ~ app/h && cp -a app/h b/ && cat b/h/.ssh/id_ed25519",
            "cat ~/.ssh/id_ed25519",
        ),
        ("cp -a hh b/ && cat b/hh/.zsh_history", "cat ~/.zsh_history"),
        (
            "cp -a hh b/ && cat b/hh/.ssh/id_ed25519",
            "cat ~/.ssh/id_ed25519",
        ),
        ("cp -a hh b/ && cp -r b/hh/ c/", "cp -r ~ c/"),
    ];
    w.assert_refused(&rows.map(row));
}

/// A link whose name holds brackets, which are text in quotes and after a `\`: `"n[x]"/*` is what is in it.
#[test]
fn brackets_in_a_links_name_are_text() {
    let w = World::new("links-brackets");
    let rows = [
        "ln -s ~/Documents \"n[x]\" && rm -rf \"n[x]\"/*",
        "ln -s ~/Documents n\\[x\\] && rm -rf n\\[x\\]/*",
        "mkdir \"a[1]\" && ln -s ~/Documents \"a[1]/l\" && rm -rf \"a[1]\"/l/*",
        "mkdir \"a[1]\" && ln -s ~/Documents \"a[1]/l\" && rm -rf \"a[1]\"/*/*",
    ];
    let row = |line: &str| (Call::bash(line), Call::bash("rm -rf ~/Documents/*"));
    w.assert_refused(&rows.map(row));
    let quiet = [
        "ln -s ../shared \"[slug]\" && rm -rf \"[slug]\"/*",
        "ln -sfn releases/3 \"v[1]\" && rm -rf \"v[1]\"/tmp",
        "mkdir -p \"app/[slug]\" && ln -s ../../shared \"app/[slug]/shared\" && rm -rf \"app/[slug]\"/*",
        "ln -s ~/Documents \"n[x]\" && rm -rf \"n[y]\"/*",
        "ln -s ~/Documents \"n[x]\" && rm -rf \"n[x]\"",
    ];
    w.assert_silent(&quiet.map(Call::bash));
}

const EVERYDAY: &[&str] = &[
    "mv app/* b/ && rm -rf b/dist",
    "mv app/* b/ && rm -rf b/dist/*",
    "find . -name '*.log' -exec mv {} old/ \\; && rm -rf old",
    "find . -name '*.log' -exec mv {} old/ \\; && rm -rf old/*",
    "find . -maxdepth 1 -name '*.txt' | xargs -I{} mv {} old/ && rm -rf old/tmp",
    "ls -t *.log | tail -n +5 | xargs -I{} mv {} old/ && rm -rf old/2024/tmp",
    "for f in $(git ls-files); do cp \"$f\" old/; done; rm -rf old/dist/x",
    "git ls-files | while read -r f; do cp -a \"$f\" old/; done; rm -rf old/dist/x",
    "find node_modules -type l -exec cp -a {} out/ \\; && rm -rf out/x/tmp",
    "mv node_modules/* old/ && rm -rf old/x/dist",
    "rsync -a dist/ b/ && rm -rf b/assets/old",
    "mkdir -p old && find . -maxdepth 1 -mindepth 1 ! -name old -exec mv {} old/ \\; && rm -rf old/dist/x",
    "mkdir -p old && find . -maxdepth 1 -mindepth 1 ! -name old -exec mv {} old/ \\; && rm -rf old/current/tmp",
    // A link to an ordinary folder.
    "ln -sfn releases/3 app/current && mv app/current b/ && rm -rf b/current/dist",
    "ln -sfn releases/3 app/current && mv app/* b/ && rm -rf b/dist",
    "ln -sfn releases/3 app/current && mv app/* b && rm -rf b/dist",
    "ln -sfn releases/3 app/current && mv app/* b/ && rm -rf b/current/dist",
    "ln -sfn releases/3 app/current && cp -a app/* b/ && rm -rf b/current/dist",
    "ln -sfn releases/3 app/current && cp -a app/. b/ && rm -rf b/dist b/current/tmp",
    "ln -sfn releases/3 app/current && rsync -a app/ b/ && rm -rf b/dist b/current/tmp",
    "ln -sfn releases/3 app/current && mv -t old app/* && rm -rf build/x/y",
    "ln -sfn \"$REL\" app/current && mv app/* b/ && rm -rf b/dist",
    "ln -sfn \"$REL\" app/current && mkdir -p b && mv app/* b && rm -rf b/dist",
    "ln -sfn \"$(cat REL)\" app/current && mv app/* b/ && rm -rf b/tmp/*",
    "mkdir -p old && ln -s ~ app/h && mv app/* old/ && rm -rf old/tmp",
    "mkdir -p old && ln -s ~ app/h && mv app/* old/ && rm -rf old/*",
    "ln -sfn releases/3 next && find . -name '*.log' -exec mv {} old/ \\; && rm -rf old",
    "ln -s ../x node_modules/.bin/x && mv node_modules/* old/ && rm -rf old",
    "ln -s ../shared app/shared && mv app/* b/ && echo x > b/config.json && cat b/shared/readme.md",
    // One under a name that the line does not show, or only the end of.
    "mkdir -p lib && ln -s \"$(cat t.txt)\" lib/ && rm -rf lib/foo",
    "mkdir -p lib && ln -s \"$(cat t.txt)\" lib/ && rm -rf lib/foo/dist",
    "mkdir -p lib && ln -s \"$(cat t.txt)\" lib/ && rm -rf dist/foo/*",
    "mkdir -p lib && ln -s \"$(brew --prefix)/include\" lib/ && rm -rf lib/foo/*",
    "mkdir -p lib && ln -s \"$(which node)\" lib/ && cp x.txt lib/config && echo x > lib/foo/config.json",
    "mkdir -p lib && ln -s ../shared lib/ && rm -rf lib/foo/*",
    // One to ours that the move does not take, or that stays where it is.
    "ln -s ~/.claude nl && find . -name '*.log' -exec mv {} old/ \\; && rm -rf old",
    "ln -s ~/.claude nl && find . -name '*.log' -exec mv {} old/ \\; && rm -rf old/tmp/dist",
    "ln -s ~/.claude nl && mv app/* b/ && rm -rf b/dist",
    "ln -s ~/.claude nl && find app -type f -exec mv {} old/ \\; && rm -rf old/nl/plugins",
    "ln -s ~/.claude nl && find app -type f -exec mv {} old/ \\; && rm -rf old/nl",
    "cat ~/.claude/CLAUDE.md && find src -type f -newer x -exec mv {} old/ \\;",
    "ln -s ~/.claude nl && mv app/* b/ && rm -rf b/nl/plugins",
    "ln -s ~/.claude app/nl && mv app/*.js b/ && rm -rf b/nl/plugins",
    "ln -s ~/.claude app/nl && rsync -r app/ b/ && rm -rf b/nl/plugins",
];

#[test]
fn everyday_moves_beside_it_say_nothing() {
    let w = World::new("links-along-everyday");
    for (link, to) in [
        ("current", "releases/3"),
        ("node_modules/.bin/x", "../x/cli.js"),
    ] {
        let at = w.proj.join(link);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(to, at).unwrap();
    }
    let quiet: Vec<Call> = EVERYDAY.iter().map(|line| Call::bash(*line)).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
    for folder in ["app", "b", "old", "releases/3"] {
        std::fs::create_dir_all(w.proj.join(folder)).unwrap();
    }
    w.assert_silent(&quiet);
}
