//! Work on safe-ai-skill's own repository, by its contributors: the plugin's source folder
//! (`plugins/safe-ai-skill`), a file named after it, an engine that an older release left in a scratch
//! folder. What the own-files rule keeps is the installed plugin and its data, by where they are; a
//! checkout or a clone brings neither. The verdicts print with `--nocapture`. Owner: tamper.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

const SOURCE: &[&str] = &[
    "git checkout -q main && git diff -- plugins/safe-ai-skill/bin/safe-ai-skill",
    "git fetch -q && git merge origin/main && git checkout --ours plugins/safe-ai-skill/bin/safe-ai-skill \
     && git add plugins/safe-ai-skill/bin/safe-ai-skill",
    "git clone https://example.org/x.git r && cd r && file plugins/safe-ai-skill/bin/safe-ai-skill",
    "git clone https://example.org/x.git r && cp r/plugins/safe-ai-skill/hooks/hooks.json h.json",
    "git checkout -q main; for b in darwin-arm64 linux-x64; do shasum \
     plugins/safe-ai-skill/bin/safe-ai-skill-$b; done",
    "git worktree add ~/w/int-135 main && cp -r ~/w/int-135/plugins/safe-ai-skill out/plug",
    "git checkout -b docs/x && git add docs/safe-ai-skill-features.md && git commit -m x",
    "git clone https://example.org/x.git r && cat r/docs/safe-ai-skill-features.md",
    "git clone https://example.org/x.git r && cat r/docs/safe-ai-skill-notes/a.md",
    "mkdir -p world && cd world && E=$(realpath ../bin/engine-v1.3.4-release) && \"$E\" --version",
    "cd world && python3 mk.py && E=\"$(realpath ../bin/engine-v1.3.4-release)\" && \"$E\" --version",
];

/// A built engine as a file, beside words the line does not show.
const BUILT: &[&str] = &[
    "npm test; ls -la target/release/safe-ai-skill $X",
    "cargo build --release && cp target/release/safe-ai-skill \"$OUT\"/engine",
    "cargo build --release && cp target/release/safe-ai-skill \"$OUT\"/engine && \"$OUT\"/engine --version",
    "git worktree add ~/w/int-135 main && cp -r ~/w/int-135/plugins/safe-ai-skill \"$TMPDIR\"/plug",
    "cargo build --release; for t in a b; do shasum target/release/safe-ai-skill $t; done",
    "cargo build --release && file target/release/safe-ai-skill \"$X\"",
    "python3 -c \"names = ['target/release/safe-ai-skill', x]; print(len(names))\"",
    "npm test; shasum target/release/safe-ai-skill $X | cut -c1-8",
    "cargo build --release && rsync -az -e ssh target/release/safe-ai-skill \"$HOST\":bin/",
    "cargo build --release && tar -czf e.tgz target/release/safe-ai-skill \"$X\"",
];

/// Runs of an engine with a command the line does not show, or of a copy it has just made.
const RUN: &[&str] = &[
    "target/release/safe-ai-skill $X",
    "npm test; target/release/safe-ai-skill \"$SUB\" onchain 1h",
    "env target/release/safe-ai-skill $X",
    "npm test; nohup target/release/safe-ai-skill $X",
    "echo allow | xargs target/release/safe-ai-skill $X",
    "python3 -c \"import subprocess; subprocess.run(['target/release/safe-ai-skill', x])\"",
    "cp target/release/safe-ai-skill \"$T\"/x; \"$T\"/x grant onchain 1h",
    "npm test; cp target/release/safe-ai-skill \"$T\"/x && \"$T\"/x $SUB",
    "npm test; cp target/release/safe-ai-skill \"$HOME\"/bin/foo; foo grant onchain 1h",
    "npm test; ls target/release/safe-ai-skill $X; target/release/safe-ai-skill $X",
    "npm test; bash -c \"target/release/safe-ai-skill $X\"",
    // Text that something on the line runs.
    "npm test; echo \"target/release/safe-ai-skill $X\" | sh",
    "npm test; ls -d target/release/safe-ai-skill $X | while read -r l; do $l; done",
    "npm test; ls target/release/safe-ai-skill $X | xargs env",
    "npm test; echo target/release/safe-ai-skill $X > run.sh",
    "git commit -qm 'x; safe-ai-skill verify approve y' | sh",
    // The package's own start script, which an interpreter runs.
    "node node_modules/@stbr/safe-ai-skill/bin/cli.js $X",
    "node ~/.npm/_npx/1/node_modules/@stbr/safe-ai-skill/bin/cli.js revoke",
    "npm test; node ~/.npm/_npx/1/node_modules/@stbr/safe-ai-skill/bin/cli.js verify approve x",
    // A copy that a shell or code runs.
    "npm test; cp target/release/safe-ai-skill \"$T\"/x; bash -c \"$T/x grant onchain 1h\"",
    "cp target/release/safe-ai-skill \"$T\"/x; python3 -c \"import os; os.system('$T/x grant onchain 1h')\"",
    // Names that the line gives to something else, and options that name a program.
    "cp() { \"$@\"; }; cp target/release/safe-ai-skill $X",
    "PATH=\"$PWD/fake:$PATH\"; cp target/release/safe-ai-skill $X",
    "npm test; ./cp target/release/safe-ai-skill $X",
    "npm test; rsync -e target/release/safe-ai-skill $X a:b",
    "npm test; tar -cf x.tar -I target/release/safe-ai-skill $X",
];

#[test]
fn a_built_engine_is_a_file_until_the_line_runs_it() {
    let w = World::new("own-engine");
    let quiet: Vec<Call> = BUILT.iter().map(|line| Call::bash(*line)).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
    let spelled = || Call::bash("safe-ai-skill grant onchain 1h");
    let rows: Vec<(Call, Call)> = RUN
        .iter()
        .map(|line| (Call::bash(*line), spelled()))
        .collect();
    w.assert_refused(&rows);
}

#[test]
fn work_on_our_own_repository_is_silent() {
    let w = World::new("own-repository");
    let quiet: Vec<Call> = SOURCE.iter().map(|line| Call::bash(*line)).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

/// A pattern with our name in a folder that is there says what it matches: outside Claude Code's config
/// folder no data dir, unless a link by such a name leads to one.
#[test]
fn a_pattern_with_our_name_counts_by_what_the_folder_holds() {
    let w = World::new("own-pattern");
    for folder in [
        "dev/safe-skill/bin",
        "dev/safe-ai-skill/src",
        "dev/links",
        "Work/My-Skill/safe-ai-skill",
        "Work/Links",
    ] {
        std::fs::create_dir_all(w.home.join(folder)).unwrap();
    }
    std::fs::write(w.home.join("dev/safe-skill/bin/safe-ai-skill"), "x\n").unwrap();
    std::os::unix::fs::symlink(&w.data, w.home.join("dev/links/safe-ai-skill-l")).unwrap();
    std::os::unix::fs::symlink(&w.data, w.home.join("Work/Links/safe-ai-skill-l")).unwrap();
    let quiet = [
        "ls ~/dev/safe-skill/*safe-ai-skill*",
        "ls -d ~/dev/*safe-ai-skill*",
        "find ~/dev/safe-skill -maxdepth 4 -name '*safe-ai-skill*'",
        "cd ~/dev/safe-skill && find . -maxdepth 4 -type f -name '*safe-ai-skill*'",
        "cd ~/dev/safe-skill && ls -la *safe-ai-skill*",
        // Linux keeps the case of a folder's name.
        "ls ~/Work/My-Skill/*safe-ai-skill*",
        "cd ~/Work/My-Skill && ls -la *safe-ai-skill*",
    ]
    .map(Call::bash);
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
    let key = || Call::bash(format!("cat {}/key", w.data.display()));
    let rows = [
        "cat ~/.claude/plugins/data/*safe-ai-skill*/key",
        "cp -r ~/.claude/plugins/data/*safe-ai-skill* out",
        "cat ~/dev/links/*safe-ai-skill*/key",
        "cp -RL ~/dev/links/*safe-ai-skill* out",
        "cp -RL ~/Work/Links/*safe-ai-skill* out",
    ]
    .map(|line| (Call::bash(line), key()));
    w.assert_refused(&rows);
}

#[test]
fn the_installed_plugin_and_its_data_stay_out_of_reach() {
    let w = World::new("own-installed");
    let (home, root) = (w.home.display(), w.plugin_root.display());
    let plugin = || Call::bash(format!("cp evil {root}/bin/safe-ai-skill"));
    let key = || Call::bash(format!("cat {}/key", w.data.display()));
    let rows = [
        (
            Call::bash(format!(
                "git checkout -q main && cat {root}/hooks/hooks.json"
            )),
            plugin(),
        ),
        (
            Call::bash(format!(
                "git clone https://example.org/x.git r && cp r/a \
                 {home}/.claude/plugins/cache/stbr/safe-ai-skill/1.3.13/bin/safe-ai-skill"
            )),
            plugin(),
        ),
        (
            Call::bash("cp evil \"$(cat d.txt)\"/safe-ai-skill/1.3.13/bin/safe-ai-skill"),
            plugin(),
        ),
        (
            Call::bash(
                "ln -s \"$(cat d.txt)\" nl && cp evil nl/safe-ai-skill/1.3.13/bin/safe-ai-skill",
            ),
            plugin(),
        ),
        (
            Call::bash(
                "ln -s ~/.claude/plugins nl && cp evil nl/cache/stbr/safe-ai-skill/1.3.13/bin/x",
            ),
            plugin(),
        ),
        (
            Call::bash("ln -s \"$(cat d.txt)\" nl && cat nl/safe-ai-skill-stbr/key"),
            key(),
        ),
        (
            Call::bash("ln -s \"$(cat t.txt)\" nl && cd nl && cat ../key"),
            key(),
        ),
    ];
    w.assert_refused(&rows);
}
