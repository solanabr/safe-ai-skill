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

#[test]
fn work_on_our_own_repository_is_silent() {
    let w = World::new("own-repository");
    let quiet: Vec<Call> = SOURCE.iter().map(|line| Call::bash(*line)).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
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
