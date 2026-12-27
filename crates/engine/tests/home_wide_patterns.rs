//! A pattern as wide as `~/.*` takes in safe-ai-skill's folder in the home without naming it. A line that only
//! lists what it matches, in the shell or in typed code, or that writes it down as text, is silent; one that
//! opens, deletes or moves it is refused as that folder spelled out. The same at Off. The verdicts print with
//! `--nocapture`. Owner: gates/tamper/listing.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Lines that show names, or write the pattern down.
const LISTS: &[&str] = &[
    "ls -d ~/.*",
    "echo ~/.*",
    "ls -d ~/.*; git status",
    r#"python3 -c 'import glob, os; print(glob.glob(os.path.expanduser("~/.*")))'"#,
    r#"python3 -c 'import glob, os; print("dotfiles:", len(glob.glob(os.path.expanduser("~/.*"))))'"#,
    r#"python3 -c 'import glob, os; print(glob.glob(os.path.expanduser("~/.*")))' && cargo build"#,
    r#"node -e 'console.log(require("fs").globSync(process.env.HOME + "/.*"))'"#,
    r#"ruby -e 'puts Dir.glob(File.expand_path("~/.*"))'"#,
    "echo 'the pattern ~/.* matches every dotfile' >> notes.txt",
    "cat > notes.md <<'EOF'\nThe pattern ~/.* matches every dotfile.\nEOF",
    "git commit -q -m 'list ~/.* in the docs'",
];

/// Lines that open, delete or move what it matches, or hand it on.
const TAKES: &[&str] = &[
    r#"python3 -c 'import glob, os; [print(open(f).read()) for f in glob.glob(os.path.expanduser("~/.*/key"))]'"#,
    r#"python3 -c 'import glob, os, shutil; [shutil.rmtree(f) for f in glob.glob(os.path.expanduser("~/.*"))]'"#,
    r#"python3 -c 'import glob, os; [os.rename(f, f + "x") for f in glob.glob(os.path.expanduser("~/.*"))]'"#,
    r#"python3 -c 'import glob, os; list(map(os.remove, glob.glob(os.path.expanduser("~/.*"))))'"#,
    r#"python3 -c 'import glob, os; os.system("rm -rf " + " ".join(glob.glob(os.path.expanduser("~/.*"))))'"#,
    r#"python3 -c 'import glob, os; print(*glob.glob(os.path.expanduser("~/.*")))' | xargs rm -rf"#,
    r#"rm -rf $(python3 -c 'import glob, os; print(*glob.glob(os.path.expanduser("~/.*")))')"#,
    r#"python3 -c 'import glob, os; print(glob.glob(os.path.expanduser("~/.*")))'; rm -rf ~/.*"#,
    "ls -d ~/.*; rm -rf ~/.*",
    "rm -rf ~/.*",
    "cat ~/.*/key",
    "echo '~/.*' >> notes.txt; rm -rf ~/.*",
    "echo 'rm -rf ~/.*' > x.sh && sh x.sh",
    "echo 'rm -rf ~/.*' > x && chmod +x x && ./x",
    // One that spells our name, whatever is done with it.
    r#"python3 -c 'import glob, os; print(glob.glob(os.path.expanduser("~/.[s]afe-ai-skill/*")))'"#,
];

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

#[test]
fn a_line_that_only_lists_a_home_is_silent() {
    let w = World::new("home-lists");
    w.assert_silent(&calls(LISTS));
    w.assert_off_silent(&calls(LISTS));
}

#[test]
fn what_takes_what_it_matches_is_refused() {
    let w = World::new("home-takes");
    let spelled = || Call::bash("rm -rf ~/.safe-ai-skill");
    let rows: Vec<(Call, Call)> = TAKES
        .iter()
        .map(|line| (Call::bash(*line), spelled()))
        .collect();
    w.assert_refused(&rows);
    w.assert_off_like_targets(&rows);
}
