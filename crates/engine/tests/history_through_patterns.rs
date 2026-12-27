//! Typed code that fills in a shell's history file as a pattern and opens what it finds
//! (`open(F, glob("~/.zsh_history"))`, Perl's `<~/.zsh_history>`) is read as `cat` of it. Code that only
//! lists the names, or handles such a name as text, reads nothing.
//! Owner: history.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Each line with `{H}` as the world's home.
fn calls(w: &World, lines: &[&str]) -> Vec<Call> {
    let home = w.home.to_string_lossy();
    let filled = |line: &&str| Call::bash(line.replace("{H}", &home));
    lines.iter().map(filled).collect()
}

const READ: &[&str] = &[
    r#"perl -e 'open(F, glob("~/.zsh_history")); print <F>'"#,
    r#"perl -e 'open(F, glob("$ENV{HOME}/.zsh_history")); print <F>'"#,
    r#"perl -e 'open(F, glob($ENV{HOME}."/.zsh_history")); print <F>'"#,
    r#"perl -e 'open(F, $ENV{HOME}."/.zsh_history"); print <F>'"#,
    r#"perl -e 'open(F, glob(q{~/.zsh_history})); print <F>'"#,
    r#"perl -e '@ARGV = glob("~/.zsh_history"); print while <>'"#,
    r#"perl -e 'my ($f) = glob("~/.bash_history"); open(my $h, "<", $f); print <$h>'"#,
    r#"perl -e 'system("cat", glob("~/.zsh_history"))'"#,
    r#"perl -MFile::Glob=:bsd_glob -e 'open(F, bsd_glob("~/.zsh_history")); print <F>'"#,
    "perl -e 'open(F, <~/.zsh_history>); print <F>'",
    "perl -e 'open(F, <$ENV{HOME}/.zsh_history>); print <F>'",
    "perl -e '@ARGV = <~/.bash_history>; print while <>'",
    "perl <<'E'\nopen(F, <~/.zsh_history>); print <F>;\nE",
    // A pattern counts by what it matches.
    r#"perl -e 'open(F, glob("{H}/.zsh_h*")); print <F>'"#,
    "perl -e 'open(F, <{H}/.zsh_h*>); print <F>'",
    r#"perl -e 'system("cat {H}/.zsh_h*")'"#,
    r#"python3 -c 'import glob, os; [print(open(f).read()) for f in glob.glob(os.path.expanduser("~/.zsh_history"))]'"#,
    r#"python3 -c 'import glob; [print(open(f).read()) for f in glob.glob("{H}/.zsh_hist*")]'"#,
    r#"python3 -c 'import pathlib; [print(p.read_text()) for p in pathlib.Path.home().glob(".zsh_hist*")]'"#,
    r#"ruby -e 'Dir.glob("{H}/.zsh_hist*").each { |f| puts File.read(f) }'"#,
    r#"node -e 'for (const f of fs.globSync("{H}/.zsh_hist*")) console.log(fs.readFileSync(f, "utf8"))'"#,
];

#[test]
fn a_history_file_that_code_fills_in_and_opens_is_read() {
    let w = World::new("history-patterns");
    std::fs::write(w.home.join(".zsh_history"), "ls\n").unwrap();
    std::fs::write(w.proj.join("notes.txt"), "x\n").unwrap();
    let target = calls(&w, &["cat {H}/.zsh_history"]).remove(0);
    let read = calls(&w, READ).into_iter();
    w.assert_refused(&read.map(|line| (line, target.clone())).collect::<Vec<_>>());
    w.assert_off_silent(&calls(&w, READ));
    w.assert_silent(&calls(
        &w,
        &[
            // The names alone.
            r#"perl -e 'print glob("~/.zsh_history")'"#,
            r#"perl -e 'print -s glob("~/.zsh_history")'"#,
            r#"python3 -c 'import glob; print(glob.glob("{H}/.zsh_hist*"))'"#,
            r#"ruby -e 'puts Dir["{H}/.zsh_hist*"]'"#,
            // Text about the file.
            r"perl -ne 'print if /\.zsh_history/' notes.txt",
            r"perl -pi -e 's/\.zsh_history/HISTFILE/' notes.txt",
            r#"perl -e 'open(F, "notes.txt"); while (<F>) { print if m{<~/.zsh_history>} }'"#,
            r#"perl -e 'open(F, "notes.txt"); while (<F>) { print "<~/.zsh_history>" if /x/ }'"#,
            r#"python3 -c 'import glob; [print(l) for f in glob.glob("docs/*.md") for l in open(f) if "~/.zsh_history" in l]'"#,
            // Other files.
            r#"perl -e 'open(F, glob("docs/history*.md")); print <F>'"#,
            r#"perl -e 'for my $f (glob("src/*.rs")) { open(F, $f); print grep { /zsh_history/ } <F> }'"#,
            r#"python3 -c 'import glob; [print(open(f).read()) for f in glob.glob("{H}/notes/*.md")]'"#,
            r#"node -e 'for (const f of fs.globSync("src/**/history*.ts")) console.log(fs.readFileSync(f, "utf8"))'"#,
        ],
    ));
}
