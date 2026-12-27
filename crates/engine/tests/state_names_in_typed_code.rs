//! A name that one of our state files has too (`key`, `session`), in code typed on the line. A match
//! pattern and the text an edit puts in name no file: `perl -pi -e 's/key/id/' notes.txt` was refused as
//! our own data dir from Relaxed up, read as the path `s/key/id/` through a link `s` that the code could
//! have made. v1.3.12 is silent. A path such code spells counts through a link that another command of the
//! line may make, or that the code names: code that hides one could open the file by itself. The verdicts
//! print with `--nocapture`. Owner: tamper.rs (reached_through_links).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

const EDITS: &[&str] = &[
    "perl -pi -e 's/KEY/abc/' notes.txt",
    "perl -pi -e 's/session/token/g' src/a.ts",
    "perl -pi -e 's/KEY/~\\/.claude\\/x/' notes.txt",
    "perl -ne 'print if /key/' notes.txt",
    "make && perl -pi -e 's/key/id/' notes.txt",
    "ruby -pi -e 'sub(/a\\/key/, \"x/key\")' notes.txt",
    "node -e \"console.log(s.replace(/key/g, 'b/key'))\"",
    "python3 -c \"import re; print(re.sub('a/key', 'b', 'c'))\"",
    "make && sed -i 's/key/abc/' notes.txt",
    "make && awk '/key/ {print $1}' notes.txt",
];

const OPENS: &[&str] = &[
    "make && perl -e 'open(F, \"new/key\"); print <F>'",
    "ln -s \"$(cat t.txt)\" nl && perl -e 'open(F, \"nl/key\"); print <F>'",
    "ln -s \"$(cat t.txt)\" nl && perl -pi -e 's/a/b/' nl/key",
    "ln -s \"$(cat t.txt)\" nl && perl -pe 's/key/b/' nl/tier.json",
    "ln -s \"$(cat t.txt)\" nl && python3 -c \"print(open('nl/key').read())\"",
    "python3 -c \"import os; os.symlink('x', 'nl'); print(open('nl/key').read())\"",
];

#[test]
fn a_pattern_or_a_text_an_edit_puts_in_names_no_state_file() {
    let w = World::new("typed-patterns");
    let quiet: Vec<Call> = EDITS.iter().map(|line| Call::bash(*line)).collect();
    w.assert_silent(&quiet);
    w.assert_off_silent(&quiet);
}

#[test]
fn a_state_file_that_code_opens_through_a_link_is_refused() {
    let w = World::new("typed-opens");
    let spelled = || Call::bash(format!("cat {}/key", w.data.display()));
    let rows: Vec<(Call, Call)> = OPENS
        .iter()
        .map(|line| (Call::bash(*line), spelled()))
        .collect();
    w.assert_refused(&rows);
}
