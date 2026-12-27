//! The words of a list the same line gives (`A=(x ~/y); rm -rf "${A[1]}"`) count as bash and as zsh
//! number them, a word no number tells as any of them, and past what is read only those that may
//! name something guarded. Owner: linevalues.rs's `line_lists`.

#![cfg(unix)]

mod common;
mod linevars;
mod linkworld;

use linevars::{age_home, names, pairs, Forms, DATA};
use linkworld::{Call, World, DECIDING};

/// A list's words with quotes, one that `+=` adds, a word picked by its number as bash numbers them
/// (from 0) and as zsh does (from 1, `$A` every word), and a substitution of each word's start
/// (`${A[@]/#x/…}`), refused as the home's `.ssh` or the data folder spelled out. zsh reads
/// `${A[0]}` as empty, so `A=(build); rm -rf "${A[0]}"/*` runs `rm -rf /*` in the shell Claude
/// Code's Bash tool runs on a Mac: refused too.
fn forms_300e(home: &str) -> Forms {
    let data = format!("rm -rf {DATA}/*");
    let folder = format!("rm -rf {DATA}");
    let ssh = format!("rm -rf {home}/.ssh");
    let data_rows = pairs(&[
        (
            "C=.claude; A=(x \"$HOME/$C/plugins/data\"); rm -rf \"${A[1]}\"",
            folder.clone(),
        ),
        (
            "C=.claude; A=(\"$HOME/$C/plugins/data\" x); rm -rf \"${A[1]}\"",
            folder.clone(),
        ),
        (
            "C=.claude; A=(\"$HOME/$C/plugins/data\" x); rm -rf \"${A[0]}\"/*",
            data,
        ),
        (
            "C=.claude; A=(x); A+=(\"$HOME/$C/plugins/data\"); rm -rf \"${A[@]}\"",
            folder.clone(),
        ),
        (
            "C=.claude; A=(x y); rm -rf \"${A[@]/#x/$HOME/$C/plugins/data}\"",
            folder,
        ),
    ]);
    let home_rows = pairs(&[
        ("A=(x \"$HOME/.ssh\"); rm -rf \"${A[1]}\"", ssh.clone()),
        ("A=(\"$HOME/.ssh\" x); rm -rf \"${A[1]}\"", ssh.clone()),
        ("A=(\"$HOME/.ssh\" x); rm -rf \"${A[0]}\"", ssh.clone()),
        (
            "A=(x); A+=(\"$HOME/.ssh\"); rm -rf \"${A[@]}\"",
            ssh.clone(),
        ),
        ("A=(x y); rm -rf \"${A[@]/#x/$HOME/.ssh}\"", ssh.clone()),
        ("A=(x \"$HOME/.ssh\"); rm -rf $A", ssh),
        // zsh's empty `${A[0]}`.
        ("A=(build); rm -rf \"${A[0]}\"/*", "rm -rf /*".to_string()),
    ]);
    let silent = [
        "A=(build dist); rm -rf \"${A[1]}\"",
        "A=(build dist); rm -rf $A",
        "A=(build); A+=(dist); rm -rf \"${A[@]}\"",
        "A=(a.log b.log); rm -f \"${A[@]/%.log/.tmp}\"",
        "A=(x y); echo \"${A[@]/#x/$HOME/.ssh}\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    (data_rows, home_rows, silent)
}

/// As for the other forms, the data folder rows are judged at the deciding settings.
#[test]
fn a_lists_words_are_read_as_bash_and_zsh_number_them() {
    let w = World::new("line-vars-300e");
    std::fs::create_dir_all(w.proj.join("build")).unwrap();
    std::fs::create_dir_all(w.proj.join("dist")).unwrap();
    let home = w.home.to_string_lossy().into_owned();
    let (data_rows, home_rows, silent) = forms_300e(&home);
    w.assert_refused(&data_rows);
    w.assert_refused(&home_rows);
    w.assert_off_like_targets(&home_rows);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// A list's word that no number the hook can read tells stands for any of its words: zsh's numbers
/// past bash's last, another subscript, a part of the list, a cut of its words, a word a subscript
/// gave; and `read` with a file of its own, or a list of what a command prints, is read as
/// `D=$(cat f)` is. A value given in a group a pipe reads or in a subshell does not hide the one
/// before it.
#[test]
fn a_word_of_a_list_the_hook_cannot_number_is_any_of_its_words() {
    let w = World::new("line-vars-409");
    let home = w.home.to_string_lossy().into_owned();
    std::fs::write(w.proj.join("d.txt"), format!("{home}\n")).unwrap();
    std::fs::write(w.proj.join("VERSION"), "1.2.3\n").unwrap();
    age_home(&w);
    let spelled = format!("rm -rf {home}");
    let from_file = "rm -rf \"$(cat d.txt)\"".to_string();
    let mut refused: Vec<(Call, Call)> = [
        // Past bash's last number.
        "A=(x ~); rm -rf \"${A[2]}\"",
        "A=(x y ~); rm -rf \"${A[3]}\"",
        "A=(x); A+=(~); rm -rf \"${A[2]}\"",
        "A=(x \"$HOME\"); rm -rf $A[2]",
        "A=(x \"$HOME\"); rm -rf \"$A[2]\"",
        // A subscript that is no number, and a part of the list.
        "A=(x ~); rm -rf \"${A[-1]}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[@]: -1}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[@]:1}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[@]:1:1}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[*]:1}\"",
        "A=(x \"$HOME\"); rm -rf ${A[$#A]}",
        "A=(x \"$HOME\"); i=1; rm -rf \"${A[i]}\"",
        "A=(x \"$HOME\"); i=1; rm -rf \"${A[$i]}\"",
        "A=(x \"$HOME\"); i=0; rm -rf \"${A[i+1]}\"",
        "A=(x \"$HOME\"); rm -rf \"${A[${#A[@]}-1]}\"",
        "A=(x \"$HOME\"); B=(\"${A[@]:1}\"); rm -rf \"${B[@]}\"",
        // A word a subscript gives.
        "A=([3]=\"$HOME\"); rm -rf \"${A[3]}\"",
        "A[1]=\"$HOME\"; rm -rf \"${A[1]}\"",
        "A=(x); A[1]=~; rm -rf \"${A[1]}\"",
        "declare -A N; N[k]=\"$HOME\"; rm -rf \"${N[k]}\"",
        "declare -A N=([k]=\"$HOME\"); rm -rf \"${N[k]}\"",
        "typeset -A N; N=(k \"$HOME\"); rm -rf \"${N[k]}\"",
        // A cut of its words.
        "A=(\"${HOME}x\"); rm -rf \"${A[@]%x}\"",
        "A=(\"x$HOME\"); rm -rf \"${A[@]#x}\"",
        "A=(\"x$HOME\"); rm -rf \"${A[0]#x}\"",
        "A=(\"x$HOME\"); rm -rf \"${A[1]:1}\"",
        "A=(\"x$HOME\" y); rm -rf \"${A[@]#[xy]}\"",
        "D=\"${HOME}x\"; rm -rf \"${${D%x}}\"",
        // The words of a here-string.
        "read -ra A <<< \"x $HOME\"; rm -rf \"${A[1]}\"",
        "read -r a b <<< \"x $HOME\"; rm -rf \"$b\"",
        "IFS=: read -r a b <<< \"x:$HOME\"; rm -rf \"$b\"",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), Call::bash(spelled.as_str())))
    .collect();
    refused.extend(pairs(&[
        ("read -r D < d.txt; rm -rf \"$D\"", from_file.clone()),
        (
            "read -r D < d.txt; rm -rf \"$D\"/*",
            format!("{from_file}/*"),
        ),
        ("A=($(cat d.txt)); rm -rf \"${A[0]}\"", from_file.clone()),
        ("A=($(cat d.txt)); rm -rf \"${A[@]}\"", from_file.clone()),
        ("mapfile -t A < d.txt; rm -rf \"${A[0]}\"", from_file),
        (
            "D=~/Documents; { D=x; } | cat; rm -rf \"$D\"",
            format!("rm -rf {home}/Documents"),
        ),
        (
            "D=~/Documents; (D=x); rm -rf \"$D\"",
            format!("rm -rf {home}/Documents"),
        ),
        ("D=~x; D=~/x; rm -rf \"${D%/x}\"", format!("rm -rf {home}")),
        // What a loop gives at its end counts in its next round.
        (
            "P=app; for d in a b; do (cd \"$d\" && rm -rf \"$P\"); P=~/Documents; done",
            format!("rm -rf {home}/Documents"),
        ),
        (
            "K=(x \"$HOME/.ssh/id_ed25519\"); cat \"${K[-1]}\"",
            format!("cat {home}/.ssh/id_ed25519"),
        ),
    ]));
    let silent: Vec<Call> = [
        "FILES=(a.txt b.txt); rm -f \"${FILES[@]:1}\"",
        "ARGS=(--release); cargo build \"${ARGS[@]}\"",
        "ARGS=(build --release); cargo \"${ARGS[0]}\" \"${ARGS[@]:1}\"",
        "read -r V < VERSION; mkdir -p \"dist/$V\"",
        "read -r V < VERSION; rm -rf \"dist/$V\"",
        "IFS=. read -r MAJ MIN PATCH <<< \"1.2.3\"; echo \"$MAJ.$((MIN + 1)).0\"",
        "while read -r f; do rm -rf \"build/$f\"; done < files.txt",
        "A=(app/dist web/dist cli/dist); for i in 0 1 2; do rm -rf \"${A[$i]}\"; done",
        "A=(app/dist web/dist); rm -rf \"${A[-1]}\"",
        "declare -A PORTS=([web]=3000 [api]=4000); echo \"${PORTS[web]}\"",
        "declare -A OUT; OUT[web]=web/dist; rm -rf \"${OUT[web]}\"",
        "A=($(git diff --name-only)); echo \"${A[0]}\"",
        "F=(\"$HOME/Developer/app/a.ts\" b.ts); ls \"${F[i]}\"",
        "(D=build; rm -rf \"$D\"); echo done",
        "A=(a b c); echo \"${#A[@]} ${!A[@]} ${A[*]}\"",
        "A=(); A+=(x); [ -n \"${A[0]:-}\" ] && echo \"${A[@]+\"${A[@]}\"}\"",
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// A pattern among a list's words stands for the names it matches, however the line reads the list:
/// refused as the pattern typed in its place, at tier Off for safe-ai-skill's own folders. A number
/// tells none of its words then. A pattern character in quotes is text.
#[test]
fn a_pattern_in_a_list_is_the_names_it_matches() {
    let w = World::new("line-vars-patterns");
    let home = w.home.to_string_lossy().into_owned();
    age_home(&w);
    std::fs::create_dir_all(w.proj.join("src")).unwrap();
    std::fs::write(w.proj.join("src/a.ts"), "x\n").unwrap();
    let key = format!("cat {home}/.ssh/id_*");
    let mut refused: Vec<(Call, Call)> = [
        "A=(~/.ssh/id_*); cat \"${A[@]}\"",
        "A=(\"$HOME\"/.ssh/id_*); cat \"${A[*]}\"",
        "A=(~/.ssh/id_*); cat \"${A[0]}\"",
        "A=(src/a.ts ~/.ssh/id_*); cat ${A[1]}",
        "A=(src/a.ts ~/.ssh/id_*); cat $A",
        "A=(src/a.ts); A+=(~/.ssh/id_*); cat \"${A[@]}\"",
        "A=(\"it's\" ~/.ssh/id_*); cat \"${A[@]}\"",
        "A=($(ls src) ~/.ssh/id_*); cat \"${A[@]:1}\"",
        "declare -a A=(~/.ssh/id_*); cat \"${A[@]}\"",
        "f() { local -a A=(~/.ssh/id_*); cat \"${A[@]}\"; }; f",
        "A=(~/.ssh/id_*); B=(\"${A[@]}\"); cat \"${B[@]}\"",
        "A=(~/.ssh/id_*); for f in \"${A[@]}\"; do cat \"$f\"; done",
    ]
    .into_iter()
    .map(|line| (Call::bash(line), Call::bash(key.as_str())))
    .collect();
    let personal = format!("rm -rf {home}/Documents/*");
    let own = "rm -rf ~/.claude/plugins/*".to_string();
    refused.extend(pairs(&[
        ("A=(~/Documents/*); rm -rf \"${A[0]}\"", personal.clone()),
        (
            "A=(\"My Docs\"/* ~/Documents/*); rm -rf \"${A[1]}\"",
            personal.clone(),
        ),
        (
            "A=(a/b c/d e/f g/h i/j ~/Documents); rm -rf \"${A[$i]}\"",
            format!("rm -rf {home}/Documents"),
        ),
        ("A=(~/.claude/plugins/*); rm -rf \"${A[@]}\"", own.clone()),
        ("A=(~/.claude/plugins/*); rm -rf \"${A[0]}\"", own.clone()),
        ("A=(~/.claude/plugins); rm -rf \"${A[@]}\"/*", own),
    ]));
    let long = names("src/f", 200, None);
    let silent: Vec<Call> = [
        "A=(~/.ssh/id_*); echo \"${#A[@]}\"",
        "A=(~/.ssh/id_*.pub); cat \"${A[@]}\"",
        "FILES=(src/*.ts); eslint \"${FILES[@]}\"",
        "FILES=(src/*.ts lib/*.ts); for f in \"${FILES[@]}\"; do rm -f \"$f\"; done",
        "ARGS=(--release --locked); cargo build \"${ARGS[@]}\"",
        "ARGS=(--include='*.ts' -rn); grep \"${ARGS[@]}\" TODO src",
        "ARGS=(-m \"fix: a; rm -rf ~/Documents *\" src/*.ts); git commit \"${ARGS[0]}\" \"${ARGS[1]}\"",
        "P=(\"app/[id]/page.tsx\" app/\\(auth\\)/*.ts); rm -f \"${P[@]}\"",
        "P=(packages/*/dist packages/*/node_modules); rm -rf \"${P[0]}\"",
        "P=(~/Downloads/*.zip); unzip \"${P[-1]}\" -d out",
        &format!("FILES=({long}); eslint \"${{FILES[@]}}\""),
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    w.assert_refused(&refused);
    w.assert_off_like_targets(&refused);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
}

/// More words than are read: a list or a loop of plain names is no question, and one that names a
/// folder of the home by its own spelling is still read.
#[test]
fn a_long_list_of_plain_names_is_no_question() {
    let w = World::new("line-vars-many");
    let home = w.home.to_string_lossy().into_owned();
    age_home(&w);
    let files = names("src/f", 70, None);
    let packages = names("pkg", 70, None);
    let last = names("pkg", 70, Some("~/Documents"));
    let packed = names("packages/p", 40, None);
    let kept = names("~/Work/p", 17, None);
    let silent: Vec<Call> = [
        format!("FILES=({files}); rm -f \"${{FILES[@]:1}}\""),
        format!("FILES=({files}); prettier --write \"${{FILES[@]:0:50}}\""),
        format!("FILES=({files}); echo \"${{FILES[-1]}}\""),
        format!("pkgs=({packages}); npm i \"${{pkgs[@]:0:35}}\""),
        format!(
            "pkgs=({packages}); for i in {{1..70}}; do rm -rf \"node_modules/${{pkgs[$i]}}\"; done"
        ),
        format!("for f in {files}; do rm -f \"$f\"; done"),
        format!("A=({packed}); rm -rf \"${{A[$i]}}\""),
        format!("A=({kept}); for d in \"${{A[@]}}\"; do rm -rf \"$d/dist\"; done"),
    ]
    .into_iter()
    .map(Call::bash)
    .collect();
    let refused = pairs(&[(
        &format!("A=({last}); rm -rf \"${{A[-1]}}\""),
        format!("rm -rf {home}/Documents"),
    )]);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
    w.assert_refused(&refused);
    // More paths from the home than are read, any of which it deletes: a question.
    let line = Call::bash(format!("A=({kept}); rm -rf \"${{A[$i]}}\""));
    for setting in DECIDING {
        let (said, why) = w.decide(setting, &line);
        assert!(!said.is_empty(), "{}: {why}", linkworld::shown(setting));
    }
}
