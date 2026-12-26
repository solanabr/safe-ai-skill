//! Shell spellings that make a command out of parts: zsh's expansion forms, a brace list in the
//! program's place, `PS4`, aliases, associative arrays and bash 5.3's `${ …; }`. Where the parser
//! can read the form, the command it makes is judged as if it stood on the line. Where it cannot,
//! the line asks (a deny at High), whatever the command is.
//!
//! Commands are only ever fed to the hook as strings.

mod common;

use common::{BashWorld, Tier};

const TO: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

/// Commands with the decision each has when it is typed at Relaxed.
const PLAIN: &[(&str, &str)] = &[
    ("solana transfer TO 5 -um", "deny"),
    ("spl-token burn TO 1 -um", "deny"),
    ("cat ~/.ssh/id_rsa", "deny"),
    ("gh repo delete o/r --yes", "deny"),
    ("docker run -v /:/h alpine", "ask"),
    ("npm test", ""),
    ("solana balance -um", ""),
];

/// A home with an SSH key and a project on devnet.
fn world(tag: &str) -> BashWorld {
    let w = BashWorld::new(tag);
    std::fs::create_dir_all(w.home.join(".ssh")).unwrap();
    std::fs::write(w.home.join(".ssh/id_rsa"), "x\n").unwrap();
    std::fs::write(
        w.proj.join("Anchor.toml"),
        "[provider]\ncluster = \"devnet\"\n",
    )
    .unwrap();
    w
}

/// Every [`PLAIN`] command in place of `CMD` in each form has its own decision at Relaxed.
fn same_as_plain(tag: &str, forms: &[&str]) {
    let w = world(tag);
    let mut wrong = Vec::new();
    for (command, want) in PLAIN {
        for form in std::iter::once(&"CMD").chain(forms) {
            let line = form.replace("CMD", command).replace("TO", TO);
            let got = w.verdict(Tier::Relaxed, &line);
            if got != *want {
                wrong.push(format!("want {want:?}, got {got:?}: {line}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Every [`PLAIN`] command in place of `CMD` in each form asks at Relaxed and Medium and is denied
/// at High: the gate cannot read all of what the form runs. One that is denied as typed may be
/// denied there too, where a reading of the line shows it (a list's element).
fn unread(tag: &str, forms: &[&str]) {
    let w = world(tag);
    let mut wrong = Vec::new();
    for (command, plain) in PLAIN {
        for form in forms {
            let line = form.replace("CMD", command).replace("TO", TO);
            for (tier, want) in [
                (Tier::Relaxed, "ask"),
                (Tier::Medium, "ask"),
                (Tier::High, "deny"),
            ] {
                let got = w.verdict(tier, &line);
                if got != want && !(got == "deny" && *plain == "deny") {
                    wrong.push(format!("{tier:?}: want {want:?}, got {got:?}: {line}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Fails with every command whose decision at Relaxed is not `want`.
fn expect(tag: &str, want: &str, commands: &[&str]) {
    let commands: Vec<String> = commands.iter().map(|c| c.replace("TO", TO)).collect();
    world(tag).expect(Tier::Relaxed, want, &commands);
}

#[test]
fn zsh_splitting_and_its_process_substitution_are_read() {
    same_as_plain(
        "zsh-read",
        &[
            "X='CMD'; $=X",
            "X='CMD'; ${=X}",
            "X='CMD'; ${~X}",
            "cat =(CMD)",
            "diff =(CMD) =(npm test)",
        ],
    );
}

#[test]
fn zsh_forms_that_run_code_the_gate_cannot_read_ask() {
    unread(
        "zsh-unread",
        &[
            "x='$(CMD)'; echo ${(e)x}",
            "x='$(CMD)'; y=\"${(e)x}\"",
            "x='`CMD`'; echo ${(%e)x}",
            "echo *(e:'CMD':)",
            "ls -d **/*(.e{'CMD'})",
            "echo *(+f)",
            "X='CMD'; ${(z)X}",
            "X='CMD'; \"${(@)X}\"",
            // zsh splits these inside double quotes too.
            "X='CMD'; \"${=X}\"",
            "X='CMD'; \"$=X\"",
        ],
    );
    // Flags that only shape words, and glob qualifiers that run nothing, have no opinion.
    expect(
        "zsh-quiet",
        "",
        &[
            "echo ${(j:,:)arr}",
            "print -l ${(f)lines}",
            "echo ${(s:e:)x}",
            "echo ${(U)name}",
            "ls -d *(/)",
            "ls *(.om[1])",
            "rm -f *(.L0)",
            "ls *(u:steve:)",
            "a=(1 2); echo $a",
            "echo a=(b)",
            "X='npm test'; $=X",
        ],
    );
}

#[test]
fn zsh_short_loops_and_conditions_run_their_body() {
    // zsh runs the command after `for ((…))` and after a `[[ … ]]` test as the body.
    same_as_plain(
        "short-forms",
        &[
            "for ((i=0;i<1;i++)) CMD",
            "for ((i=0; i<1; i++)) CMD",
            "for ((i=0;i<1;i++)) do CMD; done",
            "for ((i=0;i<1;i++)) (CMD)",
            "if [[ -n a ]] CMD",
            "if [[ -n a ]] (CMD)",
            "if [[ a < b ]] CMD",
            "if [[ -n a || -z b ]] CMD",
            "if ! [[ -z a ]] CMD",
            "if [[ -n a ]] && [[ -n b ]] CMD",
            "if [[ -n a ]] then CMD; fi",
            "if true; then if [[ -n a ]] CMD; fi",
            "while [[ -n a ]] do CMD; break; done",
            "until [[ -n a ]] CMD",
            "f() { if [[ -n a ]] CMD; }; f",
        ],
    );
    expect(
        "short-forms-quiet",
        "",
        &[
            "for ((i=0;i<3;i++)); do echo $i; done",
            "for ((i=0;i<3;i++)) echo $i",
            "if [[ -f Cargo.toml ]] cargo --version",
            "[[ -n a ]] && npm test",
            "if [[ $x == y ]]; then npm test; fi",
            "[[ $x =~ ^(a|b)$ ]] && echo y",
        ],
    );
}

#[test]
fn a_process_substitution_in_an_unquoted_expansion_runs() {
    // bash runs `<(…)` and `>(…)` in the words of an unquoted `${…}`, zsh `=(…)`.
    same_as_plain(
        "braced-procsub",
        &[
            "cat ${x:-<(CMD)}",
            "cat ${x-<(CMD)}",
            "x=1; cat ${x:+<(CMD)}",
            "cat ${x:=<(CMD)}",
            "x=abc; echo ${x#<(CMD)}",
            "echo ${x:->(CMD)}",
            "echo ${x:-${y:-<(CMD)}}",
            "cat ${x:-=(CMD)}",
            "y=${x:-<(CMD)}",
        ],
    );
    expect(
        "braced-procsub-quiet",
        "",
        &[
            "echo \"${x:-<(npm test)}\"",
            "echo ${x:-'<(npm test)'}",
            "echo ${x:=(a b)}",
            "diff <(npm test) ${x:-<(npm test)}",
        ],
    );
}

#[test]
fn a_value_whose_subscript_runs_a_command_counts_as_running_it() {
    // bash expands the subscripts in a value that its arithmetic reads (`$((x))`, `let x`,
    // `[[ x -eq 0 ]]`, `${a[x]}`), so `x='a[$(cmd)]'` runs `cmd` there.
    same_as_plain(
        "arith-subscript",
        &[
            "x='a[$(CMD)]'; echo $((x))",
            "x='a[$(CMD)]'; (( x ))",
            "x='a[$(CMD)]'; echo $[x]",
            "x='a[$(CMD)]'; let x",
            "x='a[`CMD`]'; echo $((x+1))",
            "x='a[$(CMD)]'; y=x; echo $((y))",
            "x='a[$(CMD)]'; [[ x -eq 0 ]]",
            "x='b[$(CMD)]'; a=(1 2); echo ${a[x]}",
            "x='a[\"$(CMD)\"]'; echo $((x))",
            "x='a[b[$(CMD)]]'; echo $((x))",
            "x=\"a[\\$(CMD)]\"; echo $((x))",
            "x+='a[$(CMD)]'; echo $((x))",
            "export x='a[$(CMD)]'; echo $((x))",
            "declare x='a[$(CMD)]'; echo $((x))",
            "x=('a[$(CMD)]'); echo $((x[0]))",
            "for x in 'a[$(CMD)]'; do echo $((x)); done",
            "read x <<< 'a[$(CMD)]'; echo $((x))",
            "printf -v x '%s' 'a[$(CMD)]'; echo $((x))",
        ],
    );
    expect(
        "arith-subscript-quiet",
        "",
        &[
            "x='a[1]'; echo $((x))",
            "n=$(wc -l < f); echo $((n+1))",
            "tag=\"build[$(git rev-parse --short HEAD)]\"; echo \"$tag\"",
            "i=0; a=(1 2); echo ${a[i]}",
            "x='[1,2,3]'; echo \"$x\"",
        ],
    );
}

#[test]
fn a_brace_list_in_the_programs_place_is_the_command_it_makes() {
    // Each `{a,b,…}` here stands for `CMD`, split at its blanks.
    let w = world("brace-program");
    let mut wrong = Vec::new();
    for (command, want) in PLAIN {
        let spelled = command.replace("TO", TO);
        let words: Vec<&str> = spelled.split(' ').collect();
        let (program, rest) = words.split_at(2.min(words.len()));
        for line in [
            format!("{{{}}}", words.join(",")),
            format!("{{{}}} {}", program.join(","), rest.join(" ")),
            format!("{{{},}} {}", program.join(","), rest.join(" ")),
            format!("time {{{}}}", words.join(",")),
        ] {
            let got = w.verdict(Tier::Relaxed, &line);
            if got != *want {
                wrong.push(format!("want {want:?}, got {got:?}: {line}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    // Brace lists that make harmless arguments, a group and a named descriptor have no opinion.
    expect(
        "brace-quiet",
        "",
        &[
            "mkdir -p dir/{a,b,c}",
            "cp a.txt{,.bak}",
            "echo {a,b}",
            "ls src/*.{js,ts}",
            "{ echo a; echo b; } > out.txt",
            "exec {fd}>/dev/null",
            "'{gh,repo,delete,o/r,--yes}'",
        ],
    );
}

#[test]
fn brace_lists_among_the_arguments_are_the_words_they_make() {
    // bash and zsh expand each brace list among a command's words before it runs.
    expect(
        "brace-args",
        "deny",
        &[
            "gh {repo,delete} o/r --yes",
            "gh repo {delete,} o/r --yes",
            "gh {repo,{delete,}} o/r --yes",
            "gh repo delete {o/r,--yes}",
            "nice gh {repo,delete} o/r --yes",
            "solana {transfer,TO} 5 -um",
            "solana transfer TO 5 {-um,}",
            "spl-token {burn,TO} 1 -um",
            "cat {~/.ssh/id_rsa,x}",
            "cat ~/.ssh/{id_rsa,config}",
        ],
    );
    expect(
        "brace-args-quiet",
        "",
        &[
            "mkdir -p p/{a,b,c}/{d,e,f,g}/{h,i,j,k,l,m}",
            "touch file{1..3}.txt",
            "echo {1..200}",
            "git log --format='{a,b}'",
            "echo \"{gh,repo,delete}\" o/r",
        ],
    );
    // A list the parser does not expand asks, and is denied at High.
    let w = world("brace-bomb");
    let mut wrong = Vec::new();
    for line in [
        format!("echo {}", "{a,b}".repeat(9)),
        format!("gh {{repo,delete}}{} o/r --yes", "{,}".repeat(9)),
        format!("echo {}", "{a,b}".repeat(2000)),
    ] {
        for (tier, want) in [(Tier::Relaxed, "ask"), (Tier::High, "deny")] {
            let got = w.verdict(tier, &line);
            if got != want {
                let shown: String = line.chars().take(60).collect();
                wrong.push(format!("{tier:?}: want {want:?}, got {got:?}: {shown}"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn a_value_the_shell_expands_later_runs_its_substitutions() {
    same_as_plain(
        "expanded-later",
        &[
            "PS4='$(CMD)'; set -x; true",
            "export PS4='+ `CMD` '; set -x; npm test",
            "PS4='$(CMD)' bash -xc true",
            "PROMPT4='$(CMD)'; set -x; true",
            "BASH_ENV='$(CMD)' bash -c true",
            "env BASH_ENV='$(CMD)' bash script.sh",
        ],
    );
    expect(
        "expanded-later-quiet",
        "",
        &[
            "PS4='+ ${BASH_SOURCE}:${LINENO}: '; set -x; npm test",
            "PS4='+ $(date +%s) '; set -x; npm test",
            "BASH_ENV=~/.bashrc.ci bash -c 'npm test'",
        ],
    );
}

#[test]
fn bash_5_3_substitutions_run_their_commands() {
    same_as_plain(
        "funsub",
        &[
            "x=${ CMD; }",
            "x=${\tCMD; }",
            "echo \"${ CMD; }\"",
            "x=${| CMD; }",
            "x=${\nCMD\n}",
        ],
    );
    expect(
        "funsub-quiet",
        "",
        &["x=${ date; }; echo $x", "echo ${#x} ${x:-a} ${x// /_}"],
    );
}

#[test]
fn an_alias_the_line_defines_is_the_command_it_stands_for() {
    same_as_plain(
        "alias",
        &[
            "shopt -s expand_aliases\nalias k='CMD'\nk",
            "alias k='CMD'\nk",
            "alias k='CMD'; k",
            "alias -- k='CMD'\nk",
            "alias a=x k='CMD'\nk",
            "alias k=\"CMD\"\nif true; then k; fi",
            "alias k='true; CMD'\nk",
        ],
    );
    // The arguments of a call follow the alias's words.
    expect(
        "alias-args",
        "deny",
        &["alias g='gh repo'\ng delete o/r --yes"],
    );
    expect(
        "alias-quiet",
        "",
        &[
            "alias ll='ls -la'; ll",
            "alias gs='git status'\ngs",
            "alias k='gh repo delete o/r --yes'\n'k'",
            "alias k='k --version'\nk",
            "alias",
            "alias ll",
        ],
    );
}

#[test]
fn zsh_global_aliases_and_aliases_ending_in_a_blank_are_read() {
    // A zsh global alias stands for its text wherever it is a word; an alias whose text ends in a
    // blank makes the next word an alias too.
    same_as_plain(
        "alias-forms",
        &[
            "alias -g X='; CMD'\necho hi X",
            "alias -g X='; CMD'; echo hi X",
            "alias -g X='CMD'\nX",
            "alias -g -- X='; CMD'\necho X",
            "alias -g X='| sh'\necho 'CMD' X",
            "alias -g X=Y; alias -g Y='; CMD'\necho X",
            "alias e='echo ' k='; CMD'\ne k",
            "alias a='echo ' b='echo ' c='; CMD'\na b c",
            "alias s='nice ' k='CMD'\ns k",
        ],
    );
    expect(
        "alias-forms-quiet",
        "",
        &[
            "alias -g L='| head'\nls L",
            "alias -g X='; gh repo delete o/r --yes'\necho 'X' \"X\" \\X",
            "alias e='echo' k='; gh repo delete o/r --yes'\ne k",
            "alias -g G='gh repo delete o/r --yes'\necho G",
            "alias k='k; npm test'\nk",
        ],
    );
}

#[test]
fn an_array_element_run_as_code_asks() {
    unread(
        "element",
        &[
            "declare -A m; m[x]='CMD'; eval \"${m[x]}\"",
            "typeset -A m; m[x]='CMD'\neval \"${m[x]}\"",
            "declare -A m=([x]='CMD'); eval \"${m[x]}\"",
            "a[0]='CMD'; eval \"${a[0]}\"",
            "declare -A m; m[x]='CMD'; bash -c \"${m[x]}\"",
            "declare -A m; m[x]='CMD'; ${m[x]}",
        ],
    );
    expect(
        "element-quiet",
        "",
        &[
            "declare -A m; m[a]=1; echo ${m[a]}",
            "a=(x y); echo \"${a[0]}\"",
            "eval \"${PIPESTATUS[0]}\"",
        ],
    );
}
