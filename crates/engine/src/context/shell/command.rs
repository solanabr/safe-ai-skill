use crate::context::{sets_unseen, Argv};
use crate::gates::{linevalues, secretpath};

use super::carriers::{self, Carried, Runs as CarriedRuns};
use super::family::{note_config_var, runs_project_script};
use super::inline::{self, Language, Runs};
use super::launchers::{
    env_split_string, finish_carried, launch, local_commands, long_option, only_checks,
    runs_applet, wrapper_len, xargs_arg_files, SSH_VALUES, WRAPPERS,
};
use super::lexer::runs_element;
use super::output::{
    decoded_script, emitted, holds_decoded, printed_program, printf_text, resolve,
};
use super::variables::{self, Code, Line};
use super::written::{self, executed, By};
use super::{
    assignment_name, base_name, brace_words, elsewhere, functions, interpreter_at, is_interpreter,
    is_reserved, literal_words, mentions_family, opaque, opaque_code, opaque_script, opaque_shell,
    parse_into, parse_perhaps, reads_code, runs_family, settled, shell_args, shell_script, unread,
    xargs, Alias, Lexer, Output, Parsed, Pending, Reads, Redirection, ShellInput, SimpleCommand,
    Stdin, Step, Streams, Text, Word, FAMILY, LAUNCHERS, RESERVED, SHELLS,
};
use crate::gates::gitguard;

/// Most scripts made of the line's variables ([`run_script`]); a line with more counts as nested too
/// deep.
const MAX_SCRIPTS: usize = 512;

/// The alias of the line that `words` start with: the name spelled out and unquoted, as bash and zsh
/// expand one, and not one this command expands already or whose text is being read.
fn alias_of(out: &Parsed, words: &[Word], expanded: &[String]) -> Option<Alias> {
    let first = words.first().filter(|w| !w.quoted && !w.dynamic)?;
    if expanded.contains(&first.text) || out.expanding.contains(&first.text) {
        return None;
    }
    let mut defined = out.aliases.iter().rev();
    defined.find(|alias| alias.name == first.text).cloned()
}

/// Where among the arguments of `words` a zsh global alias of the line stands, and the alias.
fn global_alias_at(out: &Parsed, words: &[Word], expanded: &[String]) -> Option<(usize, Alias)> {
    (1..words.len()).find_map(|at| {
        let alias = alias_of(out, words.get(at..)?, expanded).filter(|alias| alias.global)?;
        Some((at, alias))
    })
}

/// Whether `name` may name an alias.
fn is_alias_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(|c: char| c.is_whitespace() || "/$`'\"\\=;&|<>()".contains(c))
}

/// Read `script`, shell code that a command is given as a word, with what its command substitutions
/// print and the variables the line sets in place. Returns that code: what is open in it is left for
/// the gates to read. A script that a decoder printed is listed in [`Parsed::decoded`] as well: the line
/// doesn't show its text to a gate that looks there.
fn run_script(out: &mut Parsed, script: &Word, subs: &[(String, Output)], depth: usize) -> Code {
    let subshell = std::mem::take(&mut out.subshell);
    let same_shell = std::mem::take(&mut out.same_shell);
    let mut codes = variables::scripts(out, script, subs);
    let open = codes.iter().any(|code| code.open);
    let decoded = holds_decoded(script, subs);
    if script.dynamic {
        out.scripts_read = out.scripts_read.saturating_add(codes.len());
    }
    if out.scripts_read > MAX_SCRIPTS {
        // One value of a variable may run the others (`for x in 'eval "$x"' …`).
        out.unparseable = true;
        out.too_deep = true;
    } else if open {
        // With the substitutions as written.
        let resolved = resolve(&script.text, subs);
        let text = variables::in_place(out, resolved.text().unwrap_or_default());
        codes = vec![Code { text, open }];
    } else {
        // The line does not spell out what a substitution prints.
        out.opaque |= subs
            .iter()
            .any(|(spelling, _)| script.text.contains(spelling));
        for code in &codes {
            out.subshell = subshell;
            // One text runs in this shell; of several the shell may get, none is known to.
            out.same_shell = same_shell && codes.len() == 1;
            if codes.len() == 1 {
                parse_into(&code.text, depth + 1, true, out);
            } else {
                parse_perhaps(&code.text, depth + 1, out);
            }
        }
        if script.dynamic {
            // The line doesn't show it to a gate that reads the text.
            let texts = codes.iter().map(|code| code.text.clone());
            out.opaque_shell_scripts.extend(texts);
        }
    }
    if decoded {
        let script = |code: &Code| (!code.open).then(|| code.text.clone());
        out.decoded.extend(codes.iter().map(script));
    }
    let texts: Vec<&str> = codes.iter().map(|code| code.text.as_str()).collect();
    Code {
        text: texts.join("\n"),
        open,
    }
}

/// Read a script that is NOT a word of any [`SimpleCommand`] ([`run_script`], [`opaque_script`]).
pub(super) fn run_line(
    out: &mut Parsed,
    line: &Word,
    subs: &[(String, Output)],
    depth: usize,
) -> bool {
    let code = run_script(out, line, subs, depth);
    if code.open {
        opaque_script(out, &code.text, depth);
    }
    code.open
}

/// Record that an executor runs `output` ([`runs_producer`]), noting when it holds a command
/// substitution's output the parser cannot resolve ([`Parsed::substituted_code`]).
pub(super) fn runs_output(out: &mut Parsed, output: Option<&Output>, depth: usize) {
    if let Some(output) = output {
        if let Output::Decoded(script) = output {
            out.decoded.push(script.clone());
        }
        out.substituted_code |= output.substituted();
        runs_producer(out, output.text(), depth);
    }
}

/// Record that a shell runs what it finds on its standard input: the text, or else what the commands
/// write that the line shows.
fn runs_pipe(out: &mut Parsed, stdin: &Stdin, depth: usize) {
    executed(out, By::Shell, Some(&stdin.from));
    written::read_back(out, &stdin.from, false, depth);
    match stdin.text.text() {
        Some(_) => out.opaque = true,
        None => opaque(out, &stdin.from),
    }
    runs_output(out, Some(&stdin.text), depth);
}

/// Record that a command runs, as `reads` says, what it finds on its standard input and its
/// here-strings, whose command substitutions print `subs`.
pub(super) fn runs_input(
    out: &mut Parsed,
    reads: Reads,
    stdin: Option<&Stdin>,
    herestrings: &[Word],
    subs: &[(String, Output)],
    depth: usize,
) {
    match reads {
        Reads::Data => {}
        Reads::Interpreter(language) => {
            if let Some(stdin) = stdin {
                executed(out, By::Interpreter, Some(&stdin.from));
                reads_code(out, language, &stdin.text);
            }
            for here in herestrings {
                opaque_code(out, language, &here.text);
                out.stdin_code.push(here.text.clone());
            }
        }
        Reads::Elsewhere(place) => {
            let texts = herestrings.iter().map(|w| Output::Text(w.text.clone()));
            for given in texts.chain(stdin.map(|stdin| stdin.text.clone())) {
                elsewhere::runs_output(out, place, &given, depth);
            }
        }
        Reads::Shell | Reads::Lines => {
            if let Some(stdin) = stdin {
                runs_pipe(out, stdin, depth);
            }
            for here in herestrings {
                runs_herestring(out, here, subs, depth);
            }
        }
    }
}

/// A here-string a shell or `source` runs as its script ([`run_line`]).
fn runs_herestring(out: &mut Parsed, here: &Word, subs: &[(String, Output)], depth: usize) {
    let open = run_line(out, here, subs, depth);
    out.substituted_code |= open && resolve(&here.text, subs).substituted();
}

/// Finish one simple command ([`record_command`]), with everything it runs in its directory.
pub(super) fn finish_command(
    pending: Pending,
    indirect: bool,
    depth: usize,
    out: &mut Parsed,
) -> Reads {
    let before = out.moved;
    out.moved |= pending.moved;
    let reads = record_command(pending, indirect, depth, out);
    out.moved = before;
    reads
}

/// What a shell or an interpreter that `xargs` runs makes of the input: a script when its code option
/// has none of its own (`xargs -0 sh -c`, `xargs -I{} sh -c '{}'`).
fn script_from_input(words: &[Word]) -> Reads {
    let Some((first, args)) = words.split_first() else {
        return Reads::Data;
    };
    let program = base_name(&first.text);
    let code = |w: &Word| match SHELLS.contains(&program.as_str()) {
        true => w.text.starts_with('-') && w.text.ends_with('c'),
        false => matches!(w.text.as_str(), "-c" | "-e" | "--eval"),
    };
    let Some(at) = args.iter().position(code) else {
        return Reads::Data;
    };
    let placeholder = |script: &Word| {
        let script = script.text.trim().trim_start_matches("eval ");
        matches!(
            script.trim_matches('"'),
            "{}" | "%" | "$0" | "$1" | "$@" | "$*"
        )
    };
    match args.get(at.saturating_add(1)).is_none_or(placeholder) {
        true if SHELLS.contains(&program.as_str()) => Reads::Shell,
        true => Reads::Interpreter(Language::of(&program)),
        false => Reads::Data,
    }
}

/// Strip, classify and record one simple command. Returns what it reads from its standard
/// input (so a here-document on its line is a script, interpreter code or data).
fn record_command(pending: Pending, indirect: bool, depth: usize, out: &mut Parsed) -> Reads {
    let Pending {
        mut words,
        herestrings,
        heredocs,
        documents: _,
        ahead,
        heredocs_before: _,
        writes_file,
        piped_in,
        after_pipe,
        stdin,
        procsubs,
        subshell: _,
        output_runs: _,
        subs,
        input,
        input_fd: _,
        redirections,
        glued_fd: _,
        both: _,
        pipes_out,
        inherited,
        moved: _,
        always,
        entered: _,
        openers: _,
        background,
    } = pending;
    if !words.iter().all(is_reserved) {
        // To a shell its input is code, like a file it is given. A loop's end (`done < <(…)`)
        // runs nothing.
        words.extend(input.clone());
    }
    let given = stdin.as_deref();
    let upstream_emits = given.and_then(|stdin| stdin.text.text());
    let upstream_emits = upstream_emits.unwrap_or_default();
    let has_input = heredocs > 0 || input_files(&redirections).next().is_some();
    let mut indirect = indirect || after_pipe;
    let canonical_head = words
        .first()
        .is_some_and(|w| !w.quoted && !w.dynamic && FAMILY.contains(&w.text.as_str()));
    let carried_here = inherited.is_some();
    let mut assignments: Vec<Word> = inherited.unwrap_or_default();
    // A command this one runs has the standard input it has itself.
    let with_input = |words: Vec<Word>| Pending {
        words,
        herestrings: herestrings.clone(),
        writes_file,
        piped_in,
        after_pipe,
        stdin: stdin.clone(),
        procsubs: procsubs.clone(),
        subs: subs.clone(),
        pipes_out,
        ..Pending::default()
    };
    // The last wrapper was `env`.
    let mut behind_env = false;
    // It runs apart from this shell, and where `env -C` runs it ([`Streams`]).
    let mut apart = background;
    let mut chdir: Option<Word> = None;
    // `xargs` makes its input a script.
    let mut from_input = Reads::Data;
    // `xargs` runs it on the input of the group or the script it is in, not read yet.
    let mut unfed: Option<xargs::Handing> = None;
    // The aliases expanded in this command so far: one is not expanded again inside itself.
    let mut aliased: Vec<String> = Vec::new();
    // The positional parameters in it are in place.
    let mut placed = false;

    loop {
        // Reserved words and `NAME=value` prefixes. Before a command those last for it alone.
        let lasting = |w: &Word| is_reserved(w) || assignment_name(w).is_some();
        let always = always && words.iter().all(lasting);
        let mut skip = 0;
        for word in &words {
            if !word.quoted && RESERVED.contains(&word.text.as_str()) {
                // Inside a group, function body, loop or conditional.
                indirect = true;
                skip += 1;
            } else if let Some(name) = assignment_name(word) {
                note_config_var(out, name, word);
                out.assigns_family |= mentions_family(&word.text[name.len()..]);
                if let Some((_, value)) = word.text.split_once('=') {
                    out.assigned_values.push(value.to_string());
                }
                variables::assigned(out, word, &subs, always);
                assigned_command(out, word, &subs, depth);
                assignments.push(word.clone());
                skip += 1;
            } else {
                break;
            }
        }
        words.drain(..skip);
        // A brace list is the words it makes (`{gh,repo,delete,o/r}`, `gh {repo,delete} o/r`).
        if let Some(made) = brace_words(out, &words) {
            indirect = true;
            words = made;
            continue;
        }
        // An alias the line defined runs its text, with the command's arguments after it, and a zsh
        // global one wherever it is a word. One whose text ends in a blank makes the next word an
        // alias too (`alias s='sudo '`).
        let program_alias = alias_of(out, &words, &aliased).map(|alias| (0, alias));
        if let Some((at, alias)) = program_alias.or_else(|| global_alias_at(out, &words, &aliased))
        {
            indirect = true;
            let mut rest = words.split_off(at + 1);
            words.truncate(at);
            let mut text = alias.text;
            aliased.push(alias.name);
            while text.ends_with([' ', '\t']) {
                let Some(next) = alias_of(out, &rest, &aliased) else {
                    break;
                };
                rest.remove(0);
                text.push_str(&next.text);
                aliased.push(next.name);
            }
            match literal_words(&text).filter(|made| !made.is_empty()) {
                Some(made) => {
                    words.extend(made);
                    words.extend(rest);
                    continue;
                }
                None => {
                    // A list, a pipeline or a substitution: the shell reads the text as code, in
                    // which the aliases expanded here stand for no text again.
                    words.push(Word {
                        text,
                        ..Word::default()
                    });
                    words.extend(rest);
                    let expanding = out.expanding.len();
                    out.expanding.extend(aliased);
                    run_line(out, &carriers::joined(&words), &subs, depth);
                    out.expanding.truncate(expanding);
                    return Reads::Data;
                }
            }
        }
        // `"$@"`, `$1` where the line gives them (`set --`, `sh -c '"$@"' _ CMD`), outside a function
        // (whose own they are not): the command they make. Once: one may hold a parameter of its own.
        if let Some(params) = out.positional.as_ref().filter(|_| !placed) {
            let expanded = with_positional(&words, params, out.shifted, out.perhaps_set);
            if expanded != words && !expanded.iter().any(|w| positional(w).is_some()) {
                (indirect, placed) = (true, true);
                words = expanded;
                continue;
            }
        }
        // A program that a substitution prints.
        if let Some(command) = printed_program(&words, &subs) {
            indirect = true;
            words = command;
            continue;
        }
        // A program in a variable the line sets is the program it names.
        if let Some(mut commands) = variables::programs(out, &words) {
            indirect = true;
            words = commands.pop().unwrap_or_default();
            for other in commands {
                finish_command(with_input(other), indirect, depth, out);
            }
            continue;
        }
        let Some(first) = words.first() else {
            out.steps.extend(assignments.into_iter().map(Step::Assign));
            return Reads::Data;
        };
        if names_shell(&first.text) {
            words[0] = shell_itself();
            continue;
        }
        // zsh's `- cmd` runs `cmd`; in a string of other code `- x` is a list item.
        if first.text == "-" && !first.quoted && !out.prose && words.len() > 1 {
            indirect = true;
            words.remove(0);
            continue;
        }
        // `"$(which env)" …`, `$(command -v git) …`: the program the lookup finds.
        if let Some(name) = looked_up(&first.text) {
            indirect = true;
            words[0] = Word {
                text: name,
                ..Word::default()
            };
            continue;
        }
        let program = base_name(&first.text);
        if program == "command" && command_lookup(&words) {
            // `command -v solana` looks a program up; it runs nothing.
            return Reads::Data;
        }
        if out.machine && program == "mac" && words.len() > 1 {
            // In an OrbStack machine, `mac [run] CMD` runs `CMD` on this machine
            // (<https://docs.orbstack.dev/machines/commands>).
            let run = words.get(1).is_some_and(|w| w.text == "run");
            let command = Pending {
                inherited: Some(assignments.clone()),
                ..with_input(words.split_off(1 + usize::from(run)))
            };
            out.machine = false;
            let reads = finish_carried(command, depth, out);
            out.machine = true;
            return reads;
        }
        if runs_applet(&program, &words) {
            // `busybox wget …`, `toybox nc …`: the applet named next is the command, with its words.
            indirect = true;
            words.remove(0);
            continue;
        }
        let Some(&(_, shorts, longs, positionals)) =
            WRAPPERS.iter().find(|(name, ..)| *name == program)
        else {
            break;
        };
        indirect = true;
        // A `sudo` in a machine that shares this home raises privileges there, not here.
        if !(out.machine && matches!(program.as_str(), "sudo" | "doas")) {
            out.wrappers.push(program.clone());
        }
        behind_env = program == "env";
        // A program the wrapper starts, unlike the shell's own `command`, `builtin` and `time`,
        // cannot change this shell's folder.
        apart |= !matches!(
            program.as_str(),
            "command" | "builtin" | "time" | "noglob" | "nocorrect" | "repeat"
        );
        let skip = wrapper_len(&words, shorts, longs, positionals);
        if program == "env" {
            let options = words.iter().take(skip).skip(1);
            let options = options.filter(|w| w.text.starts_with('-'));
            out.env_options.extend(options.map(|w| w.text.clone()));
            if let Some((split, after)) = env_split_string(&words[..skip.min(words.len())]) {
                // `env -S 'solana …' …`: the string is split into the command's words.
                let rest = words.split_off(after);
                words = literal_words(&split).unwrap_or_default();
                words.extend(rest);
                continue;
            }
            chdir = chdir_option(&words[..skip.min(words.len())], 'C', longs).or(chdir);
            out.cwd_changed |= words.iter().take(skip).any(|w| {
                let long = long_option(&w.text, longs).is_some_and(|(name, _)| name == "--chdir");
                w.text.starts_with("-C") || (w.text.starts_with("--") && long)
            });
        }
        if program == "sudo" {
            // `sudo -D DIR` runs its command in DIR, where the sudoers policy lets it.
            chdir = chdir_option(&words[..skip.min(words.len())], 'D', longs).or(chdir);
        }
        let runs_shell = program == "sudo"
            && words.len() <= skip
            && words.iter().any(|w| matches!(w.text.as_str(), "-s" | "-i"));
        if runs_shell {
            words = vec![shell_itself()];
            continue;
        }
        let appends = program == "xargs";
        let own: Vec<Word> = words.drain(..skip.min(words.len())).collect();
        let files = match appends {
            true => xargs_arg_files(&own),
            false => Vec::new(),
        };
        out.arg_files.extend(files.iter().cloned());
        if appends
            && words.first().is_some_and(|w| {
                let p = base_name(&w.text);
                SHELLS.contains(&p.as_str()) || is_interpreter(&p)
            })
        {
            // `xargs -a x.sh sh -c '{}'`: its input becomes code.
            executed(out, By::Itself, None);
            from_input = script_from_input(&words);
            if given.is_some() && runs_family(upstream_emits, Text::Script, depth) {
                out.opaque = true;
                out.opaque_mention = true;
            }
        }
        if appends {
            // xargs appends arguments the command line does not show.
            let unshown = Word {
                text: "$XARGS".to_string(),
                dynamic: true,
                splits: true,
                ..Word::default()
            };
            // Without a command it runs `echo`.
            if !words.is_empty() {
                // `echo .env | xargs cat`, `xargs cat <<< .env`: the words it reads become arguments,
                // and what the line does not show is a substitution of it.
                let handing = xargs::Handing::of(&own);
                if input.is_some() && words.last() == input.as_ref() {
                    words.pop();
                }
                let fed = Fed {
                    herestrings: &herestrings,
                    ahead: &ahead,
                    heredocs,
                    input: input.as_ref(),
                    procsubs: &procsubs,
                    files: files
                        .iter()
                        .map(String::as_str)
                        .chain(input_files(&redirections)),
                    subs: &subs,
                };
                let mut lists = Vec::new();
                let mut items = given.map_or_else(Vec::new, |stdin| {
                    piped_items(stdin, &handing, out, &mut lists)
                });
                items.extend(own_items(fed, &handing, out, &mut lists));
                out.lists.append(&mut lists);
                if items.is_empty() && given.is_some() {
                    words = handing.marked(words);
                }
                let mut runs = handing.runs(&words, &items);
                words = runs.pop().unwrap_or_default();
                if given.is_none() && items.is_empty() {
                    unfed = Some(handing);
                }
                for mut run in runs {
                    run.push(unshown.clone());
                    let run = Pending {
                        words: run,
                        inherited: Some(assignments.clone()),
                        ..Pending::default()
                    };
                    finish_command(run, true, depth, out);
                }
            }
            words.push(unshown);
        }
        if words
            .first()
            .is_some_and(|w| w.dynamic && w.text == "$XARGS")
        {
            // `xargs` alone runs `echo`.
            return Reads::Data;
        }
    }

    // The project's own scripts in another directory run on the cluster its `Anchor.toml` names: the
    // gates get one they do not judge.
    let project_script = out.moved && runs_project_script(&words);
    if project_script {
        let cluster = Word {
            text: "--provider.cluster=localnet".to_string(),
            ..Word::default()
        };
        words.insert(1, cluster);
    }
    let Some(first) = words.first() else {
        return Reads::Data;
    };
    if !assignments.is_empty() {
        out.steps.push(Step::Prefix(assignments.clone()));
    }
    if holds_decoded(first, &subs) {
        // `$(echo … | base64 -d)`
        decoded_script(out, &carriers::joined(&words), &subs);
    }
    if first.dynamic && first.text.starts_with("${(") {
        // zsh's flags make the program's words (`${(z)X}`, `"${(@)X}"`) in ways not read here.
        unread(out);
    }
    if first.dynamic && runs_element(out, &first.text) {
        // `m[x]='…'; ${m[x]}`: an element of an array the line fills.
        unread(out);
    }
    let program = base_name(&first.text);
    if first.quoted || first.text != program {
        // A quoted, path-qualified, `=`-prefixed, `.exe` or non-lowercase program word.
        indirect = true;
    }
    let family_program = FAMILY.contains(&program.as_str());
    // `anchor` reads the `Anchor.toml` of the directory it runs in.
    out.cwd_changed |= out.moved && family_program && !project_script;
    let args = words.get(1..).unwrap_or_default();
    let mut reads = Reads::Data;
    let targets = written::targets(&redirections, &words);
    if !targets.is_empty() {
        if let Some(output) = emitted(&program, args, &herestrings, &subs, out) {
            written::record(out, &targets, output.text().unwrap_or_default(), depth);
        }
        if given.is_some() && matches!(program.as_str(), "tee" | "dd") {
            // They write what the pipe carries: script text only when an emitter wrote it.
            written::record(out, &targets, upstream_emits, depth);
        }
    }
    if !out.scripts.is_empty() && matches!(program.as_str(), "cp" | "mv" | "ln" | "install") {
        written::renamed(out, args);
    }
    if !family_program && (first.text.contains('/') || program.ends_with(".sh")) {
        // `./x`, `../x.sh`, `/tmp/x`: a file run as a program.
        executed(out, By::Itself, Some(&first.text));
        written::read_back(out, &first.text, false, depth);
    }
    let carried = |words: Vec<Word>| Pending {
        inherited: Some(assignments.clone()),
        ..with_input(words)
    };
    // The `eval` or `-c` script to show the gates in place of its words: where it starts and how many
    // words it replaces.
    let mut shown: Option<(usize, usize, Code)> = None;

    // `uv run python …`, `npx tsx …`: the interpreter behind a project runner.
    let (program, args) = match interpreter_at(&words).and_then(|i| words.get(i..)) {
        Some([inner, rest @ ..]) if !std::ptr::eq(inner, first) => (base_name(&inner.text), rest),
        _ => (program, args),
    };
    let line = match herestrings.last() {
        Some(here) => Line::Here(here),
        None if has_input => Line::Elsewhere,
        None => Line::Around,
    };
    variables::given(out, &program, args, line, &subs, always);
    written::made(out, &program, args);
    // A function of the line that reads a script (`run() { bash -s; }; … | run`).
    if let Some(function) = functions::called(out, &first.text) {
        reads = function.reads();
        runs_input(out, reads, given, &herestrings, &subs, depth);
    }
    if variables::is_line(out, &first.text) {
        // `while read -r c; do $c; done`
        reads = Reads::Lines;
    }
    match program.as_str() {
        "cd" | "pushd" | "popd" => out.cwd_changed = true,
        "export" | "declare" | "typeset" | "local" | "readonly" => {
            // `declare -n R=HOME`: what R holds is not its text.
            let nameref = args.iter().any(|w| super::makes_nameref(&program, &w.text));
            for word in args {
                if let Some(name) = assignment_name(word) {
                    note_config_var(out, name, word);
                }
                match nameref {
                    true => variables::unknown(out, word, always),
                    false => variables::assigned(out, word, &subs, always),
                }
                assigned_command(out, word, &subs, depth);
            }
            out.assigns_family |= args
                .iter()
                .filter_map(|w| w.text.split_once('=').map(|(_, v)| v))
                .any(mentions_family);
        }
        "for" | "select" => {
            let text: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
            out.assigns_family |= mentions_family(&text.join(" "));
            for value in args.iter().skip(2) {
                subscript_commands(out, &value.text, &subs, depth);
            }
        }
        "read" => {
            if let Some(value) = herestrings.last() {
                subscript_commands(out, &value.text, &subs, depth);
            }
        }
        "anchor" => match Argv::from_shell(&words).positionals.first().copied() {
            // `anchor run S -- ARGS`: Anchor hands `bash -c` the script with the arguments joined
            // to it, so they are shell code after it.
            Some("run" | "r") => {
                let dashes = args.iter().position(|w| w.text == "--");
                let given = dashes.and_then(|at| args.get(at + 1..)).unwrap_or_default();
                if !given.is_empty() {
                    let mut line = vec![Word {
                        text: "true".to_string(),
                        ..Word::default()
                    }];
                    line.extend(given.iter().cloned());
                    run_line(out, &carriers::joined(&line), &subs, depth);
                }
            }
            // `anchor shell` is Node's REPL: what comes on its standard input is JavaScript.
            Some("shell") => {
                reads = Reads::Interpreter(Language::of("node"));
                runs_input(out, reads, given, &herestrings, &subs, depth);
            }
            _ => {}
        },
        "alias" => {
            // zsh's `alias -g` defines global aliases.
            let names = args.iter().position(|w| !w.text.starts_with('-'));
            let options = args.get(..names.unwrap_or(args.len())).unwrap_or_default();
            let global = options
                .iter()
                .any(|w| w.text != "--" && w.text.contains('g'));
            for word in args.iter().filter(|w| !w.text.starts_with('-')) {
                if let Some((name, text)) = word.text.split_once('=') {
                    if is_alias_name(name) {
                        out.aliases.push(Alias {
                            name: name.to_string(),
                            text: text.to_string(),
                            global,
                        });
                    }
                }
            }
        }
        "source" | "." => {
            out.env_changed = true;
            executed(out, By::Shell, args.first().map(|w| w.text.as_str()));
            if let Some(file) = args.first() {
                written::read_back(out, &file.text, true, depth);
            }
            for word in args.iter().filter(|w| w.dynamic) {
                // `source <(echo 'cat .env')` / `. <(printf …)`: the current shell runs the
                // producer's output as code. A `$(…)`/`$VAR` resolving to a filename is a
                // normal file source (the runtime path), not a producer.
                runs_file(out, word, &procsubs, depth);
            }
            if args.iter().any(|w| is_stdin_path(&w.text)) {
                // `source /dev/stdin`: its standard input is the script, from a pipe, a
                // here-string or a here-document.
                reads = Reads::Shell;
                runs_input(out, reads, given, &herestrings, &subs, depth);
            }
        }
        "eval" => {
            let script = match args {
                [dashes, script @ ..] if dashes.text == "--" => script,
                script => script,
            };
            let script = carriers::joined(script);
            if variables::is_line(out, &script.text) {
                reads = Reads::Lines;
            }
            if script.dynamic && runs_element(out, &script.text) {
                unread(out);
            }
            out.subshell = true;
            out.same_shell = true;
            let code = run_script(out, &script, &subs, depth);
            if code.open {
                opaque_shell(out, &code.text, depth);
            }
            if script.dynamic {
                shown = Some((words.len() - args.len(), args.len(), code));
            }
        }
        "set" => {
            // `set -- A B`, `set A B`: the shell's positional parameters from here on.
            let given = match args.iter().position(|w| w.text == "--") {
                Some(dashes) => Some(args.get(dashes + 1..).unwrap_or_default()),
                None => args
                    .first()
                    .filter(|w| !w.text.starts_with(['-', '+']))
                    .map(|_| args),
            };
            if let Some(given) = given {
                let mut params = vec![shell_itself()];
                params.extend(given.iter().cloned());
                out.positional = Some(params);
                out.shifted = shifts_in_a_loop(&out.source);
                out.perhaps_set = !always;
            }
        }
        "shift" => {
            let count = args
                .first()
                .map_or(Some(1), |w| w.text.parse::<usize>().ok());
            match (&mut out.positional, count) {
                // A function's own, or a script's.
                (None, _) => {}
                // Off the front, `$0` stays.
                (Some(params), Some(count)) if always && count < params.len() => {
                    params.drain(1..=count);
                }
                // One that may not run, in a subshell or in a loop: each may be a later one.
                _ => out.shifted = true,
            }
        }
        "printf" if args.first().is_some_and(|w| w.text == "-v") => {
            // `printf -v NAME FORMAT ARG…` sets NAME to what it would print.
            let texts: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
            if let Some(name) = args.get(1) {
                let word = Word {
                    text: format!("{}={}", name.text, printf_text(&texts)),
                    dynamic: args.iter().skip(2).any(|w| w.dynamic),
                    splits: false,
                    quoted: true,
                    plain_parens: true,
                };
                variables::assigned(out, &word, &subs, always);
                for value in args.iter().skip(2) {
                    subscript_commands(out, &value.text, &subs, depth);
                }
            }
        }
        "trap" => {
            // `trap [--] CODE SIGNAL…`: the shell runs CODE when a signal comes or it exits. One
            // operand alone, `-` and `''` reset or ignore; `-p` and `-l` list.
            let operands = match args {
                [dashes, rest @ ..] if dashes.text == "--" => rest,
                rest => rest,
            };
            if let [code, _signal, ..] = operands {
                if !matches!(code.text.as_str(), "-" | "") && !code.text.starts_with('-') {
                    run_line(out, code, &subs, depth);
                }
            }
        }
        p if SHELLS.contains(&p) => {
            match shell_script(shell_args(p, args)) {
                ShellInput::Script(script) => {
                    if variables::is_line(out, &script.text) {
                        reads = Reads::Lines;
                    }
                    if script.dynamic && runs_element(out, &script.text) {
                        unread(out);
                    }
                    // The words after the script are its `$0`, `$1`, …
                    let after = args.iter().position(|w| std::ptr::eq(w, script));
                    let params = after.and_then(|at| args.get(at + 1..)).unwrap_or_default();
                    let before = (out.shifted, out.perhaps_set);
                    let outer = match params.is_empty() {
                        true => out.positional.clone(),
                        false => {
                            out.shifted = shifts_in_a_loop(&script.text);
                            out.perhaps_set = false;
                            out.positional.replace(params.to_vec())
                        }
                    };
                    let code = run_script(out, script, &subs, depth);
                    out.positional = outer;
                    (out.shifted, out.perhaps_set) = before;
                    if code.open {
                        opaque_shell(out, &code.text, depth);
                    }
                    let at = words.iter().position(|w| std::ptr::eq(w, script));
                    if let Some(at) = at.filter(|_| script.dynamic) {
                        shown = Some((at, 1, code));
                    }
                }
                ShellInput::File(file) if is_stdin_path(&file.text) => {
                    // `echo 'cat .env' | bash /dev/stdin`: stdin is the script.
                    reads = Reads::Shell;
                    runs_input(out, reads, given, &[], &subs, depth);
                }
                ShellInput::File(file) if only_checks(args, file) => {}
                ShellInput::File(file) => {
                    executed(out, By::Shell, Some(&file.text));
                    written::read_back(out, &file.text, false, depth);
                    if file.dynamic {
                        // `bash <(echo 'cat .env')`: the process substitution is the script.
                        runs_file(out, file, &procsubs, depth);
                    }
                }
                ShellInput::Stdin => {
                    reads = Reads::Shell;
                    for file in input_files(&redirections) {
                        executed(out, By::Shell, Some(file));
                        written::read_back(out, file, false, depth);
                    }
                    // `bash -s < <(…)`
                    let script = args
                        .last()
                        .filter(|w| w.dynamic && w.text.starts_with("<("));
                    if let Some(script) = script {
                        runs_file(out, script, &procsubs, depth);
                    }
                    // `echo 'cat .env' | sh`: stdin is the script.
                    runs_input(out, reads, given, &[], &subs, depth);
                    if variables::is_line(out, upstream_emits) {
                        // `while read -r c; do echo "$c" | sh; done`
                        reads = Reads::Lines;
                    }
                }
            }
            for here in &herestrings {
                runs_herestring(out, here, &subs, depth);
            }
        }
        p if is_interpreter(p) => {
            // `deno run -`, `deno eval CODE`: the subcommand is not the script.
            let deno_eval = p == "deno" && args.first().is_some_and(|w| w.text == "eval");
            let args = match args.first() {
                Some(w) if p == "deno" && matches!(w.text.as_str(), "run" | "eval") => {
                    args.get(1..).unwrap_or_default()
                }
                _ => args,
            };
            let language = Language::of(p);
            let runs = match deno_eval {
                true => Runs::Code(
                    args.iter()
                        .map(|w| w.text.as_str())
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
                false => inline::runs(p, args),
            };
            match runs {
                Runs::Code(code) => {
                    if args.iter().any(|w| holds_decoded(w, &subs)) {
                        // `python3 -c "$(echo … | base64 -d)"`
                        let code = Word {
                            text: code.clone(),
                            ..Word::default()
                        };
                        decoded_script(out, &code, &subs);
                    }
                    opaque_code(out, language, &code);
                    let rest = args.iter().skip_while(|w| w.text != code).skip(1);
                    let rest: Vec<Word> = rest.cloned().collect();
                    written::named_by_code(out, language, &code, &rest);
                    written::may_hold(out, targets.iter().cloned(), Some(language), &code);
                }
                Runs::File(file) => {
                    executed(out, By::Interpreter, Some(file));
                    written::prints_to(out, file, &targets);
                    if let Some(code) = procsub_code(&procsubs, file) {
                        // `python3 <(echo …)`
                        reads_code(out, language, code);
                    }
                }
                Runs::Module(module) => {
                    let file = format!("{}.py", module.replace('.', "/"));
                    executed(out, By::Interpreter, Some(&file));
                }
                Runs::Stdin => {
                    reads = Reads::Interpreter(language);
                    for file in input_files(&redirections) {
                        executed(out, By::Interpreter, Some(file));
                    }
                    runs_input(out, reads, given, &herestrings, &subs, depth);
                }
            }
        }
        "awk" | "gawk" | "mawk" | "nawk" if awk_program_on_stdin(args) => {
            // `awk -f - <<EOF`: the program comes on stdin; its text names files like code.
            if !upstream_emits.is_empty() {
                out.stdin_code.push(upstream_emits.to_string());
            }
            out.stdin_code
                .extend(herestrings.iter().map(|w| w.text.clone()));
            reads = Reads::Interpreter(Language::Backquotes);
        }
        p if LAUNCHERS.contains(&p) => {
            reads = launch(args, p, &carried, depth, out);
        }
        "ssh" => {
            // What its options have this machine run (`-o ProxyCommand=…`).
            for line in local_commands("ssh", args) {
                run_line(out, &line, &subs, depth);
            }
            // The remote shell runs the words after the host, or what it reads.
            let at = wrapper_len(&words, SSH_VALUES, &[], 1);
            let remote = words.get(at..).unwrap_or_default();
            let mut stdin = remote.is_empty();
            for code in variables::scripts(out, &carriers::joined(remote), &subs) {
                stdin |= elsewhere::runs(out, elsewhere::Place::Host, &code.text, depth);
            }
            if stdin {
                reads = Reads::Elsewhere(elsewhere::Place::Host);
            }
        }
        // `git submodule foreach CODE`, `git rebase --exec CODE`, `git bisect run CMD`.
        "git" => {
            for line in gitguard::shell_lines(&words) {
                run_line(out, &line, &subs, depth);
            }
        }
        // A command for a virtual machine of this one runs there, as on another host.
        // OrbStack's and Colima's machines share this machine's home, so their command is read
        // here too.
        p if elsewhere::MACHINES.contains(&p) => {
            let place = elsewhere::place_of(p);
            if let Some((at, given)) = elsewhere::machine_command(&words) {
                if given {
                    let line = elsewhere::requoted(words.get(at..).unwrap_or_default());
                    for code in variables::scripts(out, &line, &subs) {
                        if elsewhere::runs(out, place, &code.text, depth) {
                            reads = Reads::Elsewhere(place);
                        }
                    }
                } else {
                    reads = Reads::Elsewhere(place);
                }
            }
        }
        // What they read from standard input is a script they run later.
        "at" | "batch"
            if args
                .iter()
                .all(|w| !matches!(w.text.as_str(), "-l" | "-r" | "-d" | "-c")) =>
        {
            reads = Reads::Shell;
            runs_input(out, reads, given, &herestrings, &subs, depth);
        }
        // What their options have this machine run (`-o ProxyCommand=…`, rsync's `-e`).
        p @ ("scp" | "sftp" | "rsync") => {
            for line in local_commands(p, args) {
                run_line(out, &line, &subs, depth);
            }
        }
        // `cargo watch -s '…'`
        "cargo" if args.first().is_some_and(|w| w.text == "watch") => {
            reads = launch(args, "watch", &carried, depth, out);
        }
        _ => {
            if let Some((script, stdin)) = elsewhere::script_of(&words) {
                if let Some(script) = script {
                    for code in variables::scripts(out, script, &subs) {
                        elsewhere::runs(out, elsewhere::Place::Container, &code.text, depth);
                    }
                }
                if stdin {
                    reads = Reads::Elsewhere(elsewhere::Place::Container);
                }
            }
        }
    }
    if let Reads::Elsewhere(_) = reads {
        runs_input(out, reads, given, &herestrings, &subs, depth);
    }
    if from_input != Reads::Data {
        reads = from_input;
        runs_input(out, reads, given, &herestrings, &subs, depth);
    }
    let behind_env = behind_env && !out.prose;
    let next = functions::carried(out, &words)
        .or_else(|| carriers::after_expansion(&words).filter(|_| behind_env));
    match next {
        Some(Carried {
            runs: CarriedRuns::Line(line),
            moved,
            ..
        }) => {
            out.moved |= moved;
            run_line(out, &line, &subs, depth);
        }
        Some(Carried {
            runs: CarriedRuns::Command(words),
            moved,
            ..
        }) => {
            let command = Pending {
                moved,
                ..carried(words)
            };
            reads = reads.max(finish_carried(command, depth, out));
        }
        None => {}
    }
    if let Some((at, replaced, code)) = shown {
        let script = Word {
            text: code.text,
            dynamic: code.open,
            splits: false,
            quoted: true,
            plain_parens: true,
        };
        words.splice(at..at.saturating_add(replaced), [script]);
    }

    let indirect = indirect || depth > 0;
    // An argument or a redirect target counts as the program word does: with what the line spells
    // out for it. A variable this command assigns itself (`D=a show $D`) is expanded before that, and
    // one in a script another shell runs is that shell's.
    let own: Vec<&str> = assignments.iter().filter_map(assignment_name).collect();
    let line = Spelling {
        subs: &subs,
        own: &own,
        variables: depth == 0,
    };
    for word in words.iter_mut().skip(1) {
        if let Some(spelled) = spelled_out(word, &line, out) {
            *word = spelled;
        }
    }
    let mut redirections = redirections;
    for target in redirections.iter_mut().filter_map(|r| r.target.as_mut()) {
        if let Some(spelled) = spelled_out(target, &line, out) {
            for files in [&mut out.output_files, &mut out.input_files] {
                if let Some(file) = files.iter_mut().rev().find(|f| **f == target.text) {
                    file.clone_from(&spelled.text);
                }
            }
            *target = spelled;
        }
    }
    out.streams.push(Streams {
        command: out.commands.len(),
        redirections,
        pipes_out,
        pipes_in: piped_in,
        assignments,
        carried: carried_here,
        apart,
        chdir,
    });
    out.steps.push(Step::Run(out.commands.len()));
    let command = SimpleCommand {
        words,
        indirect,
        writes_file,
        canonical: canonical_head && !indirect,
    };
    out.sets_unseen |= sets_unseen(&command);
    if out.machine {
        out.in_machine.push(out.commands.len());
    }
    out.unfed
        .extend(unfed.map(|handing| (out.commands.len(), handing)));
    out.commands.push(command);
    out.order.recorded(out.commands.len());
    reads
}

/// What [`spelled_out`] may fill in a word of one command.
struct Spelling<'a> {
    /// The command's substitutions, with what each prints.
    subs: &'a [(String, Output)],
    /// The variables the command assigns itself, before its program.
    own: &'a [&'a str],
    /// Whether the variables the line sets count: not in a script another shell runs.
    variables: bool,
}

/// `word` with what the line spells out for it in place, when that is all of it: nothing for each of
/// its empty command substitutions (`$()`, an empty backquote), and the one value of each variable
/// the line sets. `None` for a word that keeps an open part (a substitution that prints something, a
/// variable the line does not set, gives several values or that the command assigns itself), for
/// an unquoted word that would split or vanish, and for a process substitution (`<(…)`, `>(…)`,
/// also inside the word, and zsh's `=(…)`), which names a file the hook cannot know however it is
/// spelled.
fn spelled_out(word: &Word, line: &Spelling<'_>, parsed: &Parsed) -> Option<Word> {
    let substitutes =
        ["<(", ">("].iter().any(|open| word.text.contains(open)) || word.text.starts_with("=(");
    if !word.dynamic || substitutes {
        return None;
    }
    let mut text = word.text.replace("``", "");
    let held: Vec<&(String, Output)> = line
        .subs
        .iter()
        .filter(|(spelling, _)| text.contains(spelling.as_str()))
        .collect();
    if held.iter().any(|(_, output)| *output != Output::Nothing) {
        return None;
    }
    for (spelling, _) in held {
        text = text.replace(spelling.as_str(), "");
    }
    if text.contains(['$', '`']) {
        let named = |name: &&str| {
            text.contains(&format!("${name}")) || text.contains(&format!("${{{name}"))
        };
        if !line.variables || line.own.iter().any(named) {
            return None;
        }
        text = variables::definite(parsed, &text)?;
    }
    let splits = !word.quoted && (text.is_empty() || text.contains(char::is_whitespace));
    if splits || text.contains(['$', '`']) {
        return None;
    }
    Some(Word {
        splits: !word.quoted && text.contains(['*', '?', '[']),
        text,
        dynamic: false,
        quoted: word.quoted,
        plain_parens: word.plain_parens,
    })
}

/// Whether `text` is the user's own shell (`$SHELL`, `${SHELL:-bash}`).
fn names_shell(text: &str) -> bool {
    ["SHELL", "BASH"].iter().any(|name| {
        let braced = text.strip_prefix("${").and_then(|t| t.strip_prefix(name));
        text.strip_prefix('$') == Some(name)
            || braced.is_some_and(|t| t.starts_with(['}', ':', '-']))
    })
}

fn shell_itself() -> Word {
    Word {
        text: "sh".to_string(),
        ..Word::default()
    }
}

/// Which positional parameters a word is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Positional {
    /// `$@`, `${*}`, and a slice of them by a number the line does not show.
    All,
    /// `$1`.
    One(usize),
    /// `${@:2}`, `${@:2:1}`: from one on, a count of them; from the end where it is negative.
    From(isize, Option<usize>),
}

/// The positional parameters that `word` is, all of it (`$@`, `$1`, `${@:2}`, `${@: -1}`, `${!#}`).
fn positional(word: &Word) -> Option<Positional> {
    let name = word.text.strip_prefix('$').filter(|_| word.dynamic)?;
    let braced = name.strip_prefix('{').and_then(|n| n.strip_suffix('}'));
    let name = braced.filter(|inner| !inner.contains('}')).unwrap_or(name);
    if name == "!#" {
        return Some(Positional::From(-1, None));
    }
    if let Some(slice) = name.strip_prefix(['@', '*']).filter(|_| braced.is_some()) {
        let Some(slice) = slice.strip_prefix(':') else {
            return slice.is_empty().then_some(Positional::All);
        };
        let (from, count) = match slice.split_once(':') {
            Some((from, count)) => (from, Some(count)),
            None => (slice, None),
        };
        let plain = |text: &str| text.trim().trim_matches(['(', ')']).trim().to_string();
        let from = match plain(from).as_str() {
            "$#" | "#" => Some(-1),
            number => number.parse::<isize>().ok(),
        };
        let count = count.map(|count| plain(count).parse::<usize>().ok());
        return Some(match (from, count) {
            (Some(from), None) => Positional::From(from, None),
            (Some(from), Some(Some(count))) => Positional::From(from, Some(count)),
            _ => Positional::All,
        });
    }
    match name {
        "@" | "*" => Some(Positional::All),
        n if (1..=2).contains(&n.len()) && n.chars().all(|c| c.is_ascii_digit()) => {
            n.parse().ok().map(Positional::One)
        }
        _ => None,
    }
}

/// `words` with each positional parameter replaced by what `params` (`$0` first) gives it: every
/// one after `$0` for `$@` and `$*`, the one it numbers for `$n` (nothing past the last), those a slice
/// takes, and `$n` inside a longer word (`"$1/src"`). Where some may have been `shifted` off by then,
/// `$n` is each from it on. Where they are `perhaps` not given at all, a longer word is also as written.
fn with_positional(words: &[Word], params: &[Word], shifted: bool, perhaps: bool) -> Vec<Word> {
    let mut out = Vec::with_capacity(words.len());
    // `for d; do` goes over `"$@"`; what `find` puts there (`{}`) no loop reads by that name.
    let given = params
        .iter()
        .skip(1)
        .all(|param| !param.text.contains("{}"));
    let over_all = matches!(words, [first, _] if given && first.text == "for" && !first.quoted);
    let all = ["in", "$@"].map(|text| Word {
        text: text.to_string(),
        dynamic: text == "$@",
        ..Word::default()
    });
    let all = all.iter().filter(|_| over_all);
    for word in words.iter().chain(all) {
        let (from, count) = match positional(word) {
            None => {
                let moves = if shifted { params.len() } else { 1 };
                let mut read: Vec<Word> = Vec::new();
                for word in (0..moves).filter_map(|moved| within(word, params, moved)) {
                    if !read.contains(&word) {
                        read.push(word);
                    }
                }
                if perhaps || read.is_empty() {
                    read.retain(|read| read != word);
                    read.push(word.clone());
                }
                out.extend(read);
                continue;
            }
            Some(Positional::All) => (1, None),
            Some(Positional::One(n)) => (n, (!shifted || n == 0).then_some(1)),
            Some(Positional::From(from, count)) => {
                let from = match from < 0 {
                    true => params.len().saturating_add_signed(from).max(1),
                    false => from.unsigned_abs(),
                };
                (from, count.filter(|_| !shifted))
            }
        };
        let taken = params.iter().skip(from);
        out.extend(taken.take(count.unwrap_or(usize::MAX)).cloned());
    }
    out
}

/// `word` with each `$n` and `${n}` it holds among other text as what `params` gives it once `moved` of
/// them are shifted off. `None` where that is past the last one.
fn within(word: &Word, params: &[Word], moved: usize) -> Option<Word> {
    let mut found = word.clone();
    if !word.dynamic {
        return (moved == 0).then_some(found);
    }
    let (mut text, mut rest) = (String::new(), word.text.as_str());
    while let Some(at) = rest.find('$') {
        let (before, from) = rest.split_at(at);
        text.push_str(before);
        let inner = &from[1..];
        let braced = inner
            .strip_prefix('{')
            .and_then(|inner| inner.split_once('}'));
        let (name, after) = match braced {
            Some((name, after)) => (name, after),
            None => inner.split_at(inner.chars().next().map_or(0, char::len_utf8)),
        };
        let number = name.parse::<usize>().ok();
        let number = number.filter(|n| *n > 0 && name.len() <= 2 && !name.starts_with('+'));
        match number {
            Some(n) => {
                let param = params.get(n + moved);
                if param.is_none() && moved > 0 {
                    return None;
                }
                text.push_str(&param.map(as_value).unwrap_or_default());
                rest = after;
            }
            // A cut of one (`${1%/x}`), where it reads as one text.
            None => match cut_parameter(from, params, moved) {
                Some((cut, len)) => {
                    text.push_str(&cut);
                    rest = &from[len..];
                }
                None => {
                    text.push('$');
                    rest = inner;
                }
            },
        }
    }
    text.push_str(rest);
    found.dynamic = text.contains(['$', '`']);
    found.text = text;
    // A word with none is itself, once.
    (moved == 0 || found != *word).then_some(found)
}

/// The text of `param` inside another word: a `~` it was given with is the home in quotes too, by now.
fn as_value(param: &Word) -> String {
    let below = param.text.strip_prefix('~').filter(|_| !param.quoted);
    match below.filter(|below| below.is_empty() || below.starts_with('/')) {
        Some(below) => format!("$HOME{below}"),
        None => param.text.clone(),
    }
}

/// The value of the cut of a positional parameter that `text` starts with (`${1%/x}`), and the length of
/// the expansion, where the hook reads the cut as one text ([`linevalues::put_variable`]).
fn cut_parameter(text: &str, params: &[Word], moved: usize) -> Option<(String, usize)> {
    let inner = text.strip_prefix("${")?;
    let digits = inner.len() - inner.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let number: usize = inner[..digits].parse().ok().filter(|n| *n > 0)?;
    let param = params.get(number.checked_add(moved)?)?;
    let spelled = secretpath::expansion_at(text)?;
    let cut = linevalues::put_variable(spelled, &inner[..digits], &as_value(param));
    (cut != spelled).then_some((cut, spelled.len()))
}

/// Whether the line `source` may shift its positional parameters in a loop, which reads them before the
/// `shift` that a later round has run (`while [ $# -gt 0 ]; do rm "$1"; shift; done`).
fn shifts_in_a_loop(source: &str) -> bool {
    let mut words = source.split(|c: char| c.is_whitespace() || ";&|(){}'\"".contains(c));
    let has = |word: &str| words.clone().any(|w| w == word);
    let shifts = has("shift");
    shifts && words.any(|w| w == "do")
}

/// The program a lookup in a program word finds: `$(which X)`, `` `command -v X` ``, `$(type -p
/// X)`, zsh's `$(whence -p X)`. `None` for anything else, a pipe or more than one name included.
pub(crate) fn looked_up(text: &str) -> Option<String> {
    let inner = text
        .strip_prefix("$(")
        .and_then(|t| t.strip_suffix(')'))
        .or_else(|| text.strip_prefix('`').and_then(|t| t.strip_suffix('`')))?;
    let words: Vec<&str> = inner.split_whitespace().collect();
    let name = match words.as_slice() {
        ["which", name] | ["command", "-v", name] | ["whence", "-p", name] => name,
        ["type", "-p" | "-P", name] => name,
        _ => return None,
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+');
    name.chars().all(plain).then(|| name.to_string())
}

/// Read the command line an assignment hands a program to run with a shell: `GIT_SSH_COMMAND=…`,
/// which git runs in place of `ssh`.
fn assigned_command(out: &mut Parsed, word: &Word, subs: &[(String, Output)], depth: usize) {
    let Some(name) = assignment_name(word) else {
        return;
    };
    let value = word.text[name.len()..]
        .strip_prefix('=')
        .unwrap_or_default();
    if name == "GIT_SSH_COMMAND" && !value.trim().is_empty() {
        let line = Word {
            text: value.to_string(),
            ..word.clone()
        };
        run_line(out, &line, subs, depth);
    }
    // The shell expands these later, substitutions included: `PS4` (zsh's `PROMPT4`) before each
    // command `set -x` traces, `BASH_ENV` when bash starts a script.
    if matches!(name, "PS4" | "PROMPT4" | "BASH_ENV") {
        Lexer::new("", depth, out).scan_expansions(value);
    }
    let given = word.text[name.len()..].trim_start_matches('+');
    subscript_commands(
        out,
        given.strip_prefix('=').unwrap_or_default(),
        subs,
        depth,
    );
}

/// Read the commands that bash's arithmetic runs when it reads `value`, a value the line gives a
/// variable: the command substitutions in its subscripts, with what the line's own substitutions
/// `subs` print in place. `x='a[$(cmd)]'` runs `cmd` at each `$((x))`, `((x))`, `let x`,
/// `[[ x -eq 0 ]]` or `${a[x]}`.
fn subscript_commands(out: &mut Parsed, value: &str, subs: &[(String, Output)], depth: usize) {
    if !value.contains('[') || !value.contains(['$', '`']) {
        return;
    }
    let value = settled(value, subs);
    for subscript in subscripts(&value) {
        if subscript.contains(['$', '`']) {
            Lexer::new("", depth, out).scan_expansions(subscript);
        }
    }
}

/// The text inside each outermost subscript of `text` (`i` in `a[i]`), up to its `]` or the end.
pub(super) fn subscripts(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut chars = text.char_indices();
    let mut after_name = false;
    while let Some((at, c)) = chars.next() {
        if c != '[' || !after_name {
            after_name = c.is_ascii_alphanumeric() || c == '_';
            continue;
        }
        let (mut brackets, mut parens, mut end) = (1usize, 0usize, text.len());
        for (i, c) in chars.by_ref() {
            match c {
                '(' => parens += 1,
                ')' => parens = parens.saturating_sub(1),
                '[' if parens == 0 => brackets += 1,
                ']' if parens == 0 => {
                    brackets -= 1;
                    if brackets == 0 {
                        end = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        found.extend(text.get(at + 1..end));
        after_name = false;
    }
    found
}

/// Record that a shell runs the file `word` names: the code a process substitution writes, when the
/// parser resolved it.
fn runs_file(out: &mut Parsed, word: &Word, procsubs: &[(String, Output)], depth: usize) {
    out.opaque = true;
    match procsub_code(procsubs, &word.text) {
        Some(code) => runs_output(out, Some(code), depth),
        None => out.opaque_mention |= word.text.contains('(') && mentions_family(&word.text),
    }
}

/// The folder a wrapper's options in `words` run its command in: `env -C DIR` or sudo's `-D DIR`
/// (`letter`), `-CDIR`, `--chdir=DIR`, `--chdir DIR`.
fn chdir_option(words: &[Word], letter: char, longs: &[&str]) -> Option<Word> {
    let short = format!("-{letter}");
    let mut found = None;
    let mut i = 1;
    while let Some(word) = words.get(i) {
        let text = word.text.as_str();
        if text == short {
            i += 1;
            found = words.get(i).cloned();
        } else if let Some(dir) = text
            .strip_prefix(&short)
            .filter(|_| !text.starts_with("--"))
        {
            found = Some(Word::spelled(dir));
        } else if long_option(text, longs).is_some_and(|(name, _)| name == "--chdir") {
            found = match text.split_once('=') {
                Some((_, dir)) => Some(Word::spelled(dir)),
                None => {
                    i += 1;
                    words.get(i).cloned()
                }
            };
        }
        i += 1;
    }
    found
}

/// Whether `command …` only looks a program up: `-v`/`-V` before the first non-option word.
fn command_lookup(words: &[Word]) -> bool {
    for word in words.iter().skip(1) {
        let text = word.text.as_str();
        if text == "--" || !text.starts_with('-') {
            return false;
        }
        if text.contains('v') || text.contains('V') {
            return true;
        }
    }
    false
}

/// Whether a script-file argument means standard input.
pub(super) fn is_stdin_path(text: &str) -> bool {
    matches!(text, "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0")
}

/// Record that an executor (`source`/`.`, or a shell reading stdin or a process substitution)
/// runs `code` as shell commands — a pipe producer's emitted text, or a process substitution's
/// resolved output. The text is recorded like a dynamic here-string body so the secrets/exfil
/// gate re-parses it and a secret read or upload inside the produced code is seen, where the
/// gate reading only [`Parsed::commands`] would see just the producer (`echo`/`printf`). `None`,
/// or empty text, is an unresolved producer (`<(curl …)`, `… | sh` after a reader): recorded
/// nothing, so the input stays opaque from its own marking.
fn runs_producer(out: &mut Parsed, code: Option<&str>, depth: usize) {
    if let Some(code) = code.filter(|code| !code.trim().is_empty()) {
        opaque_script(out, code, depth);
    }
}

/// The shell code a process substitution word (`<(…)` / `>(…)`) feeds its consumer, as the
/// parse of its body resolved it ([`Pending::procsubs`]): `<(echo 'cat .env')` → `cat .env`.
/// `None` when the body is not a lone emitter (`<(curl …)`, a pipeline, a compound): its output
/// is not computable, and a read in the body (`<(cat .env)`) is already a listed indirect
/// command.
fn procsub_code<'p>(procsubs: &'p [(String, Output)], word: &str) -> Option<&'p Output> {
    procsubs
        .iter()
        .find(|(text, _)| text == word)
        .map(|(_, output)| output)
}

/// What a command or a group finds on a standard input of its own, for [`own_items`].
struct Fed<'a, F> {
    herestrings: &'a [Word],
    /// Its here-documents, read ahead, and how many it has.
    ahead: &'a [Word],
    heredocs: usize,
    /// The process substitution it reads (`< <(…)`), and what those the parser resolved print.
    input: Option<&'a Word>,
    procsubs: &'a [(String, Output)],
    /// The files it reads: its redirects', and `xargs -a`'s.
    files: F,
    /// What the substitutions among its words print.
    subs: &'a [(String, Output)],
}

/// What `xargs` takes from its own standard input, `fed`: the words of each here-string and
/// here-document (bash reads the last, zsh all of them), and a substitution of each file, which goes
/// into `lists` too ([`Parsed::lists`]).
fn own_items<'a>(
    fed: Fed<'a, impl Iterator<Item = &'a str>>,
    handing: &xargs::Handing,
    out: &Parsed,
    lists: &mut Vec<String>,
) -> Vec<Word> {
    let texts = fed.herestrings.iter().chain(fed.ahead);
    let shown = |here: &Word| match resolve(&here.text, fed.subs) {
        Output::Text(text) | Output::Substituted(text) if here.dynamic => {
            variables::in_place(out, &text)
        }
        _ => here.text.clone(),
    };
    let mut items: Vec<Word> = texts.flat_map(|here| handing.items(&shown(here))).collect();
    for file in fed.files {
        let source = format!("cat {file}");
        items.extend(xargs::read_back(&out.listed, &source, lists));
        items.push(xargs::listed_by(&source, lists));
    }
    if let Some(input) = fed.input {
        let printed = fed.procsubs.iter().find(|(text, _)| *text == input.text);
        let script = input.text.trim_start_matches("<(");
        match printed.and_then(|(_, output)| output.text()) {
            Some(text) => items.extend(handing.items(text)),
            None => items.push(xargs::listed_by(
                script.strip_suffix(')').unwrap_or(script),
                lists,
            )),
        }
    }
    if fed.heredocs > fed.ahead.len() {
        items.push(xargs::printed_by("cat /dev/stdin"));
    }
    items
}

/// What `xargs` takes from the pipe `stdin`: the words it is known to hold, else a substitution of
/// what writes it, which goes into `lists` too, after the words the line does spell for it. A finder's
/// names are its own reader's.
fn piped_items(
    stdin: &Stdin,
    handing: &xargs::Handing,
    out: &Parsed,
    lists: &mut Vec<String>,
) -> Vec<Word> {
    if let Some(text) = stdin.text.text() {
        let items = handing.items(text).into_iter();
        return items
            .map(|item| xargs::as_printed(item, &stdin.homes))
            .collect();
    }
    if !stdin.copied.is_empty() {
        let copied = stdin.copied.iter();
        return copied.flat_map(|doc| handing.items(&doc.text)).collect();
    }
    match xargs::found(&stdin.from) {
        true => Vec::new(),
        false => {
            let mut items = stdin.prints.clone();
            let source = stdin.line.as_deref().unwrap_or("cat /dev/stdin");
            let back = xargs::read_back(&out.listed, source, lists).into_iter();
            let more: Vec<Word> = back.filter(|word| !items.contains(word)).collect();
            items.extend(more);
            items.push(xargs::listed_by(source, lists));
            items
        }
    }
}

/// Hands what the group, compound command or subshell that `pending` ends reads (`{ xargs rm; } <<<
/// x`) to the commands `xargs` runs in it, those from the index `since` on.
pub(super) fn feed_group(out: &mut Parsed, since: usize, pending: &Pending) {
    if !pending.has_input() {
        return;
    }
    let first = out.unfed.partition_point(|(command, _)| *command < since);
    for (command, handing) in out.unfed.split_off(first) {
        let fed = Fed {
            herestrings: &pending.herestrings,
            ahead: &pending.ahead,
            heredocs: pending.heredocs,
            input: pending.input.as_ref(),
            procsubs: &pending.procsubs,
            files: input_files(&pending.redirections),
            subs: &pending.subs,
        };
        let mut lists = Vec::new();
        let items = own_items(fed, &handing, out, &mut lists);
        out.lists.append(&mut lists);
        if let Some(command) = out.commands.get_mut(command) {
            let unshown = command.words.pop();
            command.words = handing.merged(&command.words, &items);
            command.words.extend(unshown);
        }
    }
}

/// The files a command's standard input is redirected from.
pub(super) fn input_files(redirections: &[Redirection]) -> impl Iterator<Item = &str> {
    redirections
        .iter()
        .filter(|r| matches!(r.op.as_str(), "<" | "<>"))
        .filter_map(|r| r.target.as_ref().map(|w| w.text.as_str()))
}

/// Whether an awk's `-f` program file is its standard input (`-f -`, `-f /dev/stdin`,
/// `-f-`, `--file=-`).
fn awk_program_on_stdin(args: &[Word]) -> bool {
    let mut iter = args.iter().map(|w| w.text.as_str());
    while let Some(text) = iter.next() {
        let value = match text {
            "-f" | "--file" => iter.next(),
            _ => text
                .strip_prefix("--file=")
                .or_else(|| text.strip_prefix("-f").filter(|v| !v.is_empty())),
        };
        if value.is_some_and(is_stdin_path) {
            return true;
        }
    }
    false
}
