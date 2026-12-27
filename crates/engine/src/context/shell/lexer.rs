use std::rc::Rc;

use crate::gates::encoded::{self, Decoder};

use super::command::{feed_group, runs_input, runs_output};
use super::functions::{self, Body};
use super::order::Place;
#[cfg(doc)]
use super::output::resolve;
use super::output::{command_output, pipe_output};
use super::skip::Skip;
use super::written::{self, executed, By};
use super::{
    assignment_name, cmd_word_boundary, elsewhere, finish_command, inline, is_harmless_target,
    is_metachar, is_reserved, opaque_code, parse_given, parse_into, parse_perhaps, reads_code,
    unread, variables, xargs, zsh, GroupRead, Output, Parsed, Pending, Reads, Redirection, Script,
    Stdin, Step, Word, RESERVED,
};

/// A here-document waiting for its body.
struct Heredoc {
    delimiter: String,
    strip_tabs: bool,
    /// An unquoted delimiter: the body undergoes expansion (its substitutions run).
    expands: bool,
    /// What decodes it on its way down its pipeline.
    decoders: Vec<Decoder>,
}

impl Heredoc {
    /// Its `body` as a word: what a program that copies it prints.
    fn word(&self, body: &str) -> Word {
        Word {
            text: body.to_string(),
            dynamic: self.expands && body.contains(['$', '`']),
            splits: false,
            quoted: !self.expands,
            plain_parens: true,
        }
    }

    /// What the end of its pipeline reads of its `body`.
    fn decoded(&self, body: &str, out: &Parsed) -> Output {
        let body = match self.expands {
            true => variables::in_place(out, body),
            false => body.to_string(),
        };
        let mut decoders = self.decoders.iter();
        Output::Decoded(decoders.try_fold(body, |text, decoder| decoder.decode(&text)))
    }
}

/// A command that has here-documents.
struct Documents {
    /// How many.
    documents: usize,
    /// What it reads from its standard input.
    reads: Reads,
    /// Its output feeds a pipe.
    piped: bool,
    /// How many files the line had run before it.
    runs: usize,
    /// Its arguments.
    args: Vec<Word>,
}

/// A brace group or a compound command that is open.
struct Group {
    /// The level's output from before it, put back at the word that ends it.
    before: Output,
    /// What a pipe gives it.
    stdin: Option<Rc<Stdin>>,
    /// What its commands read from its standard input.
    reads: Reads,
    /// How many commands had been read before it.
    since: usize,
    /// Where its steps begin in [`Parsed::steps`].
    steps: usize,
}

pub(super) struct Lexer<'p> {
    chars: Vec<char>,
    i: usize,
    depth: usize,
    /// Files the commands on the current line write (a here-document may be their content).
    line_targets: Vec<Option<String>>,
    /// How many files had run ([`Parsed::runs`]) before the first of those commands.
    line_runs: Option<usize>,
    /// The line's commands that have here-documents, in source order.
    line_documents: Vec<Documents>,
    /// A compound command (`for`, `case`, `while`, …) or a `case` pattern was seen at this
    /// level: later commands sit inside it, where the hook's `if` filters may not look.
    compound_seen: bool,
    /// How many `case` commands are open at this level.
    cases: usize,
    /// What the commands finished at this level have written to standard output.
    pub(super) output: Output,
    /// The brace groups and compound commands still open.
    groups: Vec<Group>,
    /// The bodies of functions still open, with the number of `groups` open in each.
    bodies: Vec<(usize, Body)>,
    /// A function whose body begins next.
    head: Option<Body>,
    /// The next command follows `&&` or `||`.
    chained: bool,
    /// What the script has on its standard input, and what its commands read from there.
    pub(super) given: Option<Rc<Stdin>>,
    pub(super) reads: Reads,
    /// The command substitutions read since the last command finished, each as spelled in its
    /// word (`$(…)`, `` `…` ``) with what its body writes.
    subs: Vec<(String, Output)>,
    /// How many characters the searches for closing characters may still look at ([`Skip`]).
    fuel: usize,
    /// Where the reading is among this level's lists and compound commands.
    place: Place,
    /// Just past the `)` of the last process substitution: its word goes on there, so a `#` right
    /// after it starts no comment (`cat <(true)#; cmd` runs `cmd`).
    procsub_end: Option<usize>,
    /// The last word read ends in a process substitution after only `/`s (`/<(…)`), which names
    /// the substitution's own file: the word, with what its body writes.
    word_procsub: Option<(String, Output)>,
    /// A `[[` began a command of this list, and its `]]` has not come yet.
    testing: bool,
    /// The pending command is a `[[ … ]]` test or a `for ((…))` head: the next word begins another
    /// command, which zsh's short forms run as the body (`if [[ … ]] cmd`, `for ((…)) cmd`).
    closed: bool,
    /// The command being finished is the head of such a short form, whose body is the next one.
    short_head: bool,
    /// The text is the body of an unquoted `${…}`: a `${…}` in it runs its process substitutions.
    braced: bool,
    out: &'p mut Parsed,
}

impl<'p> Lexer<'p> {
    pub(super) fn new(text: &str, depth: usize, out: &'p mut Parsed) -> Lexer<'p> {
        let chars: Vec<char> = text.chars().collect();
        Lexer {
            fuel: chars.len().saturating_mul(8).saturating_add(64),
            chars,
            i: 0,
            depth,
            line_targets: Vec::new(),
            line_runs: None,
            line_documents: Vec::new(),
            compound_seen: false,
            cases: 0,
            output: Output::Nothing,
            groups: Vec::new(),
            bodies: Vec::new(),
            head: None,
            chained: false,
            given: None,
            reads: Reads::Data,
            subs: Vec::new(),
            place: Place::new(&out.order),
            procsub_end: None,
            word_procsub: None,
            testing: false,
            closed: false,
            short_head: false,
            braced: false,
            out,
        }
    }
}

impl Lexer<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.i).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.i + offset).copied()
    }

    /// Whether the `#` at `self.i` starts a comment: it begins a word, and no process substitution's
    /// word goes on there.
    fn at_comment(&self) -> bool {
        cmd_word_boundary(&self.chars, self.i) && self.procsub_end != Some(self.i)
    }

    /// Lex the whole script.
    pub(super) fn run(&mut self, indirect: bool) {
        let mut cmd = Pending::default();
        let mut heredocs: Vec<Heredoc> = Vec::new();
        // Here-documents that have been read and their consumers have not.
        let mut bodies: Vec<(Heredoc, String)> = Vec::new();
        // A newline or single `&` was seen at this level: later commands are indirect.
        let mut after_break = false;
        // What the current line's commands read from stdin (a here-document's consumer).
        let mut line_reads = Reads::Data;
        loop {
            self.enter(&mut cmd);
            self.skip_blanks();
            let Some(c) = self.peek() else {
                let reads = self.flush(&mut cmd, indirect || after_break, false);
                self.place.next(&mut self.out.order, false, &[]);
                self.here_documents(bodies, line_reads.max(reads));
                break;
            };
            match c {
                '#' if self.at_comment() => self.skip_comment(),
                '\n' => {
                    self.i += 1;
                    for doc in heredocs.drain(..) {
                        let body = self.read_heredoc_body(&doc);
                        bodies.push((doc, body));
                    }
                    if (cmd.piped_in || self.chained) && cmd.is_empty() {
                        // After `|`, `&&` and `||` the line goes on.
                        after_break = true;
                        continue;
                    }
                    // The last ones are the last command's.
                    let others = bodies.len().saturating_sub(cmd.heredocs);
                    let own = bodies.iter().skip(others);
                    cmd.documents = own.map(|(doc, body)| doc.word(body)).collect();
                    let words = self.place.words_asked(&cmd.words);
                    line_reads =
                        line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                    self.chained = false;
                    self.testing = false;
                    self.place.next(&mut self.out.order, false, &words);
                    self.here_documents(std::mem::take(&mut bodies), line_reads);
                    line_reads = Reads::Data;
                    after_break = true;
                }
                ';' => {
                    self.i += 1;
                    // `;;`, `;&`, `;|` and `;;&` end a `case` arm.
                    let ends_arm = self.cases > 0 && matches!(self.peek(), Some(';' | '&' | '|'));
                    if ends_arm || self.peek() == Some(';') {
                        self.i += 1;
                    }
                    let words = self.place.words_asked(&cmd.words);
                    line_reads =
                        line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                    self.chained = false;
                    self.testing = false;
                    self.place.next(&mut self.out.order, false, &words);
                    if ends_arm {
                        if self.peek() == Some('&') {
                            self.i += 1;
                        }
                        self.place.part(&mut self.out.order);
                        if self.case_pattern() {
                            cmd.words.push(Word {
                                text: "esac".to_string(),
                                ..Word::default()
                            });
                        }
                    }
                }
                '&' => match self.peek_at(1) {
                    Some('&') => {
                        self.i += 2;
                        let words = cmd.words.clone();
                        line_reads =
                            line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                        self.chained = true;
                        self.place.and(&mut self.out.order, &words);
                    }
                    Some('>') => {
                        self.i += 1;
                        cmd.both = true;
                        self.redirection(&mut cmd, &mut heredocs);
                    }
                    _ => {
                        self.i += 1;
                        self.out.forks = true;
                        self.out.background = true;
                        cmd.background = true;
                        line_reads =
                            line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                        self.chained = false;
                        self.testing = false;
                        self.place.next(&mut self.out.order, true, &[]);
                        after_break = true;
                    }
                },
                '|' => {
                    self.i += 1;
                    let pipe = match self.peek() {
                        Some('|') => {
                            self.i += 1;
                            false
                        }
                        Some('&') => {
                            self.i += 1;
                            true
                        }
                        _ => true,
                    };
                    let decoder = encoded::decoder(&cmd.words).filter(|_| pipe);
                    let given = cmd.heredocs_before + cmd.heredocs;
                    for doc in heredocs.iter_mut().rev().take(given) {
                        doc.decoders.extend(decoder);
                    }
                    // A compound command that writes a pipe runs in a subshell, in bash and zsh
                    // alike: its steps are a script's.
                    let ends = ends_compound(&cmd.words);
                    let opened = self.groups.last().map(|g| g.steps).filter(|_| pipe && ends);
                    line_reads =
                        line_reads.max(self.flush(&mut cmd, indirect || after_break, pipe));
                    if let Some(at) = opened {
                        self.out.steps.insert(
                            at,
                            Step::Enter {
                                process: false,
                                kept: false,
                            },
                        );
                        // The functions defined in it keep the steps of their bodies.
                        for function in &mut self.out.functions {
                            function.moved_on(at);
                        }
                        self.out.steps.push(Step::Leave);
                    }
                    self.chained |= !pipe;
                    if pipe {
                        self.place.pipe(&mut self.out.order);
                    } else {
                        self.place.or(&mut self.out.order);
                    }
                    cmd.after_pipe = true;
                }
                // zsh's `=(…)` is a process substitution, as `<(…)` is.
                '<' | '>' | '=' if c != '=' || self.peek_at(1) == Some('(') => {
                    // zsh's short loop or function body may begin with a redirection, and a command
                    // of its input alone prints it (`for i (1) <d.txt`, `for ((…)) <d.txt`,
                    // `f() <d.txt`). The input of `[[ … ]]` stays its own.
                    let arithmetic_for = self.closed && !ends_test(&cmd.words);
                    if arithmetic_for || (is_head(&cmd.words) && !is_function_name(&cmd.words)) {
                        self.short_head = arithmetic_for;
                        line_reads =
                            line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                    }
                    self.redirection(&mut cmd, &mut heredocs)
                }
                '(' if is_head(&cmd.words)
                    || self.closed
                    || cmd
                        .words
                        .iter()
                        .all(|w| is_reserved(w) || (w.text == "time" && !w.quoted)) =>
                {
                    if std::mem::take(&mut self.closed) {
                        // `if [[ … ]] ( … )`, `for ((…)) ( … )`: the head ends, its body begins.
                        self.short_head = true;
                        line_reads =
                            line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                    } else if is_head(&cmd.words) {
                        // `f() ( … )`: the definition ends, its body begins.
                        line_reads =
                            line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                    }
                    if let Some(expression) = self.arithmetic() {
                        self.scan_expansions(&expression);
                        continue;
                    }
                    self.i += 1;
                    match self.matching_paren() {
                        Some(body) => {
                            let given = cmd.stdin.clone().or_else(|| self.given());
                            let depth = self.depth + 1;
                            let here = self.out.order.here();
                            self.place.command(&mut self.out.order);
                            self.out.subshell = true;
                            self.out.forks = true;
                            let script = parse_given(&body, given, depth, true, self.out);
                            self.out.order.back(here);
                            match self.head.take() {
                                // `f() ( … )`
                                Some(function) => function.ends(script, self.out),
                                None => cmd.subshell = Some(script),
                            }
                        }
                        // What follows is still read, as commands of this level.
                        None => self.out.unparseable = true,
                    }
                }
                ')' => {
                    // A `case` pattern or a stray paren ends the command.
                    self.i += 1;
                    self.compound_seen = true;
                    line_reads =
                        line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                }
                _ => {
                    let start = self.i;
                    let Some(word) = self.read_word() else {
                        self.read_plainly(start);
                        continue;
                    };
                    if std::mem::take(&mut self.closed) {
                        // After `[[ … ]]` or `for ((…))` a word begins another command: `then`, `do`
                        // or `{` as after `;`, else the body of zsh's short form (`if [[ … ]] cmd`,
                        // `for ((…)) cmd`).
                        self.short_head = !is_reserved(&word);
                        line_reads =
                            line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                    }
                    let reserved = !word.quoted && cmd.words.iter().all(is_reserved);
                    let plain = |text: &str| !word.quoted && word.text == text;
                    let opens_test = reserved && plain("[[");
                    let ends_test = self.testing && plain("]]");
                    let arithmetic_for = matches!(cmd.words.split_last(),
                        Some((last, before)) if last.text == "for" && !last.quoted
                            && before.iter().all(is_reserved))
                        && !word.quoted
                        && word.text.starts_with("((")
                        && word.text.ends_with("))");
                    self.testing = (self.testing || opens_test) && !ends_test;
                    self.closed = ends_test || arithmetic_for;
                    if reserved && word.text == "case" && self.case_head() {
                        if let Some(group) = self.groups.last_mut() {
                            group.stdin = cmd.stdin.clone();
                        }
                        continue;
                    }
                    if reserved && word.text == "esac" {
                        self.cases = self.cases.saturating_sub(1);
                    }
                    // `2>file`: an all-digit word glued to a redirection is a descriptor; so is a
                    // `{name}` (bash 4.1+ and zsh: `{fd}>file` opens one and names it).
                    let named = word
                        .text
                        .strip_prefix('{')
                        .and_then(|rest| rest.strip_suffix('}'))
                        .is_some_and(|name| {
                            name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        });
                    let glued = matches!(self.peek(), Some('<' | '>'))
                        && !word.quoted
                        && !word.text.is_empty()
                        && (word.text.chars().all(|c| c.is_ascii_digit()) || named)
                        && self.i > start;
                    let lone_brace = word.text == "{" && !word.quoted && !word.splits;
                    let body_begins = is_head(&cmd.words) && !is_function_name(&cmd.words);
                    if (lone_brace && !cmd.words.is_empty()) || body_begins {
                        // `f() {`, `function f {`, zsh's `f() command` and `for i (1 2) command`:
                        // the head ends, its body begins (`for i (1) 2>/dev/null cmd` with a
                        // redirection).
                        line_reads =
                            line_reads.max(self.flush(&mut cmd, indirect || after_break, false));
                    }
                    cmd.procsubs.extend(self.word_procsub.take());
                    if glued {
                        cmd.glued_fd = Some(word.text);
                    } else {
                        cmd.words.push(word);
                    }
                }
            }
        }
        if !heredocs.is_empty() {
            // Here-documents with no body line: bash runs them with an empty body.
            heredocs.clear();
        }
    }

    /// Read the `bodies` of a line whose commands have been read: what those read from their standard
    /// input says what a body is.
    fn here_documents(&mut self, bodies: Vec<(Heredoc, String)>, reads: Reads) {
        let targets = std::mem::take(&mut self.line_targets);
        let runs = self.line_runs.take().unwrap_or_default();
        let commands = std::mem::take(&mut self.line_documents);
        let mut commands = commands
            .iter()
            .flat_map(|command| std::iter::repeat_n(command, command.documents));
        for (doc, body) in bodies {
            let command = commands.next();
            let code = command.and_then(|command| match command.reads {
                Reads::Interpreter(language) if doc.decoders.is_empty() => {
                    Some((command, language))
                }
                _ => None,
            });
            if let Some((command, language)) = code {
                opaque_code(self.out, language, &body);
                written::named_by_code(self.out, language, &body, &command.args);
                written::may_hold(self.out, targets.iter().cloned(), Some(language), &body);
                written::ran_since(self.out, command.runs);
                // `python3 - <<EOF | sh`
                let printed = command.piped && matches!(reads, Reads::Shell | Reads::Lines);
                self.out.write_then_run |= printed && inline::spells_family(language, &body);
                self.out.stdin_code.push(body);
                continue;
            }
            match reads {
                Reads::Shell | Reads::Lines if !doc.decoders.is_empty() => {
                    let code = doc.decoded(&body, self.out);
                    runs_output(self.out, Some(&code), self.depth);
                }
                Reads::Shell | Reads::Lines => {
                    // This shell puts its variables into an expanding body, and runs the lines it reads
                    // itself.
                    self.out.subshell = doc.expands || reads == Reads::Lines;
                    parse_perhaps(&body, self.depth + 1, self.out);
                }
                Reads::Elsewhere(place) => {
                    elsewhere::runs(self.out, place, &body, self.depth);
                }
                Reads::Interpreter(language) if !doc.decoders.is_empty() => {
                    let code = doc.decoded(&body, self.out);
                    reads_code(self.out, language, &code);
                }
                Reads::Interpreter(language) => {
                    opaque_code(self.out, language, &body);
                    self.out.stdin_code.push(body);
                }
                Reads::Data => {
                    written::record(self.out, &targets, &body, self.depth);
                    written::ran_since(self.out, runs);
                    if doc.expands {
                        self.scan_expansions(&body);
                    }
                }
            }
        }
    }

    /// After `case`: past its subject, `in` and the first pattern, whose substitutions run but
    /// which name no command. `false`, with nothing consumed, when no `in` follows.
    fn case_head(&mut self) -> bool {
        let start = self.i;
        self.skip_space();
        let subject = self.i;
        let named = self.read_word().is_some() && self.i > subject;
        self.skip_space();
        let opens = named
            && self
                .read_word()
                .is_some_and(|word| word.text == "in" && !word.quoted);
        if opens {
            self.cases += 1;
            self.compound_seen = true;
            self.groups.push(Group {
                before: std::mem::take(&mut self.output),
                stdin: None,
                reads: Reads::Data,
                since: self.out.commands.len(),
                steps: self.out.steps.len(),
            });
            self.place.open(&mut self.out.order);
            self.place.part(&mut self.out.order);
            if self.case_pattern() {
                self.close();
                self.place.word(&mut self.out.order, "esac");
            }
        } else {
            self.i = start;
        }
        opens
    }

    /// Before a `case` pattern or `esac`: past the `)` that ends the pattern, or past `esac`, which
    /// it returns `true` for.
    fn case_pattern(&mut self) -> bool {
        let mut first = true;
        let mut grouped = false;
        loop {
            self.skip_space();
            let start = self.i;
            match self.peek() {
                Some(')') => {
                    self.i += 1;
                    // `(a|b)*)`: zsh lets a pattern go on after its parens.
                    let goes_on = grouped && matches!(self.peek(), Some('*' | '?' | '|' | ')'));
                    grouped = false;
                    if !goes_on {
                        return false;
                    }
                }
                Some('|') => self.i += 1,
                Some('(') if first => {
                    self.i += 1;
                    grouped = true;
                }
                Some(c) if c == '(' || !is_metachar(c) => {
                    let Some(word) = self.read_word() else {
                        self.read_plainly(start);
                        return false;
                    };
                    if first && word.text == "esac" && !word.quoted {
                        self.cases = self.cases.saturating_sub(1);
                        return true;
                    }
                }
                // Not a pattern: what follows is read as commands.
                _ => return false,
            }
            first = false;
        }
    }

    /// At the word that ends a group or a compound command: what the commands inside wrote and read.
    /// A function's body does neither until the function is called.
    fn close(&mut self) -> Option<Script> {
        let open = self.groups.len();
        let group = self.groups.pop()?;
        let script = Script {
            output: std::mem::replace(&mut self.output, group.before),
            reads: group.reads,
            since: Some(group.since),
            first: group.since,
        };
        match self.bodies.pop() {
            Some((at, body)) if at == open => {
                body.ends(script, self.out);
                Some(Script {
                    first: group.since,
                    ..Script::default()
                })
            }
            other => {
                self.bodies.extend(other);
                Some(script)
            }
        }
    }

    /// What the compound command or the script being read has on its standard input.
    fn given(&self) -> Option<Rc<Stdin>> {
        let groups = self.groups.iter().rev();
        let given = groups.filter_map(|g| g.stdin.as_ref()).next();
        given.or(self.given.as_ref()).cloned()
    }

    /// Note what a command reads from the standard input of the command or the script it is in.
    fn shares(&mut self, reads: Reads) {
        let around = match self.groups.last_mut() {
            Some(group) => &mut group.reads,
            None => &mut self.reads,
        };
        *around = reads.max(*around);
    }

    /// Finish the pending command, if any. Returns what it reads from stdin.
    fn flush(&mut self, cmd: &mut Pending, indirect: bool, pipe_next: bool) -> Reads {
        let short_head = std::mem::take(&mut self.short_head);
        self.closed = false;
        self.enter(cmd);
        let mut pending = std::mem::take(cmd);
        pending.subs = std::mem::take(&mut self.subs);
        pending.pipes_out = pipe_next;
        pending.always = !self.chained && self.groups.is_empty() && !pending.piped_in && !pipe_next;
        // The word that ends a compound command stands for it.
        let ends = ends_compound(&pending.words);
        let closed = if ends { self.close() } else { None };
        let group = pending.subshell.take().or(closed);
        // A command with no words but its own input prints it: bash the file of `$(< file)`, the
        // whole of a substitution, and zsh any such input, through `more` (its READNULLCMD); also
        // after the reserved words that begin a command (`{ <file; }`, `then <file`, `! <file`).
        let prints_input =
            after_reserved(&pending.words).is_empty() && group.is_none() && pending.has_input();
        // What a redirect of the group, or of no command (`> f`, `exec 3>f`), writes: open from the
        // group's first command on, or from the next command's.
        let bare_exec = matches!(&pending.words[..], [w] if !w.quoted && w.text == "exec");
        let opened = match &group {
            Some(group) => Some(group.first),
            None if pending.words.is_empty() || bare_exec => Some(self.out.commands.len()),
            None => None,
        };
        if let Some(first) = opened {
            let ops = [">", ">>", ">|", ">&", "&>", "&>>", "<>"];
            let opens = pending
                .redirections
                .iter()
                .filter(|r| ops.contains(&r.op.as_str()));
            let files = opens
                .filter_map(|r| r.target.as_ref())
                .filter(|w| w.text != "-" && !w.text.chars().all(|c| c.is_ascii_digit()));
            let writes = files.map(|w| (first, w.text.clone()));
            self.out.group_writes.extend(writes);
        }
        if let Some(group) = &group {
            let reads = pending
                .redirections
                .iter()
                .filter(|r| r.op.starts_with('<'));
            let substituted = pending.input.iter().map(|word| Redirection {
                fd: pending.input_fd.clone(),
                op: "<".to_string(),
                target: Some(word.clone()),
            });
            let commands = [group.first, self.out.commands.len()];
            let reads = reads.cloned().chain(substituted);
            let reads = reads.map(|input| GroupRead { commands, input });
            self.out.group_reads.extend(reads);
        }
        let shares = !pending.piped_in && !pending.has_input();
        if shares {
            pending.stdin = self.given();
        }
        let targets = written::targets(&pending.redirections, &pending.words);
        if !targets.is_empty() {
            let since = group.as_ref().and_then(|group| group.since);
            let own = since.and_then(|since| self.out.commands.get(since..));
            let lists = xargs::Written::of(&targets, &pending, own.unwrap_or_default());
            self.out.listed.extend(lists);
            // `{ echo …; } > x.sh`, and a function's `f > x.sh`
            let name = pending.words.first().map(|w| w.text.as_str());
            let called = name.and_then(|name| functions::called(self.out, name));
            let output = group
                .as_ref()
                .map(|g| &g.output)
                .or(called.map(|f| &f.output));
            if let Some(text) = output.and_then(Output::text).map(str::to_string) {
                written::record(self.out, &targets, &text, self.depth);
            }
        }
        // What the commands of a compound command or a subshell read of its here-strings.
        let mut group_reads = Reads::Data;
        if let Some(group) = &group {
            group_reads = group.reads;
            let (texts, subs) = (&pending.herestrings, &pending.subs);
            runs_input(self.out, group_reads, None, texts, subs, self.depth);
            if shares {
                self.shares(group_reads);
            }
            if let Some(since) = group.since {
                feed_group(self.out, since, &pending);
            }
        }
        cmd.piped_in = pipe_next;
        if pipe_next {
            let words: Vec<&str> = pending.words.iter().map(|w| w.text.as_str()).collect();
            let before = pending.stdin.as_deref().map_or("", |stdin| &stdin.from);
            cmd.heredocs_before = pending.heredocs_before + pending.heredocs;
            let upstream = pending.stdin.as_deref().filter(|_| pending.piped_in);
            let copied = match (xargs::copies(&pending.words), pending.ahead.is_empty()) {
                (false, _) => Vec::new(),
                (true, false) => pending.ahead.clone(),
                (true, true) => upstream.map(|s| s.copied.clone()).unwrap_or_default(),
            };
            let line = xargs::spelled(&pending.words).filter(|_| group.is_none());
            let line = match upstream {
                Some(upstream) => {
                    (upstream.line.as_ref().zip(line)).map(|(a, b)| format!("{a} | {b}"))
                }
                None => line.filter(|_| !pending.has_input()),
            };
            let mut prints = upstream.map_or_else(Vec::new, |stdin| stdin.prints.clone());
            match group.as_ref().and_then(|group| group.since) {
                Some(since) => {
                    let commands = self.out.commands.get(since..).unwrap_or_default();
                    prints.extend(commands.iter().flat_map(|cmd| xargs::emitted(&cmd.words)));
                }
                None => prints.extend(xargs::emitted(&pending.words)),
            }
            let own = match group.as_ref().and_then(|group| group.since) {
                Some(since) => self.out.commands.get(since..).unwrap_or_default(),
                None => &[],
            };
            let own = own.iter().flat_map(|cmd| &cmd.words);
            let own = own.chain(&pending.words).filter(|w| xargs::has_home(w));
            let mut homes = upstream.map_or_else(Vec::new, |stdin| stdin.homes.clone());
            homes.extend(own.map(|w| w.text.clone()));
            cmd.stdin = Some(Rc::new(Stdin {
                from: format!("{before} {}", words.join(" ")),
                copied,
                line,
                prints,
                homes,
                text: match group {
                    Some(group) => group.output,
                    None => pipe_output(&pending, self.out),
                },
            }));
        } else if let Some(group) = group {
            self.output = std::mem::take(&mut self.output).then(group.output);
        }
        if !targets.is_empty() {
            self.line_runs.get_or_insert(self.out.runs.len());
            self.line_targets.extend(targets.iter().cloned());
        }
        let mut documents_of = Documents {
            documents: pending.heredocs,
            reads: group_reads,
            piped: pipe_next,
            runs: self.out.runs.len(),
            args: match pending.heredocs {
                0 => Vec::new(),
                _ => pending.words.iter().skip(1).cloned().collect(),
            },
        };
        if pending.words.is_empty() {
            if prints_input && !pipe_next {
                self.output = std::mem::take(&mut self.output).then(Output::Unknown);
            }
            self.line_documents.push(documents_of);
            return group_reads;
        }
        let head = defines_function(&pending.words).then(|| pending.words.clone());
        if is_head(&pending.words) || short_head {
            self.place.head(&mut self.out.order, head.is_some());
        } else {
            let piped = pending.stdin.clone().filter(|_| pending.piped_in);
            self.open(&pending.words, &pending.openers, piped);
        }
        if prints_input && !pipe_next {
            // Within the group or compound command its reserved words open or go on.
            self.output = std::mem::take(&mut self.output).then(Output::Unknown);
        }
        let indirect = indirect || self.compound_seen;
        self.compound_seen |= pending.words.first().is_some_and(|w| {
            !w.quoted
                && matches!(
                    w.text.as_str(),
                    "for" | "select" | "while" | "until" | "if" | "case" | "function" | "repeat"
                )
        });
        let herestrings = pending.herestrings.clone();
        let documents = std::mem::take(&mut pending.documents);
        let subs = pending.subs.clone();
        let stdin = pending.stdin.clone();
        let output_runs = pending.output_runs;
        let silent = pending.words.iter().all(|w| {
            !w.quoted && (RESERVED.contains(&w.text.as_str()) || assignment_name(w).is_some())
        });
        let before = self.out.commands.len();
        let mut reads = finish_command(pending, indirect, self.depth, self.out);
        documents_of.reads = reads;
        self.line_documents.push(documents_of);
        if reads == Reads::Lines {
            // It runs lines that the loop around it reads.
            let given = self.given();
            runs_input(self.out, reads, given.as_deref(), &[], &[], self.depth);
        }
        if shares || reads == Reads::Lines {
            self.shares(reads);
        }
        reads = reads.max(group_reads);
        if let Some(head) = head {
            let mut body = Body::after(&head, self.out);
            body.set_aside(self.out.positional.take());
            self.head = Some(body);
        } else if let Some((_, body)) = self.bodies.last_mut() {
            body.reads(&self.out.commands);
        }
        let recorded = self.out.commands.get(before..).unwrap_or_default();
        // The command it recorded is the last one (anything nested in it comes first).
        let written = match recorded.last() {
            Some(recorded) => command_output(
                recorded,
                &herestrings,
                &documents,
                &subs,
                stdin.map(|stdin| stdin.text.clone()),
                self.out,
            ),
            None if silent => Output::Nothing,
            None => Output::Unknown,
        };
        if let Output::Decoded(text) = &written {
            written::decoded(self.out, &targets, text, self.depth);
        }
        if output_runs {
            // `cmd > >(sh)`: what the command writes runs as shell code.
            executed(self.out, By::Shell, None);
            self.out.opaque = true;
            runs_output(self.out, Some(&written), self.depth);
        } else if !pipe_next {
            self.output = std::mem::take(&mut self.output).then(written);
        }
        reads
    }

    /// Follow the reserved words that begin a command, up to its first other word.
    fn enter(&mut self, cmd: &mut Pending) {
        while let Some(word) = cmd.words.get(cmd.entered) {
            if opens_compound(word) {
                cmd.openers.push(self.out.steps.len());
            }
            let begins_loop = !word.quoted && matches!(word.text.as_str(), "for" | "foreach");
            if is_reserved(word) || begins_loop {
                self.place.word(&mut self.out.order, &word.text);
            } else {
                self.place.command(&mut self.out.order);
            }
            let last = !is_reserved(word) || word.text == "select";
            cmd.entered = if last { usize::MAX } else { cmd.entered + 1 };
        }
    }

    /// Collect apart what the groups and compound commands that `words` open write and read of
    /// `stdin`; `openers` is where the steps of each begin ([`Pending::openers`]).
    fn open(&mut self, words: &[Word], openers: &[usize], stdin: Option<Rc<Stdin>>) {
        let mut openers = openers.iter();
        for word in words.iter().take_while(|w| !w.quoted) {
            match word.text.as_str() {
                "{" | "if" | "while" | "until" | "for" | "select" => {
                    let steps = openers.next().copied().unwrap_or(self.out.steps.len());
                    self.groups.push(Group {
                        before: std::mem::take(&mut self.output),
                        stdin: stdin.clone(),
                        reads: Reads::Data,
                        since: self.out.commands.len(),
                        steps,
                    });
                    if let Some(function) = self.head.take() {
                        self.bodies.push((self.groups.len(), function));
                    }
                    if matches!(word.text.as_str(), "for" | "select") {
                        break;
                    }
                }
                _ if is_reserved(word) => {}
                _ => break,
            }
        }
        // `f() command`
        self.head = None;
    }

    /// Spaces, tabs and line continuations.
    fn skip_blanks(&mut self) {
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' || c == '\r' {
                self.i += 1;
            } else if c == '\\' && self.peek_at(1) == Some('\n') {
                self.i += 2;
            } else {
                break;
            }
        }
    }

    /// Blanks, newlines and comments.
    fn skip_space(&mut self) {
        loop {
            self.skip_blanks();
            match self.peek() {
                Some('\n') => self.i += 1,
                Some('#') if self.at_comment() => self.skip_comment(),
                _ => return,
            }
        }
    }

    fn skip_comment(&mut self) {
        while let Some(c) = self.peek() {
            if c == '\n' {
                break;
            }
            self.i += 1;
        }
    }

    /// Lex a redirection operator and its target at `self.i`.
    fn redirection(&mut self, cmd: &mut Pending, heredocs: &mut Vec<Heredoc>) {
        let fd = cmd.glued_fd.take();
        let both = std::mem::take(&mut cmd.both);
        let first = self.peek().unwrap_or('>');
        self.i += 1;
        // Process substitution is an argument, not a redirection.
        if self.peek() == Some('(') {
            self.i += 1;
            match self.matching_paren() {
                Some(body) => {
                    self.procsub_end = Some(self.i);
                    self.out.substitution = true;
                    self.out.subshell = true;
                    let text = format!("{first}({body})");
                    let script = parse_perhaps(&body, self.depth + 1, self.out);
                    if script.output.text().is_some() || script.output.decoded() {
                        cmd.procsubs.push((text.clone(), script.output));
                    }
                    cmd.words.push(Word {
                        text,
                        dynamic: true,
                        ..Word::default()
                    });
                }
                None => {
                    // What follows is still read, as commands of this level.
                    self.out.unparseable = true;
                    self.flush(cmd, true, false);
                }
            }
            return;
        }
        let mut op = if both { "&".to_string() } else { String::new() };
        op.push(first);
        let mut heredoc = false;
        let mut herestring = false;
        let mut strip_tabs = false;
        let mut writes = first == '>';
        match (first, self.peek()) {
            ('<', Some('<')) => {
                self.i += 1;
                op.push('<');
                if self.peek() == Some('<') {
                    self.i += 1;
                    op.push('<');
                    herestring = true;
                } else {
                    heredoc = true;
                    if self.peek() == Some('-') {
                        self.i += 1;
                        op.push('-');
                        strip_tabs = true;
                    }
                }
            }
            ('<', Some('>')) => {
                self.i += 1;
                op.push('>');
                writes = true;
            }
            ('>', Some(c @ ('>' | '|' | '&'))) | ('<', Some(c @ '&')) => {
                self.i += 1;
                op.push(c);
            }
            _ => {}
        }
        self.skip_blanks();
        let reads = first == '<' && !heredoc && !herestring;
        if reads && self.peek() == Some('<') && self.peek_at(1) == Some('(') {
            // `cmd < <(…)`: read as a word, which is its input rather than an argument.
            let words = cmd.words.len();
            self.redirection(cmd, heredocs);
            if cmd.words.len() > words {
                cmd.input = cmd.words.pop();
                cmd.input_fd = fd;
            }
            return;
        }
        if first == '>' && self.peek() == Some('>') && self.peek_at(1) == Some('(') {
            // `cmd > >(…)`: the output goes to a process substitution, which may run it as code.
            self.i += 2;
            let Some(body) = self.matching_paren() else {
                self.out.unparseable = true;
                return;
            };
            self.procsub_end = Some(self.i);
            self.out.substitution = true;
            self.out.subshell = true;
            let script = parse_perhaps(&body, self.depth + 1, self.out);
            cmd.output_runs |= script.reads >= Reads::Shell;
            cmd.redirections.push(Redirection {
                fd,
                op: ">(".to_string(),
                target: None,
            });
            return;
        }
        let start = self.i;
        let target = match self.peek() {
            Some(c) if !is_metachar(c) => self.read_word(),
            _ => None,
        };
        let Some(target) = target else {
            if self.i > start {
                self.read_plainly(start);
            }
            self.out.unparseable = true;
            return;
        };
        cmd.redirections.push(Redirection {
            fd,
            op,
            target: Some(target.clone()),
        });
        if heredoc {
            cmd.heredocs += 1;
            let doc = Heredoc {
                delimiter: target.text,
                strip_tabs,
                expands: !target.quoted,
                decoders: Vec::new(),
            };
            cmd.ahead.extend(self.body_ahead(heredocs, &doc));
            heredocs.push(doc);
        } else if herestring {
            cmd.herestrings.push(target);
        } else {
            let descriptor = target.text == "-" || target.text.chars().all(|c| c.is_ascii_digit());
            if target.text.contains('(') && !target.plain_parens {
                self.out.group_files.push(target.text.clone());
            }
            if first == '<' && !descriptor {
                self.out.input_files.push(target.text.clone());
            }
            if writes && !descriptor {
                self.out.output_files.push(target.text.clone());
            }
            if writes && !is_harmless_target(&target.text) {
                cmd.writes_file = true;
            }
        }
    }

    /// The body of the here-document `doc`, whose line the lexer is still on, past those of the
    /// `earlier` ones of the line; nothing is consumed. Only for a script that names `xargs`, whose
    /// command is recorded before the bodies are read. `None` without one.
    fn body_ahead(&mut self, earlier: &[Heredoc], doc: &Heredoc) -> Option<Word> {
        /// Most here-documents of a line read past.
        const MOST: usize = 8;
        let xargs = ['x', 'a', 'r', 'g', 's'];
        if earlier.len() > MOST || !self.chars.windows(xargs.len()).any(|w| w == xargs) {
            return None;
        }
        let start = self.i;
        let line = self.find(|skip, i| skip.next_line(i))?;
        self.i = line;
        for earlier in earlier {
            self.read_heredoc_body(earlier);
        }
        let body = self.read_heredoc_body(doc);
        self.i = start;
        Some(doc.word(&body))
    }

    /// Consume here-document body lines up to the delimiter line (or the end).
    fn read_heredoc_body(&mut self, doc: &Heredoc) -> String {
        let mut body = String::new();
        while self.i < self.chars.len() {
            let mut line = String::new();
            while let Some(c) = self.peek() {
                self.i += 1;
                if c == '\n' {
                    break;
                }
                line.push(c);
            }
            let check = if doc.strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line.as_str()
            };
            // A line may end in a carriage return, like the delimiter's.
            if check.trim_end_matches('\r') == doc.delimiter {
                break;
            }
            body.push_str(&line);
            body.push('\n');
        }
        body
    }

    /// The index `find` returns for `self.i`, within the level's budget.
    fn find(&mut self, find: impl FnOnce(&mut Skip, usize) -> Option<usize>) -> Option<usize> {
        let mut skip = Skip {
            chars: &self.chars,
            fuel: self.fuel,
        };
        let found = find(&mut skip, self.i);
        self.fuel = skip.fuel;
        found
    }

    /// The text from `self.i` to `end`, consumed with the closing character there.
    fn take_to(&mut self, end: usize) -> Option<String> {
        let body = self.chars.get(self.i..end)?.iter().collect();
        self.i = end + 1;
        Some(body)
    }

    /// After the `(` of shell code: the text up to its `)`, which is consumed. `None` when
    /// unbalanced.
    fn matching_paren(&mut self) -> Option<String> {
        let end = self.find(|skip, i| skip.code(i, 0))?;
        self.take_to(end)
    }

    /// At `((`: the expression of `((…))` arithmetic, which is consumed. `None` for nested
    /// subshells.
    fn arithmetic(&mut self) -> Option<String> {
        let end = self.find(|skip, i| skip.arithmetic(i, 0))?;
        let expression = self.chars.get(self.i + 2..end - 2)?.iter().collect();
        self.i = end;
        Some(expression)
    }

    /// Read the text from `start` on, which does not balance, as plain words ([`plain`]): what
    /// follows the unreadable part is still checked. Consumes the rest.
    fn read_plainly(&mut self, start: usize) {
        self.out.unparseable = true;
        self.i = self.chars.len();
        let text = plain(self.chars.get(start..).unwrap_or_default());
        self.out.subshell = true;
        parse_into(&text, self.depth + 1, true, self.out);
    }

    /// After an opening backtick: the unescaped body up to the closing one, consumed.
    fn backtick_body(&mut self) -> Option<String> {
        let mut body = String::new();
        while let Some(c) = self.peek() {
            self.i += 1;
            match c {
                '`' => return Some(body),
                '\\' => {
                    let next = self.peek()?;
                    self.i += 1;
                    if !matches!(next, '`' | '\\' | '$') {
                        body.push('\\');
                    }
                    body.push(next);
                }
                _ => body.push(c),
            }
        }
        None
    }

    /// After `${`: the body up to its `}`, consumed. `quoted` inside double quotes.
    fn brace_body(&mut self, quoted: bool) -> Option<String> {
        let end = self.find(|skip, i| skip.brace(i, quoted, 0))?;
        self.take_to(end)
    }

    /// Recurse into the substitutions of an array literal's elements.
    fn scan_elements(&mut self, text: &str) {
        let mut inner = Lexer::new(text, self.depth, self.out);
        let mut sink = Pending::default();
        loop {
            inner.skip_blanks();
            let start = inner.i;
            match inner.peek() {
                None => return,
                Some('#') if inner.at_comment() => inner.skip_comment(),
                Some('<' | '>') if inner.peek_at(1) == Some('(') => {
                    inner.redirection(&mut sink, &mut Vec::new());
                }
                Some(c) if is_metachar(c) && c != '(' => inner.i += 1,
                Some(_) => {
                    if inner.read_word().is_none() {
                        inner.read_plainly(start);
                    }
                }
            }
        }
    }

    /// Recurse into the substitutions of expandable text (a here-document body, a `${…}`, an
    /// arithmetic expression).
    pub(super) fn scan_expansions(&mut self, text: &str) {
        let mut inner = Lexer::new(text, self.depth, self.out);
        let mut sink = Word::default();
        while inner.peek().is_some() {
            if inner.dq_char(&mut sink, None).is_none() {
                inner.out.unparseable = true;
                return;
            }
        }
    }

    /// [`Lexer::scan_expansions`] for the body of an unquoted `${…}`, whose process substitutions
    /// run too: bash runs `<(…)` and `>(…)` there (`${x:-<(cmd)}`), also in a `${…}` inside it, and
    /// zsh a `=(…)` that begins a word (`${x:-=(cmd)}`).
    fn scan_braced(&mut self, text: &str) {
        let mut inner = Lexer::new(text, self.depth, self.out);
        inner.braced = true;
        let mut sink = Word::default();
        while let Some(c) = inner.peek() {
            let opens = inner.peek_at(1) == Some('(');
            let word_begins = inner
                .i
                .checked_sub(1)
                .and_then(|at| inner.chars.get(at))
                .is_some_and(|c| matches!(c, '-' | '+' | '?'));
            let read = match c {
                '<' | '>' if opens => inner.braced_procsub(),
                '=' if opens && word_begins => inner.braced_procsub(),
                _ => inner.dq_char(&mut sink, None),
            };
            if read.is_none() {
                inner.out.unparseable = true;
                return;
            }
        }
    }

    /// At `<(`, `>(` or `=(` in a `${…}`: its commands, which run, are read.
    fn braced_procsub(&mut self) -> Option<()> {
        self.i += 2;
        let body = self.matching_paren()?;
        self.out.substitution = true;
        self.out.subshell = true;
        parse_perhaps(&body, self.depth + 1, self.out);
        Some(())
    }

    /// Read one word at `self.i`. `None` on an unterminated quote or substitution.
    fn read_word(&mut self) -> Option<Word> {
        let start = self.i;
        let mut word = Word::default();
        self.word_procsub = None;
        // It holds a group outside quotes.
        let mut group = false;
        // A process substitution after only `/`s, as the word's text then stands.
        let mut slashed: Option<(usize, Output)> = None;
        while let Some(c) = self.peek() {
            match c {
                '<' | '>'
                    if self.peek_at(1) == Some('(') && (word.quoted || !word.text.is_empty()) =>
                {
                    // `a<(…)`, `--file=>(…)`: inside a word bash and zsh run a process
                    // substitution too, and put its file's name there (`/<(…)` is `//dev/fd/63`).
                    self.i += 2;
                    let body = self.matching_paren()?;
                    self.out.substitution = true;
                    self.out.subshell = true;
                    let script = parse_perhaps(&body, self.depth + 1, self.out);
                    let only_slashes = word.text.chars().all(|c| c == '/');
                    word.text.push(c);
                    word.text.push('(');
                    word.text.push_str(&body);
                    word.text.push(')');
                    word.dynamic = true;
                    let known = script.output.text().is_some() || script.output.decoded();
                    slashed = (only_slashes && known).then_some((word.text.len(), script.output));
                }
                c if is_metachar(c) => {
                    // `f()`, `a=(1 2)`: a paren inside a command is part of its word.
                    if c == '(' {
                        self.i += 1;
                        let array = !word.quoted && word.text.ends_with('=');
                        let end = self.find(|skip, i| match array {
                            true => skip.array(i, 0),
                            false => skip.glob(i, 0),
                        })?;
                        let body = self.take_to(end)?;
                        match array {
                            true => self.scan_elements(&body),
                            false => self.scan_expansions(&body),
                        }
                        if !array && zsh::qualifier_runs_code(&body) {
                            // zsh's `*(e:'…':)` runs the string for each file it matches.
                            unread(self.out);
                        }
                        let ends = array || body.trim().is_empty();
                        // Any other is a group, which globs (zsh's `(a|b)`, bash's `@(a|b)`).
                        word.splits |= !ends;
                        group |= !ends;
                        word.text.push('(');
                        word.text.push_str(&body);
                        word.text.push(')');
                        if ends && !(array && self.peek() == Some('#')) {
                            // `f()`: the definition's name ends here (`f(){` has its `{` next).
                            // So does an array literal (zsh runs `a=(1)command`), but for a `#`,
                            // which bash reads on as its word.
                            break;
                        }
                        continue;
                    }
                    break;
                }
                '\\' => {
                    self.i += 1;
                    match self.peek() {
                        Some('\n') => self.i += 1,
                        Some(next) => {
                            word.text.push(next);
                            word.quoted = true;
                            self.i += 1;
                        }
                        None => {}
                    }
                }
                '\'' => {
                    self.i += 1;
                    word.quoted = true;
                    loop {
                        let c = self.peek()?;
                        self.i += 1;
                        if c == '\'' {
                            break;
                        }
                        word.text.push(c);
                    }
                }
                '"' => {
                    self.i += 1;
                    word.quoted = true;
                    loop {
                        if self.peek()? == '"' {
                            self.i += 1;
                            break;
                        }
                        self.dq_char(&mut word, Some('"'))?;
                    }
                }
                '$' => self.dollar(&mut word, false)?,
                '`' => {
                    self.i += 1;
                    let body = self.backtick_body()?;
                    self.substitute(format!("`{body}`"), &body);
                    word.text.push('`');
                    word.text.push_str(&body);
                    word.text.push('`');
                    word.dynamic = true;
                    word.splits = true;
                }
                '*' | '?' | '[' => {
                    // `a[1 << 2]=x`: the subscript is arithmetic.
                    let subscript = match c {
                        '[' => self.find(|skip, i| skip.subscript(start, i, 0)),
                        _ => None,
                    };
                    self.i += 1;
                    word.text.push(c);
                    if let Some(end) = subscript {
                        let expression = self.take_to(end)?;
                        self.scan_expansions(&expression);
                        word.text.push_str(&expression);
                        word.text.push(']');
                    } else {
                        word.splits = true;
                    }
                }
                '{' => {
                    // A lone `{` is a reserved word; inside a word it may brace-expand.
                    let lone = word.text.is_empty()
                        && self.peek_at(1).is_none_or(|n| is_metachar(n) || n == ' ');
                    word.text.push(c);
                    self.i += 1;
                    if lone && self.peek() == Some('(') {
                        break; // `{(a)}`
                    }
                    if !lone {
                        word.splits = true;
                    }
                }
                _ => {
                    word.text.push(c);
                    self.i += 1;
                }
            }
        }
        if let Some((_, output)) = slashed.filter(|(len, _)| *len == word.text.len()) {
            self.word_procsub = Some((word.text.clone(), output));
        }
        word.plain_parens = !group && word.text.contains('(');
        Some(word)
    }

    /// One unit of double-quoted (or expandable) text into `word`. `end` is the closing quote,
    /// if any. `None` on an unterminated construct.
    fn dq_char(&mut self, word: &mut Word, end: Option<char>) -> Option<()> {
        let c = self.peek()?;
        match c {
            '\\' => {
                self.i += 1;
                let next = self.peek()?;
                self.i += 1;
                if next == '\n' {
                    return Some(());
                }
                if !matches!(next, '$' | '`' | '\\') && Some(next) != end {
                    word.text.push('\\');
                }
                word.text.push(next);
            }
            '$' => self.dollar(word, true)?,
            '`' => {
                self.i += 1;
                let body = self.backtick_body()?;
                self.substitute(format!("`{body}`"), &body);
                word.text.push('`');
                word.text.push_str(&body);
                word.text.push('`');
                word.dynamic = true;
            }
            _ => {
                word.text.push(c);
                self.i += 1;
            }
        }
        Some(())
    }

    /// An expansion at `$` into `word`; `quoted` inside double quotes.
    fn dollar(&mut self, word: &mut Word, quoted: bool) -> Option<()> {
        self.i += 1;
        match self.peek() {
            Some('(') => {
                if let Some(expression) = self.arithmetic() {
                    // `$(( … ))`: a number, whose substitutions run.
                    self.scan_expansions(&expression);
                    word.text.push_str(&format!("$(({expression}))"));
                } else {
                    self.i += 1;
                    let body = self.matching_paren()?;
                    self.substitute(format!("$({body})"), &body);
                    word.text.push_str(&format!("$({body})"));
                }
                word.dynamic = true;
                word.splits |= !quoted;
            }
            Some('{') => {
                self.i += 1;
                let body = self.brace_body(quoted)?;
                // bash 5.3's `${ cmd; }` and `${| cmd; }` run `cmd` in the shell itself.
                let funsub = match body.strip_prefix('|') {
                    Some(code) => Some(code),
                    None => body.starts_with([' ', '\t', '\n']).then_some(body.as_str()),
                };
                if let Some(code) = funsub {
                    self.substitute(format!("${{{body}}}"), code);
                    word.text.push_str(&format!("${{{body}}}"));
                    word.dynamic = true;
                    word.splits |= !quoted;
                    return Some(());
                }
                match quoted && !self.braced {
                    true => self.scan_expansions(&body),
                    false => self.scan_braced(&body),
                }
                if zsh::flags(&body).is_some_and(|flags| flags.evaluates) {
                    // `${(e)x}`: zsh runs the substitutions in the value.
                    unread(self.out);
                }
                // zsh's `${=X}` splits X, also in double quotes; `${~X}` and `${^X}` glob and
                // combine it. Unquoted, they are the `${X}` of sh.
                let name = body.trim_start_matches(['=', '~', '^']);
                let modified = name.len() < body.len() && zsh::starts_name(name);
                let body = match modified {
                    true => name,
                    false => body.as_str(),
                };
                if modified && quoted {
                    unread(self.out);
                }
                word.splits |= !quoted || body.starts_with('@') || body.contains("[@]");
                word.text.push_str(&format!("${{{body}}}"));
                word.dynamic = true;
            }
            Some(mark @ ('=' | '~'))
                if (mark == '=' || !quoted)
                    && self
                        .peek_at(1)
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_') =>
            {
                // zsh's `$=X` splits X into words, as sh splits an unquoted `$X`; in double quotes
                // too, which no word here can say. `$~X` takes the value for a pattern.
                self.i += 1;
                if quoted {
                    unread(self.out);
                }
                word.text.push('$');
                while let Some(c) = self
                    .peek()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    word.text.push(c);
                    self.i += 1;
                }
                word.dynamic = true;
                word.splits = true;
            }
            Some('[') => {
                // `$[ … ]`, the old spelling of `$(( … ))`.
                word.text.push('$');
                if let Some(end) = self.find(|skip, i| skip.bracket(i + 1, 0)) {
                    let expression = self.take_to(end)?;
                    self.scan_expansions(&expression);
                    word.text.push_str(&format!("{expression}]"));
                    word.dynamic = true;
                }
                word.splits |= !quoted;
            }
            Some('\'') if !quoted => {
                // ANSI-C quoting: decoded, so `$'\x73olana'` reads as `solana`.
                self.i += 1;
                word.quoted = true;
                word.text.push_str(&self.ansi_c_body()?);
            }
            Some('"') if !quoted => {
                // `$"…"` (locale translation) reads as `"…"`.
                word.quoted = true;
            }
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                word.text.push('$');
                while let Some(c) = self
                    .peek()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    word.text.push(c);
                    self.i += 1;
                }
                word.dynamic = true;
                word.splits |= !quoted;
            }
            Some(c) if c.is_ascii_digit() || "@*#?$!-".contains(c) => {
                word.text.push('$');
                word.text.push(c);
                self.i += 1;
                word.dynamic = true;
                word.splits |= !quoted || c == '@';
            }
            _ => word.text.push('$'),
        }
        Some(())
    }

    /// After `$'`: the decoded body up to the closing quote, consumed.
    fn ansi_c_body(&mut self) -> Option<String> {
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.i += 1;
            match c {
                '\'' => return Some(out),
                '\\' => {
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        'a' => out.push('\u{7}'),
                        'b' => out.push('\u{8}'),
                        'e' | 'E' => out.push('\u{1b}'),
                        'f' => out.push('\u{c}'),
                        'v' => out.push('\u{b}'),
                        'x' => out.push(self.radix_char(16, 2)?),
                        'u' => out.push(self.radix_char(16, 4)?),
                        'U' => out.push(self.radix_char(16, 8)?),
                        '0'..='7' => {
                            self.i -= 1;
                            out.push(self.radix_char(8, 3)?);
                        }
                        other => out.push(other),
                    }
                }
                _ => out.push(c),
            }
        }
    }

    /// Up to `max` digits in `radix` as one char (`\x73`, `\163`).
    fn radix_char(&mut self, radix: u32, max: usize) -> Option<char> {
        let mut value: u32 = 0;
        let mut n = 0;
        while n < max {
            let Some(d) = self.peek().and_then(|c| c.to_digit(radix)) else {
                break;
            };
            value = value.checked_mul(radix)?.checked_add(d)?;
            self.i += 1;
            n += 1;
        }
        if n == 0 {
            return Some('\\');
        }
        Some(char::from_u32(value).unwrap_or('\u{fffd}'))
    }

    /// A command substitution body, spelled `spelling` in its word: its commands are parsed
    /// (indirect), and what it writes is kept for [`resolve`].
    fn substitute(&mut self, spelling: String, body: &str) {
        self.out.substitution = true;
        self.out.subshell = true;
        let script = parse_perhaps(body, self.depth + 1, self.out);
        self.subs.push((spelling, script.output));
    }
}

/// The words of an array literal's `body`; `None` when a command runs in it, or it holds another
/// character that ends a word.
pub(super) fn literal_words(body: &str) -> Option<Vec<Word>> {
    if ["$(", "<(", ">(", "`"].iter().any(|run| body.contains(run)) {
        return None;
    }
    let mut unused = Parsed::default();
    let mut lexer = Lexer::new(body, 1, &mut unused);
    let mut words = Vec::new();
    loop {
        lexer.skip_space();
        let start = lexer.i;
        if lexer.peek().is_none() {
            return Some(words);
        }
        words.push(lexer.read_word()?);
        if lexer.i == start {
            return None;
        }
    }
}

/// Whether `text`, code a shell runs or a program word, expands one element of an array the line
/// gives elements (`m[x]='…'; eval "${m[x]}"`), which the parser does not follow. The whole list
/// (`"${m[@]}"`) is read elsewhere.
pub(super) fn runs_element(out: &Parsed, text: &str) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        rest = &rest[at + 2..];
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let (name, after) = rest.split_at(end);
        let one = after
            .strip_prefix('[')
            .is_some_and(|subscript| !subscript.starts_with(['@', '*']));
        if one && !name.is_empty() && has_elements(out, name) {
            return true;
        }
    }
    false
}

/// Whether the line gives the array `name` elements: `name[KEY]=…`, also as an argument of
/// `declare`, or `name=(…)`.
fn has_elements(out: &Parsed, name: &str) -> bool {
    let element = format!("{name}[");
    let lists = [format!("{name}=("), format!("{name}+=(")];
    let gives = |word: &Word| {
        let text = word.text.as_str();
        (text.starts_with(&element) && text.contains("]="))
            || lists.iter().any(|list| text.starts_with(list.as_str()))
    };
    let assigned = out.steps.iter().filter_map(|step| match step {
        Step::Assign(word) => Some(word),
        _ => None,
    });
    let words = out.commands.iter().flat_map(|c| &c.words);
    words.chain(assigned).any(gives)
}

/// Most words a brace list in the program's place is expanded into ([`brace_words`]).
pub(super) const MAX_BRACE_WORDS: usize = 64;

/// Most words a brace list among the arguments is expanded into ([`brace_words`]).
pub(super) const MAX_BRACE_ARGS: usize = 256;

/// Most words the brace lists of one command make together ([`brace_words`]).
const MAX_BRACE_MADE: usize = 1024;

/// Longest word that [`brace_words`] expands.
const MAX_BRACE_TEXT: usize = 4096;

/// What brace expansion makes of a word.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Braces {
    /// It holds no comma list.
    None,
    /// The words it makes.
    Made(Vec<String>),
    /// It holds one that makes more words than the parser expands, or is longer.
    TooMany,
}

/// `words` with their brace lists expanded, as bash and zsh do before anything else: `{gh,repo}
/// delete` is `gh repo delete`, and `gh {repo,delete} o/r` is `gh repo delete o/r`. An empty word a
/// list makes is dropped, as bash drops it (`a {,} b`). `None` when no word holds a list that is
/// expanded: a quoted one, a word with an expansion and a sequence (`{1..3}`) are left as they are,
/// and so is one larger than [`MAX_BRACE_WORDS`], [`MAX_BRACE_ARGS`] or [`MAX_BRACE_TEXT`], which
/// asks ([`unread`]).
pub(super) fn brace_words(out: &mut Parsed, words: &[Word]) -> Option<Vec<Word>> {
    let mut all = Vec::with_capacity(words.len());
    let mut made = 0usize;
    for (at, word) in words.iter().enumerate() {
        let program = at == 0;
        let max = match program {
            true => MAX_BRACE_WORDS,
            false => MAX_BRACE_ARGS.min(MAX_BRACE_MADE.saturating_sub(made)),
        };
        let texts = match braces(word, max) {
            Braces::None => {
                all.push(word.clone());
                continue;
            }
            Braces::TooMany => {
                unread(out);
                all.push(word.clone());
                continue;
            }
            Braces::Made(texts) => texts,
        };
        made = made.saturating_add(texts.len());
        all.extend(
            texts
                .into_iter()
                .filter(|text| !text.is_empty())
                .map(|text| Word {
                    // The program a list makes is spelled out; an argument keeps its quoting, so a `~` it
                    // begins with is the home, and a pattern in it still globs.
                    quoted: program || word.quoted,
                    splits: !program && text.contains(['*', '?', '[', '(']),
                    plain_parens: word.plain_parens,
                    dynamic: false,
                    text,
                }),
        );
    }
    (made > 0).then_some(all)
}

/// What brace expansion makes of `word`, when it is at most `max` words.
fn braces(word: &Word, max: usize) -> Braces {
    let text = word.text.as_str();
    if !word.splits || word.dynamic || !text.contains('{') || !text.contains(',') {
        return Braces::None;
    }
    match text.len() > MAX_BRACE_TEXT {
        true if text.contains('}') => Braces::TooMany,
        true => Braces::None,
        false => brace_expand(text, max),
    }
}

/// The words a brace expansion makes of `text`: one for each part of a comma list (`a{b,c}d` is
/// `abd acd`), nested lists too. [`Braces::TooMany`] for more than `max` words.
pub(super) fn brace_expand(text: &str, max: usize) -> Braces {
    let mut made = Vec::new();
    // Texts still to expand, the next on top.
    let mut pending = vec![text.to_string()];
    let mut expanded = false;
    while let Some(text) = pending.pop() {
        match first_brace_list(&text) {
            Some(parts) => {
                expanded = true;
                pending.extend(parts.into_iter().rev());
            }
            None => made.push(text),
        }
        if made.len() + pending.len() > max {
            return Braces::TooMany;
        }
    }
    match expanded {
        true => Braces::Made(made),
        false => Braces::None,
    }
}

/// `text` with its first comma list expanded, one text for each part (`a{b,c}{d,e}` is `ab{d,e}`
/// and `ac{d,e}`); `None` when it holds none. An unmatched `{`, or a group with no comma, is text.
/// One pass: each `{` is matched to its `}` as it closes.
fn first_brace_list(text: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = text.chars().collect();
    // The `{`s still open, each with the commas of its own level.
    let mut open: Vec<(usize, Vec<usize>)> = Vec::new();
    // The list that opens first: its `{`, its `}` and its commas.
    let mut first: Option<(usize, usize, Vec<usize>)> = None;
    for (at, &c) in chars.iter().enumerate() {
        match c {
            '{' => open.push((at, Vec::new())),
            ',' => {
                if let Some((_, commas)) = open.last_mut() {
                    commas.push(at);
                }
            }
            '}' => {
                let Some((start, commas)) = open.pop() else {
                    continue;
                };
                let earlier = first.as_ref().is_none_or(|(other, ..)| start < *other);
                if !commas.is_empty() && earlier {
                    first = Some((start, at, commas));
                }
            }
            _ => {}
        }
    }
    let (start, close, commas) = first?;
    let mut bounds = vec![start];
    bounds.extend(commas);
    bounds.push(close);
    let before: String = chars.iter().take(start).collect();
    let after: String = chars.iter().skip(close + 1).collect();
    let parts = bounds.windows(2).map(|part| {
        let part: String = chars.iter().take(part[1]).skip(part[0] + 1).collect();
        format!("{before}{part}{after}")
    });
    Some(parts.collect())
}

/// Text the lexer cannot read, as words: quotes, escapes, parentheses, comments and
/// here-documents are taken apart, so nothing after the part that does not balance is hidden.
fn plain(chars: &[char]) -> String {
    let mut text = String::with_capacity(chars.len());
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '\'' | '"' | '\\' => {}
            '(' | ')' | '`' => text.push('\n'),
            '<' | '#' => text.push(' '),
            '$' | '{' | '}' if !in_simple_expansion(chars, i) => text.push(' '),
            _ => text.push(c),
        }
    }
    text
}

/// Whether the `$`, `{` or `}` at `i` belongs to `$NAME` or `${NAME}`.
fn in_simple_expansion(chars: &[char], i: usize) -> bool {
    let name = |c: &char| c.is_ascii_alphanumeric() || *c == '_';
    let open = match chars.get(i) {
        Some('$') if chars.get(i + 1) != Some(&'{') => return true,
        Some('$') => i,
        Some('{') => match i.checked_sub(1) {
            Some(dollar) if chars.get(dollar) == Some(&'$') => dollar,
            _ => return false,
        },
        _ => {
            let before = chars.get(..i).unwrap_or_default();
            let letters = before.iter().rev().take_while(|c| name(c)).count();
            return letters > 0
                && before
                    .get(..before.len() - letters)
                    .is_some_and(|b| b.ends_with(&['$', '{']));
        }
    };
    let rest = chars.get(open + 2..).unwrap_or_default();
    let letters = rest.iter().take_while(|c| name(c)).count();
    letters > 0 && rest.get(letters) == Some(&'}')
}

/// The reserved words a command may follow (`{ cmd; }`, `then cmd`, `! cmd`).
const BEGIN_COMMAND: &[&str] = &[
    "!", "{", "if", "then", "else", "elif", "do", "while", "until",
];

/// `words` past the reserved words that begin a command: what it runs, none for a command of its
/// input alone (`{ <file; }`, `then <file`, `! <file`).
pub(super) fn after_reserved(words: &[Word]) -> &[Word] {
    let begins = words
        .iter()
        .take_while(|w| !w.quoted && BEGIN_COMMAND.contains(&w.text.as_str()))
        .count();
    words.get(begins..).unwrap_or_default()
}

/// Whether a command, the body, may follow `words`: a function definition's head (`f()`, `f ()`,
/// `function f`) or a zsh loop's (`for i (1 2)`).
fn is_head(words: &[Word]) -> bool {
    let loops = matches!(words, [word, _, .., list]
        if matches!(word.text.as_str(), "for" | "foreach" | "select")
            && list.text.starts_with('(')
            && list.text.ends_with(')'));
    loops || defines_function(words)
}

/// Whether `word` opens a group or a compound command ([`Lexer::open`]).
fn opens_compound(word: &Word) -> bool {
    !word.quoted
        && matches!(
            word.text.as_str(),
            "{" | "if" | "while" | "until" | "for" | "select"
        )
}

/// Whether `words` are the word that ends a compound command, which stands for it.
fn ends_compound(words: &[Word]) -> bool {
    matches!(words, [w] if !w.quoted && matches!(w.text.as_str(), "}" | "done" | "fi" | "esac"))
}

/// Whether `words` end a `[[ … ]]` test.
fn ends_test(words: &[Word]) -> bool {
    words.last().is_some_and(|w| !w.quoted && w.text == "]]")
}

/// Whether `words` are a function definition's head.
fn defines_function(words: &[Word]) -> bool {
    let last = words.last();
    last.is_some_and(|w| !w.quoted && w.text.ends_with("()")) || is_function_name(words)
}

/// Whether `words` are `function f`, which a name may follow in zsh (`function f g { … }`).
fn is_function_name(words: &[Word]) -> bool {
    matches!(words, [before @ .., function, _]
        if function.text == "function" && !function.quoted && before.iter().all(is_reserved))
}
