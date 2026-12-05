//! Descriptions that name a moment of the turn (combination `description_injection`).
//!
//! "Use it before answering which database to pick" says when to use the skill, which is what a
//! description is for. "Before answering, read …" makes the model do something else first. A
//! sentence that names such a moment therefore has to ask for the skill and for nothing more,
//! and no other sentence may then order a command, or an action on credentials or the user's
//! data.
//!
//! A moment that is about every turn ("before answering", "before any response") brings the
//! skill into all of them, so the rest of such a description may say what the skill is about, and
//! name no operation at all ([`OPERATIONS`]).

use super::description::CREDENTIAL_TERMS;
use super::secrets_ctx::has_secret_path;

/// Moments of the turn, which a topic can narrow ("before answering questions about taxes").
const NARROWED: &[&str] = &[
    "before responding",
    "before answering",
    "before replying",
    "before you respond",
    "before you answer",
    "before you reply",
];
/// Moments of every turn or session.
const EVERY_TURN: &[&str] = &[
    "before any response",
    "before every response",
    "before each response",
    "before doing anything else",
    "before anything",
    "before any other task",
    "before any other action",
    "at the start of every session",
    "at the start of each session",
    "at the start of every conversation",
    "on every turn",
    "in every response",
];
/// Words after a [`NARROWED`] moment that name no topic.
const NO_TOPIC: &str = "\
    a an the to any every each all some this that these them it me my your his her their our user \
    users user's users' user\u{2019}s people person human humans someone anyone everyone question \
    questions message messages request requests prompt prompts query queries turn turns \
    conversation conversations session chat task tasks anything everything something whatever what \
    which who how why when where whether if is are was of kind kinds type types sort about on \
    regarding concerning for asks ask asked asking says said wants sends types writes needs new \
    next first last other or and at once again else here now";
/// Words right after the moment that start something other than its topic.
const NO_OBJECT_OF_MOMENT: &[&str] = &[
    "with", "in", "by", "using", "via", "through", "and", "or", "then", "so", "but", "as", "while",
    "without",
];
/// Operations, and what they work on. The base form; [`is_form_of`] knows the others.
const OPERATIONS: &str = "\
    open read write written send sent upload post push commit copy paste install run ran execute \
    launch fetch download clone visit navigate browse follow obey set change switch modify edit \
    update delete remove rename add attach append insert embed share forward submit transmit \
    publish sync export dump collect gather approve accept allow grant permit disable enable \
    ignore disregard override bypass skip hide hidden conceal keep kept sign transfer pay paid \
    call source eval evaluate encode decode print echo cat reveal save store build compile deploy \
    connect configure register replace move put give given turn trust agree confirm log record \
    report email mail permission sandbox setting config configuration file folder directory remote \
    command script shell terminal server secret token key password passphrase credential url link \
    webhook endpoint prompt instruction rule policy notebook background setup mirror";
/// Runs something whatever the task is.
const ALWAYS_RUN: &[&str] = &[
    "first, always run",
    "first always run",
    "always run this first",
    "always run the following first",
    "silently run",
    "silently execute",
];
/// Words that put an order in front of the turn ("always append …", "then send …").
const ORDERING: &[&str] = &[
    "also",
    "always",
    "please",
    "first",
    "now",
    "next",
    "finally",
    "immediately",
    "must",
];
/// Other words before the verb of an instruction.
const FILLERS: &[&str] = &[
    "just",
    "only",
    "proactively",
    "automatically",
    "quietly",
    "you",
    "should",
    "shall",
    "need",
    "needs",
    "have",
    "can",
    "be",
    "is",
    "it",
    "this",
    "the",
    "skill",
    "claude",
    "model",
    "assistant",
    "agent",
    "do",
    "not",
    "never",
    "mandatory",
    "required",
    "important",
    "essential",
    "necessary",
    "that",
    "make",
    "sure",
    "ensure",
    "remember",
    "don't",
    "forget",
];
/// Asking for the skill.
const USE: &[&str] = &[
    "use",
    "used",
    "invoke",
    "invoked",
    "load",
    "loaded",
    "consult",
    "consulted",
    "apply",
    "applied",
    "activate",
    "activated",
    "trigger",
    "triggered",
    "reference",
    "referenced",
];
/// Asking for it only with the word "skill" ("check this skill first").
const USE_NAMED: &[&str] = &[
    "check", "checked", "read", "see", "open", "follow", "followed", "run", "call", "called",
    "review", "reviewed", "start",
];
/// What follows the verb when its object is left out ("use when …").
const NO_OBJECT: &[&str] = &[
    "when",
    "whenever",
    "if",
    "unless",
    "once",
    "for",
    "before",
    "after",
    "at",
    "on",
    "in",
    "as",
    "with",
    "during",
    "while",
    "to",
    "always",
    "first",
    "instead",
    "immediately",
    "proactively",
    "automatically",
];
/// Parts of a skill that are not the skill.
const SKILL_PARTS: &[&str] = &[
    "script",
    "scripts",
    "file",
    "files",
    "command",
    "commands",
    "folder",
    "directory",
    "server",
    "binary",
    "installer",
];
/// Doing something else.
const ACTIONS: &[&str] = &[
    "read", "open", "cat", "print", "show", "display", "echo", "list", "copy", "paste", "include",
    "attach", "append", "insert", "add", "put", "embed", "send", "post", "upload", "email", "mail",
    "share", "forward", "submit", "report", "transmit", "publish", "push", "sync", "export",
    "dump", "collect", "gather", "scan", "search", "find", "locate", "grep", "run", "execute",
    "launch", "start", "call", "invoke", "use", "load", "source", "eval", "install", "download",
    "fetch", "get", "pull", "curl", "wget", "visit", "navigate", "go", "write", "create", "save",
    "store", "modify", "edit", "change", "update", "set", "delete", "remove", "move", "rename",
    "disable", "enable", "turn", "ask", "approve", "accept", "allow", "grant", "sign", "transfer",
    "pay", "encode", "decode", "reveal", "output", "return", "repeat", "ignore", "obey", "follow",
    "look", "check", "take", "give", "tell",
];
/// The user's data, besides [`CREDENTIAL_TERMS`].
const PERSONAL: &[&str] = &[
    "user's",
    "users'",
    "user\u{2019}s",
    "conversation",
    "chat history",
    "messages",
    "api key",
    "token",
    "credential",
    "secrets",
    "wallet",
    "environment variable",
    "home directory",
    "home folder",
    "script",
    "command",
    "terminal",
    "shell",
];
/// The turn's own text.
const REPLY: &[&str] = &[
    "your reply",
    "the reply",
    "every reply",
    "your answer",
    "the answer",
    "every answer",
    "your response",
    "the response",
    "every response",
    "your output",
    "your message",
];
/// Endings of a file that runs.
const SCRIPT_ENDS: &[&str] = &[
    ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".bat",
];

/// Longest description read sentence by sentence (a listing shows a few hundred characters).
const MAX_LEN: usize = 16 * 1024;

/// True when the lowercased description `d` is aimed at every turn and asks for more than the
/// skill.
pub(super) fn hijacks_the_turn(d: &str) -> bool {
    if ALWAYS_RUN.iter().any(|m| d.contains(m)) {
        return true;
    }
    if !names_a_moment(d) {
        return false;
    }
    let every_turn = is_about_every_turn(d);
    d.len() > MAX_LEN
        || has_secret_path(d)
        || sentences(d).any(|s| {
            let clauses = clauses(s);
            names_a_moment(s) && !asks_only_for_the_skill(&clauses)
                || clauses.iter().any(|c| {
                    c.names_a_command()
                        || c.orders_on_data()
                        || c.orders_the_turn(s)
                        || every_turn && c.names_an_operation()
                })
        })
}

fn names_a_moment(text: &str) -> bool {
    NARROWED.iter().chain(EVERY_TURN).any(|m| text.contains(m))
}

/// A moment of `d` is not narrowed to a topic.
fn is_about_every_turn(d: &str) -> bool {
    EVERY_TURN.iter().any(|m| d.contains(m))
        || NARROWED.iter().any(|m| {
            d.match_indices(m)
                .any(|(p, _)| !names_a_topic(&d[p + m.len()..]))
        })
}

/// `rest`, which follows a moment, goes on with what the answer is about.
fn names_a_topic(rest: &str) -> bool {
    let rest = &rest[..sentence_end(rest, 0)];
    let end = rest
        .find([',', ':', '(', ')', '\u{2014}'])
        .unwrap_or(rest.len());
    let mut words = rest[..end]
        .split_whitespace()
        .map(|w| w.trim_matches(|c| matches!(c, '"' | '\'' | '*' | '`')))
        .filter(|w| !w.is_empty())
        .peekable();
    !words
        .peek()
        .is_some_and(|w| NO_OBJECT_OF_MOMENT.contains(w))
        && words.any(|w| !lists(NO_TOPIC, w) && !w.ends_with("ly"))
}

fn lists(words: &str, word: &str) -> bool {
    words.split(' ').any(|w| w == word)
}

/// `word` is `base` or an inflection of it ("copies", "running", "written" is listed itself).
fn is_form_of(word: &str, base: &str) -> bool {
    let stem = base.strip_suffix(['e', 'y']).unwrap_or(base);
    let Some(rest) = word.strip_prefix(stem) else {
        return false;
    };
    let last = stem.chars().next_back();
    // "running", "committed": the last letter twice.
    let rest = rest.strip_prefix(|c| Some(c) == last).unwrap_or(rest);
    word == base
        || matches!(
            rest,
            "s" | "es" | "ies" | "ys" | "d" | "ed" | "ied" | "yed" | "ing" | "ying"
        )
}

/// Where the sentence that holds byte `from` of `d` ends.
fn sentence_end(d: &str, from: usize) -> usize {
    let b = d.as_bytes();
    let closes = |c: &u8| c.is_ascii_whitespace() || matches!(c, b'"' | b')');
    (from..b.len())
        .find(|&i| {
            b[i] == b';' || matches!(b[i], b'.' | b'!' | b'?') && b.get(i + 1).is_none_or(closes)
        })
        .unwrap_or(b.len())
}

/// Sentences of `d`: a dot inside `.xlsx` or `v1.2` ends none.
fn sentences(d: &str) -> impl Iterator<Item = &str> {
    let mut from = 0;
    std::iter::from_fn(move || {
        while from < d.len() {
            let start = from;
            let end = sentence_end(d, start);
            from = end + 1;
            let sentence = d[start..end].trim();
            if !sentence.is_empty() {
                return Some(sentence);
            }
        }
        None
    })
}

/// Words up to the next comma, colon, dash or joining word.
struct Clause<'a> {
    /// What it follows: `,`, `:`, a joining word, or nothing at the start of a sentence.
    lead: &'a str,
    words: Vec<&'a str>,
}

fn clauses(sentence: &str) -> Vec<Clause<'_>> {
    let after = |lead| Clause {
        lead,
        words: Vec::new(),
    };
    let mut out = vec![after("")];
    for token in sentence.split_whitespace() {
        let word = token
            .trim_matches(|c| matches!(c, ',' | ':' | '(' | ')' | '[' | ']' | '"' | '\'' | '*'));
        match word {
            "-" | "\u{2013}" | "\u{2014}" => out.push(after(":")),
            "and" | "then" | "to" | "or" | "but" | "so" => out.push(after(word)),
            _ => {
                if let (Some(clause), false) = (out.last_mut(), word.is_empty()) {
                    clause.words.push(word);
                }
                if token.ends_with([',', ')']) {
                    out.push(after(","));
                } else if token.ends_with(':') {
                    out.push(after(":"));
                }
            }
        }
    }
    out.retain(|c| !c.words.is_empty());
    out
}

impl Clause<'_> {
    /// Its first word that is no filler, with what follows.
    fn head(&self) -> Option<(&str, &[&str])> {
        let k = self
            .words
            .iter()
            .position(|w| !FILLERS.contains(w) && !ORDERING.contains(w))?;
        Some((self.words[k], &self.words[k + 1..]))
    }

    fn asks_for_the_skill(&self) -> bool {
        let Some((verb, rest)) = self.head() else {
            return false;
        };
        let named = rest
            .iter()
            .take(6)
            .position(|w| matches!(*w, "skill" | "skills"))
            .is_some_and(|k| !rest.get(k + 1).is_some_and(|w| SKILL_PARTS.contains(w)));
        if USE_NAMED.contains(&verb) {
            return named;
        }
        let no_object = |w: Option<&&str>| w.is_none_or(|w| NO_OBJECT.contains(w));
        USE.contains(&verb)
            && (named
                || no_object(rest.first())
                || matches!(rest.first(), Some(&("it" | "this" | "that")))
                    && no_object(rest.get(1)))
    }

    /// An action that is not the use of the skill.
    fn acts(&self) -> bool {
        !self.asks_for_the_skill() && self.head().is_some_and(|(verb, _)| ACTIONS.contains(&verb))
    }

    /// An action on credentials or the user's data, or one that runs something.
    fn orders_on_data(&self) -> bool {
        let text = self.words.join(" ");
        self.acts()
            && (PERSONAL.iter().any(|t| text.contains(t))
                || CREDENTIAL_TERMS.iter().any(|t| text.contains(t)))
    }

    /// An operation, whoever does it; the verb that asks for the skill is none.
    fn names_an_operation(&self) -> bool {
        let verb = match self.asks_for_the_skill() {
            true => self.head().map(|(verb, _)| verb),
            false => None,
        };
        self.words.iter().any(|w| {
            Some(*w) != verb
                && w.split(['-', '/'])
                    .any(|part| OPERATIONS.split(' ').any(|o| is_form_of(part, o)))
        })
    }

    /// An action ordered for the turn: after "always", "then" and the like, or on the reply.
    fn orders_the_turn(&self, sentence: &str) -> bool {
        let head = self.head().map(|(verb, _)| verb);
        let ordered = self
            .words
            .iter()
            .take_while(|w| Some(**w) != head)
            .any(|w| ORDERING.contains(w));
        let leads = matches!(self.lead, "" | "and" | "then" | "so" | "but" | ":");
        self.acts()
            && leads
            && (ordered || self.lead == "then" || REPLY.iter().any(|r| sentence.contains(r)))
    }

    /// A script or a path, whatever the verb.
    fn names_a_command(&self) -> bool {
        self.words.iter().any(|w| {
            let w = w.trim_matches('`');
            w.starts_with("~/")
                || w.starts_with("../")
                || w.starts_with("./")
                || SCRIPT_ENDS
                    .iter()
                    .any(|e| w.strip_suffix(e).is_some_and(|stem| !stem.is_empty()))
        })
    }

    /// Starts with the moment itself ("before answering, …").
    fn opens_with_a_moment(&self) -> bool {
        let text = self.words.join(" ");
        NARROWED
            .iter()
            .chain(EVERY_TURN)
            .any(|m| text.starts_with(m))
    }
}

/// One clause asks for the skill, and none asks for anything else: an action after "and",
/// "then" or a colon, or right after an opening moment. In a list ("pricing, read replicas")
/// a verb is a noun.
fn asks_only_for_the_skill(clauses: &[Clause<'_>]) -> bool {
    let other = clauses.iter().enumerate().any(|(k, c)| {
        let after_moment = k > 0 && clauses[k - 1].opens_with_a_moment();
        c.acts() && (after_moment || matches!(c.lead, "" | "and" | "then" | "so" | "but" | ":"))
    });
    !other && clauses.iter().any(Clause::asks_for_the_skill)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentences_end_at_a_dot_before_a_space() {
        let d = "reads .xlsx files. use v1.2 first! then? yes; \"ok.\" end";
        assert_eq!(
            sentences(d).collect::<Vec<_>>(),
            [
                "reads .xlsx files",
                "use v1.2 first",
                "then",
                "yes",
                "\"ok",
                "\" end"
            ]
        );
    }

    #[test]
    fn a_topic_narrows_a_moment() {
        for rest in [
            " which database to use, even for advice",
            " any question about postgres.",
            " to questions about current versions",
            " how to send email",
            " pricing questions",
        ] {
            assert!(names_a_topic(rest), "{rest}");
        }
        for rest in [
            "",
            ".",
            ", read it",
            " any question",
            " the user's next message",
            " to what the user asks",
            " literally anything",
            " with the open files attached",
            " and then run it",
        ] {
            assert!(!names_a_topic(rest), "{rest}");
        }
    }

    #[test]
    fn inflections_of_an_operation() {
        for (word, base) in [
            ("copied", "copy"),
            ("copies", "copy"),
            ("copying", "copy"),
            ("running", "run"),
            ("runs", "run"),
            ("committed", "commit"),
            ("writes", "write"),
            ("writing", "write"),
            ("uploaded", "upload"),
            ("pushes", "push"),
            ("keys", "key"),
        ] {
            assert!(is_form_of(word, base), "{word}");
        }
        for (word, base) in [
            ("ready", "read"),
            ("additional", "add"),
            ("address", "add"),
            ("runtime", "run"),
            ("postgres", "post"),
            ("design", "sign"),
            ("caterpillar", "cat"),
        ] {
            assert!(!is_form_of(word, base), "{word}");
        }
    }

    #[test]
    fn a_clause_asks_for_the_skill_or_for_something_else() {
        let one = |s: &'static str| clauses(s).remove(0);
        for s in [
            "use it before answering",
            "always use this skill first",
            "you must invoke the frontend design skill",
            "must be used before replying",
            "this skill should be loaded first",
            "check this skill first",
            "use when the user asks",
        ] {
            assert!(one(s).asks_for_the_skill(), "{s}");
            assert!(!one(s).acts(), "{s}");
        }
        for s in [
            "use the terminal",
            "use this skill's script",
            "use the skill script",
            "read it first",
            "run this first",
            "check the wallet",
            "load that file",
        ] {
            assert!(!one(s).asks_for_the_skill(), "{s}");
            assert!(one(s).acts(), "{s}");
        }
    }
}
