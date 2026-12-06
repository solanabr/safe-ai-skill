//! The hooks in a settings file that make Claude Code ignore all of it.
//!
//! Checked on Claude Code 2.1.330 with `claude doctor`. A `PreToolUse` or `PermissionRequest` hook may
//! be what guards the permissions beside it, so when Claude Code cannot load one, or finds one where no
//! hook belongs, it applies nothing of the file. A broken hook of another event is skipped on its own.

use super::{entries, fits, is_one_of, Fields, Json, Variants};

/// The events whose hooks may guard something.
const GUARDS: &[&str] = &["PreToolUse", "PermissionRequest"];

const EVENTS: &[&str] = &[
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "PostToolBatch",
    "Notification",
    "UserPromptSubmit",
    "UserPromptExpansion",
    "SessionStart",
    "SessionEnd",
    "Stop",
    "StopFailure",
    "SubagentStart",
    "SubagentStop",
    "PreCompact",
    "PostCompact",
    "PreModelSwitch",
    "PostModelSwitch",
    "PermissionRequest",
    "PermissionDenied",
    "Setup",
    "TeammateIdle",
    "TaskCreated",
    "TaskCompleted",
    "Elicitation",
    "ElicitationResult",
    "ConfigChange",
    "WorktreeCreate",
    "WorktreeRemove",
    "InstructionsLoaded",
    "CwdChanged",
    "FileChanged",
    "DirectoryAdded",
    "MessageDisplay",
];

/// The settings in which Claude Code looks for no misplaced hook.
const NOT_SEARCHED: &[&str] = &[
    "mcpServers",
    "managedMcpServers",
    "lspServers",
    "pluginConfigs",
    "enabledPlugins",
    "extraKnownMarketplaces",
    "env",
    "skillOverrides",
    "modelSettings",
];

/// The types of hook.
const TYPES: Variants = &[
    (
        "command",
        &[("command", "string")],
        &[
            ("args", "strings"),
            ("shell", "=bash|powershell"),
            ("onFailure", "=continue|block"),
            ("async", "boolean"),
            ("asyncRewake", "boolean"),
            ("holdsTools", "boolean"),
            ("rewakeMessage", "text"),
            ("rewakeSummary", "text"),
        ],
    ),
    (
        "prompt",
        &[("prompt", "string")],
        &[("model", "string"), ("continueOnBlock", "boolean")],
    ),
    ("agent", &[("prompt", "string")], &[("model", "string")]),
    (
        "http",
        &[("url", "url")],
        &[
            ("onFailure", "=continue|block"),
            ("headers", "{string}"),
            ("allowedEnvVars", "strings"),
        ],
    ),
    (
        "mcp_tool",
        &[("server", "string"), ("tool", "string")],
        &[("input", "object")],
    ),
];

/// The fields a hook of any type may have.
const COMMON: Fields = &[
    ("if", "string"),
    ("timeout", "above0"),
    ("statusMessage", "string"),
    ("once", "boolean"),
];

/// How a value is searched for a guarding hook where none belongs.
#[derive(Clone, Copy)]
struct Search {
    /// How many levels down.
    depth: usize,
    /// Whether a matcher with hooks counts whatever its event, and not only a guarding event.
    matchers: bool,
    /// Whether the value is in a list of hooks, whose own fields are not looked into.
    in_hooks: bool,
    /// The names not looked under.
    except: &'static [&'static str],
}

/// As Claude Code does it, apart from what a place has of its own.
const SEARCH: Search = Search {
    depth: 3,
    matchers: false,
    in_hooks: false,
    except: &[],
};

/// Whether the settings `doc` have a hook that makes Claude Code ignore them all.
pub fn unloadable(doc: &Json) -> bool {
    let misplaced = |(name, v): (&str, &Json)| {
        let search = Search {
            matchers: !EVENTS.contains(&name),
            except: NOT_SEARCHED,
            ..SEARCH
        };
        name != "hooks" && !NOT_SEARCHED.contains(&name) && holds(v, search)
    };
    holds_guard(doc)
        || entries(doc).into_iter().any(misplaced)
        || doc.get("hooks").is_some_and(in_hooks)
}

/// [`unloadable`] for the `hooks` setting.
fn in_hooks(hooks: &Json) -> bool {
    if let Json::Arr(items) = hooks {
        return items.iter().any(is_matcher);
    }
    let broken = |(event, value): (&str, &Json)| {
        let guard = GUARDS.contains(&event);
        match value {
            _ if !EVENTS.contains(&event) => {
                let matchers = !matches!(value, Json::Arr(_));
                holds(value, Search { matchers, ..SEARCH })
            }
            Json::Arr(matchers) => matchers
                .iter()
                .any(|m| holds(m, SEARCH) || guard && !loads(m)),
            Json::Null => false,
            _ => guard || holds(value, SEARCH),
        }
    };
    is_matcher(hooks) || entries(hooks).into_iter().any(broken)
}

/// Whether `v` is an object with a guarding event that has something in it.
fn holds_guard(v: &Json) -> bool {
    let set = |v: &Json| !matches!(v, Json::Null) && !matches!(v, Json::Arr(a) if a.is_empty());
    let guards = GUARDS.iter().filter_map(|event| v.get(event));
    matches!(v, Json::Obj(_)) && guards.into_iter().any(set)
}

/// Whether `v` looks like an entry of an event: a matcher with its hooks.
fn is_matcher(v: &Json) -> bool {
    let named = v.get("matcher").is_some();
    if !named && entries(v).iter().any(|(field, _)| EVENTS.contains(field)) {
        return false;
    }
    match v.get("hooks") {
        Some(Json::Arr(hooks)) => !hooks.is_empty(),
        Some(hook @ Json::Obj(_)) => named || matches!(hook.get("type"), Some(Json::Str(_))),
        _ => false,
    }
}

/// Whether `search` finds a guarding hook in `v`.
fn holds(v: &Json, search: Search) -> bool {
    if holds_guard(v) || search.matchers && is_matcher(v) {
        return true;
    }
    let Some(depth) = search.depth.checked_sub(1) else {
        return false;
    };
    let below = Search { depth, ..search };
    match v {
        Json::Arr(items) => items.iter().any(|item| holds(item, below)),
        Json::Obj(_) if search.in_hooks && matches!(v.get("type"), Some(Json::Str(_))) => false,
        Json::Obj(_) => entries(v).into_iter().any(|(name, value)| {
            let below = Search {
                matchers: search.matchers && !EVENTS.contains(&name),
                in_hooks: name == "hooks" && matches!(value, Json::Arr(_)),
                ..below
            };
            !search.except.contains(&name) && holds(value, below)
        }),
        _ => false,
    }
}

/// Whether Claude Code can load `matcher`, an entry of an event, with all its hooks.
fn loads(matcher: &Json) -> bool {
    let named = matches!(matcher.get("matcher"), None | Some(Json::Str(_)));
    named && matches!(matcher.get("hooks"), Some(Json::Arr(hooks)) if hooks.iter().all(hook_loads))
}

fn hook_loads(hook: &Json) -> bool {
    let may = |(field, kind): &(&str, &str)| hook.get(field).is_none_or(|v| fits(kind, v));
    is_one_of(TYPES, "type", hook) && COMMON.iter().all(may)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::json::parse;

    /// `H` a hook, `M` an entry of an event with one.
    fn makes_it_ignore_the_file(text: &str) -> bool {
        let text = text
            .replace('M', r#"{"matcher":"Bash","hooks":[H]}"#)
            .replace('H', r#"{"type":"command","command":"x"}"#);
        unloadable(&parse(&text).unwrap())
    }

    #[test]
    fn a_guarding_hook_that_cannot_load_takes_the_file_with_it() {
        for value in [
            "5",
            "\"x\"",
            "{}",
            "M",
            "[null]",
            "[[]]",
            "[H]",
            r#"[{"matcher":"B"}]"#,
            r#"[{"matcher":5,"hooks":[]}]"#,
            r#"[{"hooks":{}}]"#,
            r#"[{"hooks":[null]}]"#,
            r#"[{"hooks":[{"type":"zz"}]}]"#,
            r#"[{"hooks":[{"type":"command"}]}]"#,
            r#"[{"hooks":[{"type":"command","command":"x","timeout":0}]}]"#,
            r#"[{"hooks":[{"type":"command","command":"x","shell":"zsh"}]}]"#,
            r#"[{"hooks":[{"type":"http","url":"zz"}]}]"#,
        ] {
            let guarding = format!(r#"{{"hooks":{{"PreToolUse":{value}}}}}"#);
            assert!(makes_it_ignore_the_file(&guarding), "{value}");
            // One of another event is skipped on its own.
            let other = format!(r#"{{"hooks":{{"Stop":{value}}}}}"#);
            assert!(!makes_it_ignore_the_file(&other), "{value}");
        }
        for value in [
            "null",
            "[]",
            "[M]",
            r#"[{"hooks":[]}]"#,
            r#"[{"hooks":[H],"extra":5}]"#,
            r#"[{"hooks":[{"type":"command","command":"","timeout":0.5,"zz":5}]}]"#,
            r#"[{"hooks":[{"type":"prompt","prompt":"p","shell":"zsh"}]}]"#,
        ] {
            let guarding = format!(r#"{{"hooks":{{"PermissionRequest":{value}}}}}"#);
            assert!(!makes_it_ignore_the_file(&guarding), "{value}");
        }
    }

    #[test]
    fn so_does_one_where_no_hook_belongs() {
        for text in [
            r#"{"PreToolUse":[M]}"#,
            r#"{"PreToolUse":5}"#,
            r#"{"x":{"PreToolUse":[M]}}"#,
            r#"{"x":M}"#,
            r#"{"x":{"y":{"z":{"PreToolUse":[M]}}}}"#,
            r#"{"hooks":[M]}"#,
            r#"{"hooks":M}"#,
            r#"{"hooks":{"hooks":{"PreToolUse":[M]}}}"#,
            r#"{"hooks":{"NoSuchEvent":M}}"#,
            r#"{"hooks":{"Stop":[{"matcher":"x","hooks":[],"PreToolUse":[M]}]}}"#,
        ] {
            assert!(makes_it_ignore_the_file(text), "{text}");
        }
        for text in [
            r#"{"PreToolUse":[]}"#,
            r#"{"Stop":[M]}"#,
            r#"{"env":{"PreToolUse":"x"}}"#,
            r#"{"hooks":5}"#,
            r#"{"hooks":[]}"#,
            r#"{"hooks":{"NoSuchEvent":[M]}}"#,
            r#"{"hooks":{"hooks":{"Stop":[M]}}}"#,
            // The last of a repeated key counts.
            r#"{"hooks":{"PreToolUse":5,"PreToolUse":[]}}"#,
            "{}",
        ] {
            assert!(!makes_it_ignore_the_file(text), "{text}");
        }
    }
}
