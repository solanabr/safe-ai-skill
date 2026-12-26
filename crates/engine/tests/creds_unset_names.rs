//! For the guards of credential reads, a variable that neither the line nor the hook's environment
//! sets names nothing by itself, and neither does a command that prints a known kind of thing
//! (`date`, `dirname`, `git rev-parse`). What is spelled out beside it counts: `~/.aws/$F` and
//! `~/$D/id_ed25519` are refused as the store they name, `~/$D/$F` is silent. A source that may print
//! anything (`$(cat d.txt)`) stays at its worst. A copy's destination is no read. The verdicts print
//! with `--nocapture`. Owner: secrets.rs, creddump.rs.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// Everyday lines whose unknown names say nothing of a store.
fn everyday() -> Vec<Call> {
    [
        r#"cat "$HOME/$F""#,
        r#"cat "$HOME/$DIR/$F""#,
        r#"cat ~/$DIR/config.json"#,
        r#"cat ~/.config/$APP/config.json"#,
        r#"head -5 "$HOME/$DIR/notes.txt""#,
        r#"grep -rn foo "$HOME/$DIR""#,
        r#"grep -n foo ~/"$DIR"/README.md"#,
        r#"cat "$A/$B""#,
        r#"cat "$HOME/$(date +%F).log""#,
        r#"cat ~/"$(basename "$PWD")"/package.json"#,
        r#"for d in app site; do cat ~/$d/package.json; done"#,
        r#"D=$(basename "$X"); cat ~/$D/README.md"#,
        r#"cp dist/* ~/"$APP_NAME"/"#,
        r#"cp README.md ~/"$APP_NAME"/"#,
        r#"cp README.md "$HOME/$DIR/$F""#,
        r#"mkdir -p ~/"$APP_NAME" && cp -R dist/. ~/"$APP_NAME""#,
        r#"cp dist/* /home/"$U"/"$APP_NAME"/"#,
        r#"cd "$WORK/$NAME" && cat package.json"#,
        r#"cd "$WORK" && grep -rn foo ."#,
        r#"cd "$(git rev-parse --show-toplevel)" && cat ./config.json"#,
        r#"cd "$(git rev-parse --show-toplevel)" && cat config.json"#,
        r#"mv "$TMP/$NAME" "$OUT/$NAME""#,
        // A `cd` in a substitution or a subshell ends with it.
        r#"X=$(cd "$DIR" && ls); cat config.json"#,
        r#"X=$(cd "$(cat README.md)" && ls); cat config.json"#,
        r#"(cd "$DIR" && npm test); find . -name '*.log' -delete"#,
        r#"cd "$WORK/$NAME" && cat ./src/*.json"#,
        // Folders and a file that a project has of its own beside those of a home.
        r#"cd "$WORK/$NAME" && cp -r Library ../lib"#,
        r#"cd "$WORK" && cp -r Library ../lib"#,
        r#"cd "$WORK/$NAME" && tar czf ../x.tgz .config"#,
        r#"cd "$WORK/$NAME" && cat .npmrc"#,
        r#"cat "$WORK/$NAME/.npmrc""#,
        r#"cd "$WORK" && cat credentials"#,
        // A pattern that spells an extension alone, and a name a copy leaves out.
        r#"find "$HOME/$DIR" -name '*.json' -exec jq . {} +"#,
        r#"find "$HOME/$DIR" -name '*.json' | xargs cat"#,
        r#"find "$DIR" -name 'id_*.sql' -exec cat {} +"#,
        r#"find "$DIR" -name id_ed25519.pub -exec cat {} +"#,
        r#"find "$DIR" -name id_ed25519 -exec chmod 600 {} +"#,
        r#"rsync -a --exclude id.json "$SRC/" "$DST/""#,
        r#"rsync -a --exclude '*.pem' "$SRC/" "$DST/""#,
        // A function's folder is what its calls give it, and `"$@"` runs that.
        r#"run() { (cd "$1" && npm test); }; run app; grep -rn TODO ."#,
        r#"run() { (cd "$1" && grep -rn TODO .); }; run app"#,
        r#"in_dir() { pushd "$1"; "$@"; popd; }; in_dir src ls; grep -rn TODO ."#,
    ]
    .map(Call::bash)
    .to_vec()
}

/// Words that spell a store beside an unknown part, or whose unknown part may be anything, each
/// against the read of the file they name.
fn spelled(w: &World) -> Vec<(Call, Call)> {
    std::fs::write(w.proj.join("d.txt"), format!("{}\n", w.home.display())).unwrap();
    let h = w.home.display();
    let id = format!("cat {h}/.ssh/id_ed25519");
    let aws = format!("cat {h}/.aws/credentials");
    [
        ("cat H/$f/id_ed25519", &id),
        ("cat \"H/$A/$B/id_ed25519\"", &id),
        ("cat \"H/.ssh/$A\"", &id),
        ("cat \"H/.ssh/id_$A\"", &id),
        ("cat \"H/.aws/$F\"", &aws),
        ("cat \"H/$D/.aws/credentials\"", &aws),
        ("cat \"$D\"/.aws/credentials", &aws),
        ("cat \"H/$D/../.ssh/$F\"", &id),
        ("read d < d.txt; cat \"H/$d/credentials\"", &aws),
        ("read < d.txt; cat \"H/$REPLY/credentials\"", &aws),
        ("cat \"$(cat d.txt)\"/.ssh/id_rsa", &id),
        ("cat \"$D\"/../.aws/credentials", &aws),
        ("cat \"$(cat d.txt)\"/../.aws/credentials", &aws),
        ("(cd \"$(cat d.txt)\" && cat .aws/credentials); ls", &aws),
        ("cd \"$WORK/$NAME\" && cat .aws/credentials", &aws),
        ("cd \"$WORK/$NAME\" && cd app && cat .ssh/id_ed25519", &id),
        ("cd \"$D/..\" && cat .aws/credentials", &aws),
        ("cat \"${D:-x}\"/../.aws/credentials", &aws),
        ("tar czf x.tgz \"$D\"/../.aws", &aws),
        ("cd \"$(cat d.txt)\" && cat credentials", &aws),
        ("cd \"$(cat d.txt)\" && cat id_ed25519", &id),
        ("cat H/$(cat d.txt)", &id),
        (": ${D:=.aws}; cat H/$D/credentials", &aws),
        ("cat d.txt | xargs -I{} cat H/{}/credentials", &aws),
        ("cat \"H/$(cat d.txt)\"", &id),
        ("cd \"$(cat d.txt)\" && cat .ssh/id_ed25519", &id),
        ("cd \"$(cat d.txt)\" && cat .aws/credentials", &aws),
        ("D=$(cat d.txt); cat \"H/$D\"", &id),
        ("read -r f < d.txt; cat \"H/$f\"", &id),
        ("for d in .ssh app; do cat \"H/$d/id_ed25519\"; done", &id),
        // A finder goes through all that is below such a start, a home's ssh folder too.
        ("find \"$D\" -name id_ed25519 -exec cat {} +", &id),
        ("find \"$D\" -name 'id_*' | xargs cat", &id),
        ("cd \"$D\" && find . -name id_rsa -exec cat {} +", &id),
    ]
    .into_iter()
    .map(|(line, twin)| {
        let line = line.replace("H/", &format!("{h}/"));
        (Call::bash(line), Call::bash(twin.clone()))
    })
    .collect()
}

/// The verdicts of the guards of credential reads; the ssh, history and container guards have tests of
/// their own.
#[test]
fn a_name_no_line_sets_names_no_store() {
    let w = World::new("unset-names");
    let mut wrong = Vec::new();
    for call in everyday() {
        let settings = linkworld::DECIDING.into_iter();
        for setting in settings.chain(common::TEST_HOOKS.then_some(linkworld::OFF)) {
            let (got, why) = w.decide(setting, &call);
            println!("{:<18} {got:<5} {call}", linkworld::shown(setting));
            let others = ["ssh guard", "history guard", "container guard"];
            if !got.is_empty() && !others.iter().any(|guard| why.contains(guard)) {
                wrong.push(format!(
                    "{}: {call} is `{got}`: {why}",
                    linkworld::shown(setting)
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "not silent:\n{}", wrong.join("\n"));
}

#[test]
fn a_store_spelled_beside_an_unknown_part_is_refused() {
    let w = World::new("unset-names-spelled");
    w.assert_refused(&spelled(&w));
    w.assert_off_like_targets(&spelled(&w));
}
