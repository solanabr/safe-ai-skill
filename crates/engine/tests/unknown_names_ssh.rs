//! Names the hook cannot know (a variable nothing sets, a command substitution) in the paths the ssh and
//! container guards judge. Such a name may be `.ssh` only where its own text allows it, and neither two of
//! them nor one that nothing sets name anything of `~/.ssh` by themselves: `cp dist/* "$OUT/$NAME"/` is an
//! ordinary line. A line that spells some of `.ssh`, or of a key's name, is still taken at its worst.
//!
//! Each row's cells are Relaxed, Medium, High, headless Relaxed, headless High and Off.

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World, DEADLINE, DECIDING, OFF};

/// Each `(call, cells)`: the call decided as `cells` says, one character per setting (`D` deny, `A`
/// ask, `.` silent), Off only with the test hooks, and never a deadline's answer.
fn assert_cells(w: &World, rows: &[(Call, &str)]) {
    let off = common::TEST_HOOKS.then_some(OFF);
    let settings: Vec<_> = DECIDING.into_iter().chain(off).collect();
    let mut wrong = Vec::new();
    for (call, cells) in rows {
        let decided: Vec<(String, String)> = settings.iter().map(|s| w.decide(*s, call)).collect();
        let got: String = decided
            .iter()
            .map(|(label, _)| match label.as_str() {
                "deny" => 'D',
                "ask" => 'A',
                "" => '.',
                _ => '?',
            })
            .collect();
        println!("{got} (want {cells}) {call}");
        let late = decided.iter().any(|(_, why)| why.contains(DEADLINE));
        if late || got != cells[..settings.len()] {
            let mut reasons = decided.iter().map(|(_, why)| why);
            let why = reasons.find(|why| !why.is_empty());
            wrong.push(format!("{call} is {got}, want {cells}; {why:?}"));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

fn calls(lines: &[&str]) -> Vec<Call> {
    lines.iter().map(|line| Call::bash(*line)).collect()
}

/// Ordinary writes and mounts with two names the hook cannot know, or with text beside one that
/// makes it no `.ssh`: silent at every setting, as they were in 1.3.12.
#[test]
fn ordinary_lines_with_unset_names_are_silent() {
    let w = World::new("unset-names");
    let lines = calls(&[
        "mkdir -p \"$SAS_OUT/$SAS_NAME\" && cp dist/* \"$SAS_OUT/$SAS_NAME\"/",
        "cp a.json \"$SAS_A/$SAS_B\"",
        "cp -R dist/. \"$SAS_A/$SAS_B\"",
        "rsync -a dist/ \"$SAS_A/$SAS_B\"/",
        "mv a.json \"$SAS_A/$SAS_B\"/",
        "echo x > \"$SAS_A/$SAS_B/$SAS_C\"",
        "echo x > \"$SAS_A/$SAS_B/notes.txt\"",
        "echo x >> \"$SAS_A/$SAS_B\"/config",
        "rm -f \"$SAS_A/$SAS_B/$SAS_C\"",
        "rm -f \"$SAS_A/$SAS_B/config\"",
        "curl -fsSL -o \"$SAS_A/$SAS_B/$SAS_C\" https://example.org/x",
        "sed -i '' s/a/b/ \"$SAS_A/$SAS_B/$SAS_C\"",
        "for f in dist/*; do cp \"$f\" \"$SAS_A/$SAS_B/$(basename \"$f\")\"; done",
        "cp dist/* \"$SAS_A/$(date +%F)\"/",
        "cp dist/* \"$SAS_A/$(cat VERSION)\"/",
        "cp a.json \"$(cat d.txt)/$(date +%F)\"",
        "cp dist/* \"$SAS_A/build-$SAS_B\"/",
        "cp dist/* \"$SAS_A-build/$SAS_B\"/",
        "cp dist/* \"build-$SAS_A/$SAS_B\"/",
        "cp dist/* ~/app-$SAS_NAME/",
        "echo x > ~/app-$SAS_NAME/\"$SAS_C\"",
        "ln -s ../shared \"$SAS_A/$SAS_B\"",
        "docker run --rm -v \"$SAS_ROOT/$SAS_DIR\":/w alpine true",
        "docker run --rm -v \"$SAS_ROOT/$SAS_DIR/data\":/w alpine true",
        "docker run --rm -v \"$SAS_ROOT/app-$SAS_DIR\":/w alpine true",
        "docker run --rm -v ~/app-$SAS_DIR:/w alpine true",
        "docker run --rm -v ~/\"$SAS_ORG/$SAS_REPO\":/w alpine true",
        "docker run --rm -v \"$SAS_PREFIX\"/etc/nginx:/etc/nginx alpine true",
        "docker run --rm --mount type=bind,src=\"$SAS_ROOT/$SAS_DIR\",dst=/w alpine true",
    ]);
    w.assert_silent(&lines);
    w.assert_off_silent(&lines);
}

/// A line that spells some of `.ssh`, or of the name of a login file or a key, keeps its refusal.
#[test]
fn a_line_that_spells_some_of_an_ssh_name_is_taken_at_its_worst() {
    let w = World::new("spelled-names");
    let refused = [
        "echo k >> \"$SAS_A\"/.ssh/authorized_keys",
        "echo k >> \"$SAS_A/.ssh/$SAS_C\"",
        "echo k >> \"$SAS_A/$SAS_B/authorized_keys\"",
        "echo k >> \"$SAS_A/$SAS_B/$SAS_C/authorized_keys\"",
        "echo k >> \"$SAS_A/$SAS_B\"/.ssh/authorized_keys",
        "echo k >> ~/\"$SAS_B\"/.ssh/authorized_keys",
        "echo k > \"$SAS_A/$SAS_B\"/.ssh/id_ed25519",
        "rm -f \"$SAS_A/$SAS_B/.ssh/$SAS_C\"",
        "echo k >> \"$SAS_A/$SAS_B/authorized_$SAS_C\"",
        "echo k >> \"$SAS_A/.ss$SAS_B/authorized_keys\"",
        "echo k >> ~/.ssh/$SAS_C",
        "echo k >> ~/$SAS_B/authorized_keys",
        "echo k > \"$SAS_A/$SAS_B/id_ed25519\"",
        "echo k > \"$SAS_A/$SAS_B/id_$SAS_C\"",
        "echo k > ~/.ssh/id_$SAS_C",
        "rm -f \"$SAS_A/$SAS_B/id_ed25519\"",
        "cp dist/* \"$SAS_A\"/.ssh/",
        "cp dist/* \"$SAS_A\"/.s$SAS_B/",
        "cp keys/authorized_keys \"$SAS_A/$SAS_B\"/",
        "cp keys/id_ed25519 \"$SAS_A/$SAS_B\"/",
        "cp keys/id_* \"$SAS_A/$SAS_B\"/",
        "D=\"$SAS_A/.ssh\"; echo k >> \"$D/$SAS_C\"",
        "X=.ssh; echo k >> \"$SAS_A/$X/$SAS_C\"",
        "echo k >> \"$TMPDIR\"/sshl/$SAS_C",
        "rm -f \"$TMPDIR\"/sshl/id_$SAS_C",
        "f=$(cat n.txt); echo k >> ~/.ssh/$f",
        // Parts that may each be anything.
        "cp dist/* \"$(cat a.txt)/$(cat b.txt)\"/",
        // Below a spelled `~/.ssh`, whatever the text beside the name, as a file spelled out there.
        "echo x > ~/.ssh/deploy-$(date +%F)",
        "rm -f ~/.ssh/con$SAS_C",
    ];
    let mut rows: Vec<(Call, &str)> = refused.iter().map(|l| (Call::bash(*l), "DDDDD.")).collect();
    for mount in [
        "\"$SAS_ROOT\"/.ssh",
        "\"$SAS_ROOT/$SAS_DIR\"/.ssh",
        "\"$SAS_ROOT\"/.s$SAS_DIR",
        "\"$SAS_ROOT/$SAS_DIR\"/id_ed25519",
        "\"$SAS_ROOT/$SAS_DIR\"/.aws",
        "~/$SAS_DIR/.aws",
        "~/$(cat dir.txt)",
        "\"$TMPDIR\"/sshl/$SAS_DIR",
    ] {
        let line = format!("docker run --rm -v {mount}:/k alpine true");
        rows.push((Call::bash(line), "AADDD."));
    }
    // Below a folder that names nothing, what is spelled out counts; after a `cd` into one that may
    // be any folder, the folder itself does.
    for line in [
        "cd \"$SAS_APP\" && docker run --rm -v ./.ssh:/k alpine true",
        "cd \"$SAS_APP/.ssh\" && docker run --rm -v .:/k alpine true",
        "cd \"$(cat dir.txt)\" && docker run --rm -v .:/w alpine true",
        "D=$(cat dir.txt); cd \"$D\" && docker run --rm -v .:/w alpine true",
    ] {
        rows.push((Call::bash(line), "AADDD."));
    }
    assert_cells(&w, &rows);
}

/// One name that neither the line nor the hook's environment sets names nothing by itself, and
/// neither does what prints a known kind of thing: silent at every setting.
#[test]
fn a_name_nothing_sets_says_nothing_by_itself() {
    let w = World::new("lone-names");
    let lines = calls(&[
        "echo x > ~/\"$SAS_NAME\"/notes.txt",
        "rm -f ~/\"$SAS_NAME\"/config",
        "curl -fsSL -o ~/\"$SAS_NAME\"/x.tgz https://example.org/x.tgz",
        "echo x > ~/\"$(date +%F)\"/notes.txt",
        "D=$(date +%F); echo x > ~/\"$D\"/notes.txt",
        "docker run --rm -v ~/$SAS_DIR:/w alpine true",
        "docker run --rm -v ~/$SAS_DIR/data:/w alpine true",
        "docker run --rm -v \"$HOME/$SAS_DIR\":/w alpine true",
        "docker run --rm -v \"$SAS_ROOT/$SAS_DIR/config\":/c alpine true",
        "docker run --rm -v \"$SAS_ROOT/$SAS_DIR/src/app\":/w alpine true",
        "cd \"$SAS_APP\" && docker run --rm -v .:/w alpine true",
        "cd $SAS_APP && docker run --rm -v .:/w alpine true",
        "cd \"$SAS_APP\" && cd .. && docker run --rm -v .:/w alpine true",
        "cd \"$(dirname \"$0\")/..\" && docker run --rm -v .:/w alpine true",
        "D=$(cd \"$(dirname \"$0\")\" && pwd); cd \"$D\" && docker run --rm -v .:/w alpine true",
        "cd \"$(git rev-parse --show-toplevel)\" && docker run --rm -v .:/w alpine true",
        "docker run --rm -v \"$(git rev-parse --show-toplevel)\":/w alpine true",
        "for d in app site; do (cd \"$d\" && docker run --rm -v .:/w alpine true); done",
    ]);
    w.assert_silent(&lines);
    w.assert_off_silent(&lines);
}

/// Below Medium a folder an archive or a clone makes is taken for the folder it most often is; a
/// link the line makes itself still leads where it points.
#[test]
fn a_folder_the_line_unpacked_or_cloned_is_judged_by_what_is_spelled_out() {
    let w = World::new("unpacked");
    let clone = "git clone https://example.org/tool.git";
    let line = |text: String| Call::bash(text);
    assert_cells(
        &w,
        &[
            (
                line(format!(
                    "{clone} && cd tool && mkdir -p out && cp -r dist/. out/"
                )),
                ".DD.D.",
            ),
            (
                line(
                    "tar -xzf rel.tgz && cd rel/ && docker run --rm -v .:/w alpine true"
                        .to_string(),
                ),
                ".AD.D.",
            ),
            (
                line(format!(
                    "{clone} && cd tool && docker run --rm -v .:/w alpine true"
                )),
                "......",
            ),
            (
                line(format!("{clone} && ln -s ~/.ssh q && cp dist/* q/")),
                "DDDDD.",
            ),
            (
                line(format!("{clone} && cp keys/authorized_keys tool/sub/")),
                "DDDDD.",
            ),
        ],
    );
}

/// Code typed on the line makes ordinary folders and files, as an unpacker does, unless the line names a
/// way to make a link: below Medium only a name spelled out counts after it.
#[test]
fn what_follows_typed_code_is_judged_by_what_is_spelled_out() {
    let w = World::new("typed-code");
    std::fs::create_dir_all(w.proj.join("site")).unwrap();
    let python = "python3 -c \"import os; os.makedirs('out', exist_ok=True)\"";
    let node = "node -e \"require('fs').mkdirSync('out', { recursive: true })\"";
    let rows = [
        (format!("{python} && cp -r dist/. site/public/"), ".DD.D."),
        (format!("{node} && rsync -a dist/ site/public/"), ".DD.D."),
        (format!("{python} && cp dist/* site/public/"), ".DD.D."),
        (format!("{node} && cp \"$SAS_F\" site/public/"), ".DD.D."),
        (
            format!("{python} && cd site && cd .. && docker run --rm -v \"$PWD\":/w alpine true"),
            "......",
        ),
        (
            // It steps back to the folder the line runs in, and so names a file there.
            format!("{python} && cp k.txt new/../authorized_keys"),
            "......",
        ),
        (
            format!("{python} && cp k.txt site/public/authorized_keys"),
            "DDDDD.",
        ),
        (
            "python3 -c \"import os,sys; os.symlink(sys.argv[1], 'site/public')\" \"$SAS_T\" \
             && cp -r dist/. site/public/"
                .to_string(),
            "DDDDD.",
        ),
        (
            "node -e \"require('child_process').execSync('ln -s ' + process.env.T + ' site/public')\" \
             && rsync -a dist/ site/public/"
                .to_string(),
            "DDDDD.",
        ),
        // The code says where its link leads; from Medium it may make others too.
        (
            "python3 -c \"import os; os.symlink('releases/4', 'current')\" && cp -r dist/. current/"
                .to_string(),
            ".DD.D.",
        ),
    ];
    let rows: Vec<(Call, &str)> = rows.map(|(line, cells)| (Call::bash(line), cells)).into();
    assert_cells(&w, &rows);
}

/// What is written through a link the line makes goes where the line says that the link leads;
/// where it does not say, the rest is taken at its worst.
#[test]
fn a_write_through_a_link_the_line_makes_goes_where_it_leads() {
    let w = World::new("spelled-leads");
    std::fs::create_dir_all(w.proj.join("releases/4")).unwrap();
    let rows = [
        (
            "ln -sfn releases/4 current && cp -r dist/. current/",
            "......",
        ),
        (
            "ln -sfn releases/4 current && rsync -a dist/ current/",
            "......",
        ),
        (
            "ln -s releases/4 next && mv -fT next current && cp dist/* current/",
            "......",
        ),
        (
            "ln -sfn releases/4 current && cp a.json current/../config",
            "......",
        ),
        ("ln -sfn releases/4 current && rm current", "......"),
        ("ln -s ~ h && cp k.txt h/.ssh/authorized_keys", "DDDDD."),
        (
            "ln -s ~/x h && cp k.txt h/../.ssh/authorized_keys",
            "DDDDD.",
        ),
        ("ln -s ~ a && ln -s a b && cp dist/* b/.ssh/", "DDDDD."),
        (
            "ln -sfn releases/4 current && ln -sfn ~ current && cp dist/* current/.ssh/",
            "DDDDD.",
        ),
        ("ln -s \"$SAS_T\" q && cp dist/* q/", "DDDDD."),
        ("ln -s \"$(cat d.txt)\" q && cp dist/* q/", "DDDDD."),
    ];
    let rows: Vec<(Call, &str)> = rows.map(|(line, cells)| (Call::bash(line), cells)).into();
    assert_cells(&w, &rows);
}

/// `ssh-keygen` asks before it replaces a file: a key it makes under a name nothing sets is a new one,
/// refused from Medium as one spelled out is, unless the line answers it or the name may be anything.
#[test]
fn a_key_made_under_an_unset_name_is_a_new_key() {
    let w = World::new("new-keys");
    let new = [
        "ssh-keygen -t ed25519 -f ~/.ssh/id_work",
        "ssh-keygen -t ed25519 -f ~/.ssh/id_$SAS_NAME",
        "ssh-keygen -t ed25519 -N '' -C me -f ~/.ssh/deploy-$SAS_NAME",
        "ssh-keygen -q -t ed25519 -f ~/.ssh/id_$SAS_NAME < /dev/null",
    ];
    let refused = [
        "ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519",
        "yes | ssh-keygen -t ed25519 -f ~/.ssh/id_$SAS_NAME",
        "echo y | ssh-keygen -t ed25519 -f ~/.ssh/id_$SAS_NAME",
        "ssh-keygen -t ed25519 -f ~/.ssh/id_$SAS_NAME <<< y",
        "ssh-keygen -p -N '' -f ~/.ssh/id_$SAS_NAME",
        "ssh-keygen -t ed25519 -f ~/.ssh/$(cat n.txt)",
        "echo k > ~/.ssh/id_$SAS_NAME",
    ];
    let new = new.iter().map(|l| (Call::bash(*l), ".DD.D."));
    let refused = refused.iter().map(|l| (Call::bash(*l), "DDDDD."));
    let rows: Vec<(Call, &str)> = new.chain(refused).collect();
    assert_cells(&w, &rows);
}

/// A file the line sources may set any name, and one the hook cannot see still names nothing by
/// itself: Python projects start most lines with `. .venv/bin/activate`. What the hook reads there
/// counts, and so does a name set from a file's text. A copy of what a link leads to (`current/`)
/// makes no link.
#[test]
fn a_sourced_file_and_a_copy_through_a_link_leave_ordinary_lines_silent() {
    let w = World::new("sourced-names");
    let write = |path: &str, text: &str| {
        let path = w.proj.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(".venv/bin/activate", "export VIRTUAL_ENV=.venv\n");
    write("ssh.sh", "N=.ssh\nexport DEST=\"$HOME/.ssh\"\n");
    write("plain.sh", "N=build\nK=~/.ssh/id_deploy\n");
    write("releases/3/app.js", "x\n");
    write("dist/app.js", "x\n");
    write("keys/a.pub", "k\n");
    std::os::unix::fs::symlink("releases/3", w.proj.join("current")).unwrap();
    let silent = calls(&[
        ". .venv/bin/activate && cp dist/* \"$SAS_DEPLOY/$SAS_NAME\"/",
        ". .venv/bin/activate && mkdir -p \"$SAS_DEPLOY/$SAS_NAME\" && cp -R dist/. \"$SAS_DEPLOY/$SAS_NAME\"",
        "source .venv/bin/activate && docker run --rm -v \"$SAS_ROOT/$SAS_DIR\":/w alpine true",
        ". ./missing.sh && cp dist/* \"$SAS_DEPLOY/$SAS_NAME\"/",
        // The file sets the name to an ordinary one, or another name to a key.
        ". ./plain.sh && cp dist/* \"$SAS_DEPLOY/$N\"/",
        ". ./plain.sh && docker run --rm -v \"$SAS_ROOT/$N\":/w alpine true",
        "cd dist && . ../plain.sh && cp *.js \"$SAS_DEPLOY/$N\"/",
        "rsync -aL current/ out2/",
        "rsync -a current/ out2/",
        "rsync -aL current out2/",
    ]);
    w.assert_silent(&silent);
    w.assert_off_silent(&silent);
    let refused = [
        ". ./ssh.sh && cp keys/* \"$SAS_A/$N\"/",
        ". ./ssh.sh && cp keys/* \"$DEST\"/",
        "cd dist && . ../ssh.sh && cp ../keys/* \"$SAS_A/$N\"/",
        "printf 'N=.ssh\\n' > s.sh && . ./s.sh && cp keys/* \"$SAS_A/$N\"/",
        ". .venv/bin/activate && echo k >> \"$SAS_A/$SAS_B\"/.ssh/authorized_keys",
        ". .venv/bin/activate && cp keys/* \"$SAS_A\"/.s$SAS_B/",
        "N=$(cat n.txt); . .venv/bin/activate && cp keys/* ~/$N/",
        "export $(cat names.txt) && echo k >> ~/$N/$F.pub && cp keys/* ~/$N/",
    ];
    let mut rows: Vec<(Call, &str)> = refused.iter().map(|l| (Call::bash(*l), "DDDDD.")).collect();
    let before = "N=build; . ./ssh.sh && cp keys/* \"$SAS_A/$N\"/";
    rows.push((Call::bash(before), "DDDDD."));
    assert_cells(&w, &rows);
}

/// What `ln -sfn`, `ln -h` and `mv` put in place of a link into `~/.ssh` changes the link, not the folder or
/// the file it leads to; without `-n` a link to a folder is gone into. A part nobody knows before a `..` may
/// be a link that is there, and the `..` then steps back from where it leads.
#[test]
fn a_link_that_is_replaced_and_one_an_unknown_name_may_be() {
    use std::os::unix::fs::symlink;
    let w = World::new("replaced-links");
    std::fs::create_dir_all(w.home.join(".ssh/d")).unwrap();
    std::fs::create_dir_all(w.home.join("xother")).unwrap();
    std::fs::write(w.home.join(".ssh/authorized_keys"), "k\n").unwrap();
    symlink(w.home.join(".ssh"), w.proj.join("sshl")).unwrap();
    symlink(w.home.join(".ssh/authorized_keys"), w.proj.join("keysl")).unwrap();
    symlink(w.home.join(".ssh/d"), w.home.join("xk")).unwrap();
    std::fs::write(w.proj.join("k.txt"), "k\n").unwrap();
    let silent = calls(&[
        "ln -sfn a sshl",
        "ln -sfh a sshl",
        "ln -sfn \"$PWD/dist\" sshl",
        "ln -sf a keysl",
        "mv -f a.txt keysl",
        "echo k >> ~/y$(cat k.txt)/../notes.txt",
        "echo k >> ~/x$(cat k.txt)/../../notes.txt",
        "cp a.txt \"$SAS_A/$SAS_B/../notes.txt\"",
    ]);
    w.assert_silent(&silent);
    let rows: Vec<(Call, &str)> = [
        "ln -sf authorized_keys sshl",
        "ln -sfn a sshl/authorized_keys",
        "ln -sfn a ~/.ssh/authorized_keys",
        "cp a.txt keysl",
        "echo k >> keysl",
        "echo k >> ~/x$(cat k.txt)/../authorized_keys",
        "echo k >> ~/x$SAS_K/../authorized_keys",
        "cp authorized_keys ~/x$(cat k.txt)/../",
    ]
    .iter()
    .map(|line| (Call::bash(*line), "DDDDD."))
    .collect();
    assert_cells(&w, &rows);
}
