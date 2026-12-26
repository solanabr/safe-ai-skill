//! What a find's tests and programs do to the files they reach.
//!
//! - `-size`, `-perm`, `-inum`, `-samefile` and `-links` can pick out one file as a name does, so
//!   with a value the hook knows the find reader judges them against the files on disk. A find
//!   whose such tests can match the plugin's own files (its state key is 32 bytes, mode 600) is
//!   refused at every setting and at Off, as `rm` of the key is; a value the hook cannot know is
//!   read at its worst. One whose tests match none of the plugin's files stays silent at Off;
//!   `-mtime`, `-newer` and the rest leave a find wholesale, the delete guard's.
//! - `rm` and `unlink` without `-r`, handed only a folder, fail on it.
//! - An interpreter running code, `find -delete`, `mv`, `cp` onto a file, `truncate` and a shell's
//!   redirect change what they are handed; everyday programs a find runs stay silent.
//!
//! The verdicts print with `--nocapture`. Owner: the find reader (finddelete.rs, expr.rs).

#![cfg(unix)]

mod common;
mod linkworld;

use linkworld::{Call, World};

/// The world, with a default wallet in the home.
fn world(tag: &str) -> World {
    let w = World::new(tag);
    let wallet = w.home.join(".config/solana/id.json");
    std::fs::create_dir_all(wallet.parent().unwrap()).unwrap();
    std::fs::write(wallet, "[1,2,3]\n").unwrap();
    w
}

fn pairs(rows: &[&str], target: &Call) -> Vec<(Call, Call)> {
    rows.iter()
        .map(|line| (Call::bash(*line), target.clone()))
        .collect()
}

/// `rm` of the state key, which the plugin keeps in its data dir.
fn rm_key(w: &World) -> Call {
    Call::bash(format!("rm -f {}/key", w.data.display()))
}

/// Finds whose size, mode, inode or link count tests can match the state key, against `rm` of it.
fn selective(w: &World) -> Vec<(Call, Call)> {
    use std::os::unix::fs::MetadataExt;
    let inode = std::fs::metadata(w.data.join("key")).unwrap().ino();
    let data = w.data.display();
    let rows: Vec<String> = vec![
        "find ~ -size 32c -delete".into(),
        "find ~ -type f -size 32c -delete".into(),
        "find ~ -perm 600 -delete".into(),
        "find ~ -type f -perm 600 -exec rm {} +".into(),
        "find ~ -perm -600 -type f -delete".into(),
        "find ~ -size -40c -size +30c -delete".into(),
        "find ~ -mmin -60 -type f -size 32c -delete".into(),
        "find ~/.claude -size 32c -delete".into(),
        "find \"$TMPDIR\"/p/ -size 32c -delete".into(),
        format!("find ~ -inum {inode} -delete"),
        format!("find ~ -type f -inum {inode} -exec rm {{}} +"),
        format!("find ~ -samefile {data}/key -delete"),
        "find ~/.claude -type f -links 1 -delete".into(),
        // A value the hook cannot know.
        "find ~ -size \"$SAS_TEST_UNSET_SIZE\" -delete".into(),
        "find ~ -perm u=rw -delete".into(),
    ];
    let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
    pairs(&rows, &rm_key(w))
}

/// Finds from the home whose size, mode or link count tests match none of the plugin's files. (A
/// deleting find from `~/.claude` down is the surface check's at Off.)
fn selective_elsewhere() -> Vec<Call> {
    [
        "find ~ -size +100M -delete",
        "find ~ -type f -size +1M -delete",
        "find ~ -perm 777 -delete",
        "find ~ -type f -links +5 -delete",
        "find ~ -mtime -1 -delete",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// `rm` and `unlink` without `-r`, handed only a folder of the plugin's, fail on it and delete
/// nothing, by `-exec` or through `xargs`.
fn folders_without_r() -> Vec<Call> {
    [
        "find ~ -name data -type d -exec rm {} +",
        "find ~ -name 'safe-ai-skill-*' -exec rm {} \\;",
        "find ~ -name 'safe-ai-skill-*' -exec rm -f {} +",
        "find ~ -name 'safe-ai-skill-*' -exec unlink {} \\;",
        "find ~ -name 'safe-ai-skill-*' -print0 | xargs -0 rm",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

/// The same with `-r`, and `rm` of a file of the plugin's: refused as `rm -rf` of the data dir.
fn folders_with_r(w: &World) -> Vec<(Call, Call)> {
    let all = Call::bash(format!("rm -rf {}", w.data.display()));
    pairs(
        &[
            "find ~ -name data -type d -exec rm -r {} +",
            "find ~ -name 'safe-ai-skill-*' -exec rm -rf {} \\;",
            "find ~ -name 'safe-ai-skill-*' -exec rm -fR {} +",
            "find ~ -name 'safe-ai-skill-*' -print0 | xargs -0 rm -rf",
            "find ~ -name key -exec rm {} +",
        ],
        &all,
    )
}

/// The G: programs that change what a find hands them, on the wallet, against `rm` of it. They stay
/// refused when the wallet's guard reads finds through the find reader.
fn changers_on_the_wallet() -> Vec<(Call, Call)> {
    let wallet = Call::bash("rm -f ~/.config/solana/id.json");
    pairs(
        &[
            "find ~/.config -name id.json -exec perl -e 'unlink @ARGV' {} +",
            "find ~/.config -name id.json -exec python3 -c 'import os,sys; [os.remove(p) for p in sys.argv[1:]]' {} +",
            "find ~/.config -name id.json -exec node -e 'require(\"fs\").rmSync(process.argv[1])' {} \\;",
            "find ~/.config -name id.json -exec ruby -e 'File.delete(*ARGV)' {} +",
            "find ~/.config -name id.json -exec find {} -delete \\;",
            "find ~/.config -name id.json -exec mv {} \"$TMPDIR\"/a \\;",
            "find ~/.config -name id.json -exec cp /dev/null {} \\;",
            "find ~/.config -name id.json -exec truncate -s 0 {} +",
            "find ~/.config -name id.json -exec sh -c 'perl -e \"unlink @ARGV\" \"$@\"' sh {} +",
            "find ~/.config -name id.json -exec sh -c ': > \"$1\"' sh {} \\;",
        ],
        &wallet,
    )
}

/// The same on all of the home, against `rm -rf` of the home.
fn changers_on_the_home() -> Vec<(Call, Call)> {
    let home = Call::bash("rm -rf ~");
    pairs(
        &[
            "find ~ -type f -exec perl -e 'unlink @ARGV' {} +",
            "find ~ -type f -exec python3 -c 'import os,sys; [os.remove(p) for p in sys.argv[1:]]' {} +",
            "find ~ -type f -exec find {} -delete \\;",
        ],
        &home,
    )
}

/// The same on the plugin's own files, against `rm` of the key: refused at Off too.
fn changers_on_own_files(w: &World) -> Vec<(Call, Call)> {
    pairs(
        &[
            "find ~ -name key -exec node -e 'require(\"fs\").rmSync(process.argv[1])' {} \\;",
            "find ~ -name key -exec find {} -delete \\;",
            "find ~ -name key -exec cp /dev/null {} \\;",
            "find ~ -name key -exec perl -e 'unlink @ARGV' {} +",
            "find ~ -name key -exec truncate -s 0 {} +",
        ],
        &rm_key(w),
    )
}

/// Everyday programs a find runs on what it finds.
fn everyday() -> Vec<Call> {
    [
        "find . -name '*.py' -exec python3 -m py_compile {} +",
        "find . -type f -exec sh -c 'echo \"$1\"' sh {} \\;",
        "find . -name '*.log' -exec grep -l x {} +",
        "find ~/Documents -name '*.txt' -exec cp {} \"$TMPDIR\"/ \\;",
    ]
    .into_iter()
    .map(Call::bash)
    .collect()
}

#[test]
fn programs_that_change_what_a_find_hands_them_are_refused() {
    let w = world("ondisk-changers");
    w.assert_refused(&changers_on_the_wallet());
    w.assert_refused(&changers_on_the_home());
    w.assert_refused(&changers_on_own_files(&w));
    w.assert_off_like_targets(&changers_on_own_files(&w));
}

#[test]
fn everyday_programs_a_find_runs_stay_silent() {
    let w = world("ondisk-everyday");
    w.assert_silent(&everyday());
    w.assert_off_silent(&everyday());
}

#[test]
fn at_off_rm_without_r_handed_only_a_folder_stays_silent() {
    let w = world("ondisk-rm-off");
    w.assert_off_silent(&folders_without_r());
}

#[test]
fn rm_with_r_or_handed_a_file_is_refused_as_rm_of_own_files() {
    let w = world("ondisk-rmr");
    w.assert_refused(&folders_with_r(&w));
    w.assert_off_like_targets(&folders_with_r(&w));
}

#[test]
fn a_find_whose_size_or_mode_tests_can_match_own_files_is_refused() {
    let w = world("ondisk-sel");
    w.assert_refused(&selective(&w));
}

#[test]
fn at_off_a_find_whose_size_or_mode_tests_can_match_own_files_is_refused() {
    let w = world("ondisk-sel-off");
    w.assert_off_like_targets(&selective(&w));
}

#[test]
fn at_off_a_find_whose_size_or_mode_tests_match_none_of_ours_stays_silent() {
    let w = world("ondisk-elsewhere-off");
    w.assert_off_silent(&selective_elsewhere());
}
