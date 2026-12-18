//! What a `solana transfer` or `solana pay` sends to or from a session key ([`crate::session`]).

use super::{looks_like_pubkey, Amount};
use crate::context::{self, Argv, Context};
use crate::session::{self, Flow, KeyFile, Keys, Move, SessionMeta};

/// The session moves of a `solana transfer` (`argv`) of `amount`: SOL to a session key, its
/// recipient (a public key, or a keypair file), and SOL from one, its source (the signer `--from`
/// names, else `--keypair`, else the CLI config's `keypair_path`). `Err` is the reason for a deny:
/// ALL or an amount the gate cannot read, to or from a session key, or a key in the session folder
/// that no readable record holds, named by its file or its public key. A command that spells a
/// path in the data dir is the tamper tripwire's to refuse (`gate-bash-secrets`), so nothing is
/// counted for it.
pub(super) fn moves(argv: &Argv, amount: &Amount, ctx: &Context) -> Result<Vec<Move>, String> {
    let keys = Keys::load(&ctx.plugin_data);
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let base = Some(ctx.project_dir.as_path());
    // `transfer`, the recipient, the amount: the recipient's place is certain unless a word
    // before it may split.
    let recipient = argv
        .positionals
        .get(1)
        .filter(|_| argv.uncertain_from.is_none_or(|at| at > 1));
    let source = argv
        .flag_value("--from")
        .or_else(|| argv.flag_value("--keypair"));
    let mut found: Vec<(&SessionMeta, Flow)> = Vec::new();
    for (word, flow) in [(recipient.copied(), Flow::In), (source, Flow::Out)] {
        let Some(word) = word else {
            continue;
        };
        if looks_like_pubkey(word) {
            match keys.by_pubkey(word) {
                Some(s) => found.push((s, flow)),
                None => {
                    if let Some(file) = keys.unrecorded_pubkey(word) {
                        return Err(keys.unrecorded(file));
                    }
                }
            }
            continue;
        }
        let Some(path) = context::named_file(word, base) else {
            continue;
        };
        if keys.in_data_dir(&path) {
            return Ok(Vec::new());
        }
        match keys.file(&path) {
            KeyFile::Session(s) => found.push((s, flow)),
            KeyFile::Unrecorded => return Err(keys.unrecorded(&path)),
            KeyFile::Other => {}
        }
    }
    if source.is_none() {
        match context::cli_keypair(argv, base).map(|path| (keys.file(&path), path)) {
            Some((KeyFile::Session(s), _)) => found.push((s, Flow::Out)),
            Some((KeyFile::Unrecorded, path)) => return Err(keys.unrecorded(&path)),
            Some((KeyFile::Other, _)) | None => {}
        }
    }
    let Some(&(first, flow)) = found.first() else {
        return Ok(Vec::new());
    };
    let lamports = match amount {
        Amount::Value(sol) => session::to_lamports(*sol),
        Amount::All => return Err(session::unchecked(first, flow, "ALL")),
        Amount::Unclear => {
            return Err(session::unchecked(
                first,
                flow,
                "an amount the gate cannot read",
            ))
        }
    };
    Ok(found
        .into_iter()
        .map(|(s, flow)| Move {
            id: s.id.clone(),
            flow,
            lamports,
        })
        .collect())
}
