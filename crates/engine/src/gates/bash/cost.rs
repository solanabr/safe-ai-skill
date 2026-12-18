//! What a deploy, a buffer write, a program extension or an IDL write can take from the wallet, so that
//! a deploy grant's caps count it (issue #89): an upper bound in SOL, or none where the gate cannot bound
//! it.
//!
//! The count is the rent the command leaves locked and the fees its transactions pay:
//! - rent at [`RENT_LAMPORTS_PER_BYTE`], the highest rate a cluster has used. SIMD-0437 lowers mainnet's
//!   in steps (5,080 lamports per byte in December 2026), and SIMD-0438 may put it back, so the gate,
//!   which asks no cluster, counts the highest;
//! - each account's [`ACCOUNT_OVERHEAD`] beside its data, as the runtime charges it;
//! - the program's size read from the file the command writes, its `--max-len` if larger; a file the
//!   gate cannot read, or that something earlier on the line may rebuild, counts as the largest account
//!   the runtime allows ([`MAX_ACCOUNT_BYTES`]);
//! - the fees of the writes ([`WRITE_BYTES`] of program each, at the line's compute-unit price, which a
//!   grant covers only up to [`crate::grants::MAX_GRANTED_CU_PRICE`]), times the attempts Anchor's
//!   `--max-retries` allows, each of which may leave a buffer behind.
//!
//! An upgrade from a buffer that is written already (`solana program upgrade`, `anchor idl
//! set-buffer`) pays its fees: the buffer funds the account it fills. `anchor migrate` runs the
//! project's own script, and `anchor deploy` after a command that may build its programs deploys what
//! the gate cannot list: neither has a bound.

use std::path::{Path, PathBuf};

use crate::context::shell::{Parsed, SimpleCommand};
use crate::context::Argv;

/// Rent in lamports per byte at the highest rate a cluster has used: the runtime's default, and what
/// SIMD-0438 may set again.
pub const RENT_LAMPORTS_PER_BYTE: u64 = 6_960;

/// The bytes every account is charged rent for beside its data.
pub const ACCOUNT_OVERHEAD: u64 = 128;

/// The largest account the runtime allows (10 MiB): a program, buffer or IDL whose size the gate cannot
/// read counts as one this large.
pub const MAX_ACCOUNT_BYTES: u64 = 10 * 1024 * 1024;

/// Loader-v3's account headers: a program's data account, a buffer, and the program account itself.
const PROGRAMDATA_HEADER: u64 = 45;
const BUFFER_HEADER: u64 = 37;
const PROGRAM_ACCOUNT: u64 = 36;

/// Loader-v4's program account header.
const V4_HEADER: u64 = 48;

/// Anchor's IDL account header (discriminator, authority, data length). Its data is counted at twice
/// the IDL file's size: Anchor leaves room for an upgrade, and compression only makes it smaller.
const IDL_HEADER: u64 = 44;

/// The fewest program bytes one write transaction carries (a legacy 1,232-byte transaction, with the
/// compute-budget instructions), so that the writes counted are the most a deploy sends.
pub const WRITE_BYTES: u64 = 900;

/// A transaction's base fee: two signatures (the fee payer and the authority) at 5,000 lamports.
const TRANSACTION_FEE: u64 = 2 * 5_000;

/// The compute units a write asks for, which the line's compute-unit price is paid on: 2,370 for the
/// loader's write and 150 for each compute-budget instruction (agave `cli/tests/program.rs`).
const WRITE_UNITS: u64 = 2_670;

/// The transactions a deploy sends beside its writes: the buffer's creation and the deploy or
/// upgrade itself.
const OTHER_TRANSACTIONS: u64 = 2;

const LAMPORTS_PER_SOL: f64 = 1_000_000_000.0;

/// The most a deploy-type command can take from the wallet, in SOL, or `None` where it has no bound.
/// `cwd` is where the command runs; `price` is the compute-unit price the line sets, in
/// micro-lamports.
pub(crate) fn deploy_cost(
    program: &str,
    argv: &Argv,
    cmd: &SimpleCommand,
    parsed: &Parsed,
    cwd: &Path,
    price: u64,
) -> Option<f64> {
    let reader = Sizes::new(cmd, parsed, cwd);
    let verb = |idx: usize| {
        positional(argv, idx)
            .unwrap_or_default()
            .to_ascii_lowercase()
    };
    let [first, second] = [0, 1].map(verb);
    let attempts = 1 + max_retries(argv)?;
    let max_len = max_len(argv)?;
    let lamports = match (program, first.as_str(), second.as_str()) {
        ("solana" | "anchor", "program", "deploy") => match positional(argv, 2) {
            Some(file) => deploy(reader.of(&file), max_len, price),
            None if program == "anchor" => {
                let programs = reader.workspace(argv, false)?;
                programs.iter().map(|p| p.cost(max_len, price)).sum()
            }
            // `--buffer` alone: the program is in a buffer the line does not show.
            None => deploy(MAX_ACCOUNT_BYTES, max_len, price),
        },
        ("solana" | "anchor", "program", "write-buffer") => {
            let len = positional(argv, 2).map_or(MAX_ACCOUNT_BYTES, |file| reader.of(&file));
            rent(BUFFER_HEADER + len.max(max_len)) + writes(len, price)
        }
        ("solana", "program", "upgrade") => transaction(price),
        ("anchor", "program", "upgrade") => {
            let file = (2..)
                .map_while(|i| positional(argv, i))
                .find(|w| w.ends_with(".so"));
            let len = file.map_or(MAX_ACCOUNT_BYTES, |file| reader.of(&file));
            deploy(len, max_len, price)
        }
        ("solana" | "anchor", "program", "extend") => {
            let bytes = positional(argv, 3).and_then(|b| b.parse::<u64>().ok());
            rent_of_bytes(bytes.unwrap_or(MAX_ACCOUNT_BYTES)) + transaction(price)
        }
        ("solana", "program-v4", "deploy") => {
            let len = positional(argv, 2).map_or(MAX_ACCOUNT_BYTES, |file| reader.of(&file));
            rent(V4_HEADER + len.max(max_len)) + writes(len, price)
        }
        ("anchor", "deploy", _) => {
            let programs = reader.workspace(argv, !argv.has_flag("--no-idl"))?;
            programs.iter().map(|p| p.cost(max_len, price)).sum()
        }
        ("anchor", "upgrade", _) => {
            let len = positional(argv, 1).map_or(MAX_ACCOUNT_BYTES, |file| reader.of(&file));
            deploy(len, max_len, price)
        }
        ("anchor", "idl" | "legacy-idl", "set-buffer") => transaction(price),
        ("anchor", "idl" | "legacy-idl", "init" | "upgrade" | "write-buffer" | "create-buffer") => {
            let len = idl_file(cmd).map_or(MAX_ACCOUNT_BYTES, |file| reader.of(&file));
            idl(len, price)
        }
        _ => return None,
    };
    Some(attempts as f64 * lamports as f64 / LAMPORTS_PER_SOL)
}

/// Rent for an account holding `bytes` of data, in lamports.
fn rent(bytes: u64) -> u64 {
    rent_of_bytes(ACCOUNT_OVERHEAD.saturating_add(bytes))
}

/// Rent for `bytes` more of an account's data.
fn rent_of_bytes(bytes: u64) -> u64 {
    bytes.saturating_mul(RENT_LAMPORTS_PER_BYTE)
}

/// One transaction's fees at the compute-unit price `price`.
fn transaction(price: u64) -> u64 {
    let priority = price.saturating_mul(WRITE_UNITS).div_ceil(1_000_000);
    TRANSACTION_FEE.saturating_add(priority)
}

/// The fees of writing `len` bytes and of the transactions around the writes.
fn writes(len: u64, price: u64) -> u64 {
    let count = len.div_ceil(WRITE_BYTES).saturating_add(OTHER_TRANSACTIONS);
    count.saturating_mul(transaction(price))
}

/// A loader-v3 deploy of a `len`-byte program: its data account, at `--max-len` if larger, and its
/// program account, with the writes.
fn deploy(len: u64, max_len: u64, price: u64) -> u64 {
    let data = rent(PROGRAMDATA_HEADER.saturating_add(len.max(max_len)));
    data.saturating_add(rent(PROGRAM_ACCOUNT))
        .saturating_add(writes(len, price))
}

/// An IDL write of a `len`-byte IDL file.
fn idl(len: u64, price: u64) -> u64 {
    let data = len.saturating_mul(2);
    rent(IDL_HEADER.saturating_add(data)).saturating_add(writes(data, price))
}

/// The positional word at `idx` as given (`0` is the subcommand), unless it may be another flag's
/// value.
fn positional(argv: &Argv, idx: usize) -> Option<String> {
    if argv.uncertain_from.is_some_and(|from| idx >= from) {
        return None;
    }
    argv.positionals.get(idx).map(|w| w.to_string())
}

/// The retries Anchor's `--max-retries` allows; `None` when it is not a number.
fn max_retries(argv: &Argv) -> Option<u64> {
    match argv.flag_values("--max-retries").last() {
        None => Some(0),
        Some(value) => value.and_then(|v| v.parse::<u64>().ok()),
    }
}

/// The `--max-len` the line gives, at most [`MAX_ACCOUNT_BYTES`]; `0` without one, and the largest when
/// it is not a number.
fn max_len(argv: &Argv) -> Option<u64> {
    let Some(value) = argv.flag_values("--max-len").last().copied() else {
        return Some(0);
    };
    let len = value.and_then(|v| v.parse::<u64>().ok());
    Some(len.unwrap_or(MAX_ACCOUNT_BYTES).min(MAX_ACCOUNT_BYTES))
}

/// The IDL file `anchor idl` writes: `-f <file>`, `-f<file>`, `--filepath <file>` or `--filepath=<file>`.
fn idl_file(cmd: &SimpleCommand) -> Option<String> {
    let mut words = cmd.words.iter().skip(1).map(|w| w.text.as_str());
    while let Some(word) = words.next() {
        if word == "-f" || word == "--filepath" {
            return words.next().map(str::to_string);
        }
        if let Some(file) = word.strip_prefix("--filepath=") {
            return Some(file.to_string());
        }
        if let Some(file) = word.strip_prefix("-f").filter(|f| !f.is_empty()) {
            return Some(file.to_string());
        }
    }
    None
}

/// How large the files a command writes are, as far as the gate can tell when the hook runs.
struct Sizes {
    /// Where a relative path resolves.
    cwd: PathBuf,
    /// The files are as the command will find them: the line changes no directory first, and nothing
    /// runs before the command that may write a file.
    settled: bool,
}

impl Sizes {
    fn new(cmd: &SimpleCommand, parsed: &Parsed, cwd: &Path) -> Sizes {
        let at = parsed
            .commands
            .iter()
            .position(|c| std::ptr::eq(c, cmd))
            .unwrap_or(parsed.commands.len());
        // A Solana CLI may write one too (`anchor build`, `solana program dump`).
        let writes_nothing = |c: &SimpleCommand| {
            !c.writes_file && super::WRITE_NOTHING.contains(&c.program().as_str())
        };
        let settled = !parsed.cwd_changed
            && !parsed.nested
            && parsed.commands.iter().take(at).all(writes_nothing);
        Sizes {
            cwd: cwd.to_path_buf(),
            settled,
        }
    }

    /// The size of `file`, or [`MAX_ACCOUNT_BYTES`] when it cannot be read or may change first.
    fn of(&self, file: &str) -> u64 {
        let path = crate::context::named_file(file, Some(&self.cwd));
        let len = path.filter(|_| self.settled).and_then(|p| regular_len(&p));
        len.unwrap_or(MAX_ACCOUNT_BYTES)
    }

    /// What an Anchor deploy of the workspace writes: each program in `target/deploy`, or
    /// `target/verifiable` with `--verifiable` (the one `--program-name`/`-p` names), each with its IDL
    /// in `target/idl` when `with_idl`. `None` where the programs cannot be listed: something on the
    /// line may build them first. Outside a workspace, or with nothing built, there is nothing to
    /// deploy.
    fn workspace(&self, argv: &Argv, with_idl: bool) -> Option<Vec<Built>> {
        if !self.settled {
            return None;
        }
        let Some(root) = crate::context::anchor_workspace(&self.cwd) else {
            return Some(Vec::new());
        };
        let named = argv
            .flag_value("--program-name")
            .or_else(|| argv.flag_value("-p"));
        let target = root.join("target");
        let built_in = match argv.has_flag("--verifiable") {
            true => "verifiable",
            false => "deploy",
        };
        let Ok(entries) = std::fs::read_dir(target.join(built_in)) else {
            return Some(Vec::new());
        };
        let mut built: Vec<(String, u64)> = entries
            .flatten()
            .filter_map(|entry| {
                let path = entry.path();
                let stem = path.file_stem()?.to_str()?.to_string();
                let is_program = path.extension().is_some_and(|e| e == "so");
                let wanted = is_program && named.is_none_or(|n| n == stem);
                Some((stem, regular_len(&path).filter(|_| wanted)?))
            })
            .collect();
        built.sort();
        let idl_of = |stem: &str| {
            let file = target.join("idl").join(format!("{stem}.json"));
            with_idl.then(|| regular_len(&file)).flatten()
        };
        Some(
            built
                .into_iter()
                .map(|(stem, len)| Built {
                    idl: idl_of(&stem),
                    len,
                })
                .collect(),
        )
    }
}

/// A program the workspace has built: its size, and its IDL's when the deploy writes that too.
struct Built {
    len: u64,
    idl: Option<u64>,
}

impl Built {
    /// What deploying it takes, its IDL included.
    fn cost(&self, max_len: u64, price: u64) -> u64 {
        let idl_part = self.idl.map_or(0, |len| idl(len, price));
        deploy(self.len, max_len, price).saturating_add(idl_part)
    }
}

/// The size of the regular file at `path`, following links.
fn regular_len(path: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    meta.is_file().then_some(meta.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rent_and_fees_add_up_as_the_runtime_and_the_cli_charge_them() {
        // A 500 KiB program: its data account (45-byte header) and its 36-byte program account at
        // 6,960 lamports a byte with 128 bytes each beside, and 572 writes plus two transactions at
        // 10,000 lamports.
        let len: u64 = 500 * 1024;
        let rent_part = (128 + 45 + len) * 6_960 + (128 + 36) * 6_960;
        let fee_part = (len.div_ceil(900) + 2) * 10_000;
        assert_eq!(deploy(len, 0, 0), rent_part + fee_part);
        // `--max-len` counts when larger, and the compute-unit price on every transaction.
        assert!(deploy(len, 2 * len, 0) > deploy(len, 0, 0));
        assert_eq!(transaction(1_000_000), 10_000 + 2_670);
        // The largest program at the highest rate is about 73 SOL.
        let most = deploy(MAX_ACCOUNT_BYTES, 0, 0) as f64 / LAMPORTS_PER_SOL;
        assert!((73.0..73.2).contains(&most), "{most}");
    }
}
