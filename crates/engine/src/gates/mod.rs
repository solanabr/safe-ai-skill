//! Runtime gates. Each gate is a PURE function: it inspects an action and returns a
//! decision. `main.rs` owns stdin/policy/audit/emit and the relaxation step.
//!
//! The tier gates (`credpaths`, `creddump`, `envread`, `envwrite`, `wallet`, `exfil`)
//! each own one file and are reached through one call line in a shared file.

pub mod bash;
pub(crate) mod cds;
pub(crate) mod codeuse;
pub mod configchange;
pub mod containers;
pub(crate) mod copyargs;
pub mod creddump;
pub mod credpaths;
pub mod encoded;
pub mod envread;
pub mod envwrite;
pub mod exfil;
pub mod fetchexec;
pub(crate) mod finddelete;
pub mod gitguard;
pub mod grokfiles;
pub mod history;
pub(crate) mod innerlinks;
pub mod keyfiles;
pub mod kill;
pub(crate) mod linevalues;
pub(crate) mod listed;
pub mod locks;
pub mod mcp;
pub mod mcpexec;
pub mod ownfiles;
pub mod pathplant;
pub mod permreq;
pub(crate) mod printed;
pub mod publish;
pub mod read;
pub(crate) mod readfrom;
pub mod secretpath;
pub mod secrets;
pub mod shellcmd;
pub mod skill;
pub mod sshdir;
pub mod system;
pub mod tamper;
pub(crate) mod targets;
pub mod trusted;
pub(crate) mod unknowns;
pub(crate) mod unpack;
pub mod volumes;
pub mod wallet;
pub mod wipe;
