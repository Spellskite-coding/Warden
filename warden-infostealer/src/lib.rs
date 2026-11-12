//! Infostealer protection: detects processes harvesting credential stores
//! (browser logins and cookies, wallets, SSH/GPG keys, cloud and developer
//! tokens, messenger sessions, desktop keyrings) and, in Enforce mode,
//! stops them. See `monitor` for the event source, `catalog` for what is
//! protected and who may legitimately read it, `scoring` for the decision
//! logic and `decoys` for the honeytoken wallets.

mod catalog;
mod config;
mod decoys;
mod monitor;
mod procinfo;
mod scoring;

pub use config::InfostealerConfig;
pub use monitor::run;
