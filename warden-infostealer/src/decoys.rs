//! Decoy credential stores ("honeytokens").
//!
//! A decoy is a plausible wallet file planted at the exact path commodity
//! infostealers grab, for an application that is NOT installed on this
//! machine. Since nothing legitimate here knows the file exists, any open of
//! it is a near-certain signal - the infostealer counterpart of the
//! ransomware module's honeypots.
//!
//! Safety rules:
//! - Planted only when the application's own top-level directory does not
//!   exist (never inside a real wallet directory), or when this module
//!   planted it itself earlier (recorded in a root-only state file, so a
//!   restart recognises its own decoys instead of mistaking them for a
//!   real wallet).
//! - Created through descriptors only (`mkdirat`/`openat` with
//!   `O_NOFOLLOW`, `O_EXCL`, then `fchown`), inside a home directory that
//!   must belong to the protected user - same reasoning as the honeypot
//!   provisioning fix: this runs as root in a user-writable tree.
//! - Content is fake: random keys, no real secret, no real address.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use nix::fcntl::{openat, OFlag};
use nix::sys::stat::{mkdirat, Mode};
use tracing::{info, warn};

const STATE_PATH: &str = "/var/lib/warden/infostealer_decoys.json";

struct DecoySpec {
    /// Top-level application directory under `$HOME`; its prior existence
    /// means the real application is (or was) installed - never plant there.
    app_dir: &'static str,
    /// Directory (under `$HOME`) holding the decoy file.
    dir: &'static str,
    file_name: fn(&[u8]) -> String,
    content: fn(&[u8]) -> Vec<u8>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn electrum_name(_: &[u8]) -> String {
    "default_wallet".to_string()
}

fn electrum_content(r: &[u8]) -> Vec<u8> {
    format!(
        "{{\n    \"addr_history\": {{}},\n    \"keystore\": {{\n        \"pw_hash_version\": 1,\n        \"seed\": \"{}\",\n        \"type\": \"bip32\",\n        \"xprv\": \"{}\",\n        \"xpub\": \"zpub6r{}\"\n    }},\n    \"seed_type\": \"segwit\",\n    \"seed_version\": 59,\n    \"use_encryption\": true,\n    \"wallet_type\": \"standard\"\n}}\n",
        hex(&r[0..48]),
        hex(&r[48..112]),
        hex(&r[112..152])
    )
    .into_bytes()
}

fn bitcoin_name(_: &[u8]) -> String {
    "wallet.dat".to_string()
}

fn bitcoin_content(r: &[u8]) -> Vec<u8> {
    // 16 KiB of noise with the Berkeley DB btree magic at offset 12, which
    // is what file(1) and stealers' format checks look at.
    let mut out = Vec::with_capacity(16384);
    while out.len() < 16384 {
        out.extend_from_slice(r);
    }
    out.truncate(16384);
    out[12..16].copy_from_slice(&[0x62, 0x31, 0x05, 0x00]);
    out
}

fn ethereum_name(r: &[u8]) -> String {
    format!("UTC--2024-03-1{}T09-14-27.512Z--{}", r[0] % 10, hex(&r[160..180]))
}

fn ethereum_content(r: &[u8]) -> Vec<u8> {
    format!(
        "{{\"address\":\"{}\",\"crypto\":{{\"cipher\":\"aes-128-ctr\",\"ciphertext\":\"{}\",\"cipherparams\":{{\"iv\":\"{}\"}},\"kdf\":\"scrypt\",\"kdfparams\":{{\"dklen\":32,\"n\":262144,\"p\":1,\"r\":8,\"salt\":\"{}\"}},\"mac\":\"{}\"}},\"id\":\"{}-{}-{}-{}-{}\",\"version\":3}}",
        hex(&r[160..180]),
        hex(&r[0..32]),
        hex(&r[32..48]),
        hex(&r[48..80]),
        hex(&r[80..112]),
        hex(&r[112..116]),
        hex(&r[116..118]),
        hex(&r[118..120]),
        hex(&r[120..122]),
        hex(&r[122..128])
    )
    .into_bytes()
}

const SPECS: &[DecoySpec] = &[
    DecoySpec { app_dir: ".electrum", dir: ".electrum/wallets", file_name: electrum_name, content: electrum_content },
    DecoySpec { app_dir: ".bitcoin", dir: ".bitcoin", file_name: bitcoin_name, content: bitcoin_content },
    DecoySpec { app_dir: ".ethereum", dir: ".ethereum/keystore", file_name: ethereum_name, content: ethereum_content },
];

fn load_state() -> HashSet<PathBuf> {
    std::fs::read(STATE_PATH).ok().and_then(|raw| serde_json::from_slice::<Vec<PathBuf>>(&raw).ok()).map(|v| v.into_iter().collect()).unwrap_or_default()
}

fn save_state(paths: &HashSet<PathBuf>) {
    let mut v: Vec<&PathBuf> = paths.iter().collect();
    v.sort();
    match serde_json::to_vec_pretty(&v) {
        Ok(data) => {
            if let Some(parent) = Path::new(STATE_PATH).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = warden_common::safe_fs::write_atomic(Path::new(STATE_PATH), &data, 0o600) {
                warn!(error = %e, "could not record infostealer decoy locations");
            }
        }
        Err(e) => warn!(error = %e, "could not serialize infostealer decoy locations"),
    }
}

fn random_bytes() -> Result<Vec<u8>> {
    let mut buf = vec![0u8; 256];
    std::fs::File::open("/dev/urandom").context("opening /dev/urandom")?.read_exact(&mut buf).context("reading /dev/urandom")?;
    Ok(buf)
}

/// Opens (creating as needed, mode 0700, owned by the user) each component
/// of `rel` under the already-verified `home_fd`, never following symlinks.
/// Existing components must already belong to the user.
fn open_or_create_dirs(home_fd: &OwnedFd, rel: &str, uid: u32, gid: u32) -> Result<OwnedFd> {
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut current = openat(home_fd.as_fd(), ".", flags, Mode::empty())?;
    for comp in rel.split('/').filter(|c| !c.is_empty()) {
        let created = match mkdirat(current.as_fd(), comp, Mode::from_bits_truncate(0o700)) {
            Ok(()) => true,
            Err(nix::errno::Errno::EEXIST) => false,
            Err(e) => anyhow::bail!("mkdir {comp}: {e}"),
        };
        let next = openat(current.as_fd(), comp, flags, Mode::empty()).map_err(|e| anyhow::anyhow!("opening {comp} without following symlinks: {e}"))?;
        let st = nix::sys::stat::fstat(next.as_fd())?;
        if created {
            nix::unistd::fchown(next.as_fd(), Some(nix::unistd::Uid::from_raw(uid)), Some(nix::unistd::Gid::from_raw(gid)))?;
        } else if st.st_uid != uid {
            anyhow::bail!("{comp} exists but is not owned by the protected user");
        }
        current = next;
    }
    Ok(current)
}

/// Plants (or re-recognises) every decoy. Returns their canonical paths.
pub fn provision(home: &Path, uid: u32, gid: u32) -> HashSet<PathBuf> {
    let mut recorded = load_state();
    let mut active = HashSet::new();

    let home_canon = match home.canonicalize() {
        Ok(h) => h,
        Err(e) => {
            warn!(error = %e, "cannot resolve home directory, no infostealer decoys planted");
            return active;
        }
    };
    let home_fd = match warden_common::safe_fs::open_dir_nofollow(&home_canon, None) {
        Ok(fd) => fd,
        Err(e) => {
            warn!(error = %e, "cannot open home directory without following symlinks, no infostealer decoys planted");
            return active;
        }
    };
    if nix::sys::stat::fstat(home_fd.as_fd()).map(|st| st.st_uid).unwrap_or(u32::MAX) != uid {
        warn!(home = %home_canon.display(), "home directory is not owned by the protected user, no infostealer decoys planted");
        return active;
    }

    for spec in SPECS {
        let ours: Vec<PathBuf> = recorded.iter().filter(|p| p.starts_with(home_canon.join(spec.dir)) && p.parent() == Some(&home_canon.join(spec.dir))).cloned().collect();
        if let Some(existing) = ours.iter().find(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())) {
            active.insert(existing.clone());
            continue;
        }
        let app_dir_exists = std::fs::symlink_metadata(home_canon.join(spec.app_dir)).is_ok();
        if app_dir_exists && ours.is_empty() {
            continue; // a real installation (or something we didn't create): never touch it
        }
        for stale in ours {
            recorded.remove(&stale);
        }

        let result = (|| -> Result<PathBuf> {
            let r = random_bytes()?;
            let dir_fd = open_or_create_dirs(&home_fd, spec.dir, uid, gid)?;
            let name = (spec.file_name)(&r);
            let fd = openat(dir_fd.as_fd(), OsStr::new(&name), OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::from_bits_truncate(0o600))
                .map_err(|e| anyhow::anyhow!("creating decoy {name}: {e}"))?;
            let mut f = std::fs::File::from(fd);
            f.write_all(&(spec.content)(&r))?;
            nix::unistd::fchown(f.as_fd(), Some(nix::unistd::Uid::from_raw(uid)), Some(nix::unistd::Gid::from_raw(gid)))?;
            Ok(home_canon.join(spec.dir).join(name))
        })();
        match result {
            Ok(path) => {
                info!(path = %path.display(), "planted infostealer decoy");
                recorded.insert(path.clone());
                active.insert(path);
            }
            Err(e) => warn!(dir = spec.dir, error = %e, "could not plant infostealer decoy"),
        }
    }

    save_state(&recorded);
    active
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_contents_are_well_formed() {
        let r: Vec<u8> = (0..=255u8).collect();
        let e = String::from_utf8(electrum_content(&r)).unwrap();
        assert!(e.contains("\"wallet_type\": \"standard\""));
        let b = bitcoin_content(&r);
        assert_eq!(b.len(), 16384);
        assert_eq!(&b[12..16], &[0x62, 0x31, 0x05, 0x00]);
        let name = ethereum_name(&r);
        assert!(name.starts_with("UTC--") && name.len() > 60);
        assert!(String::from_utf8(ethereum_content(&r)).unwrap().contains("\"kdf\":\"scrypt\""));
    }

    #[test]
    fn open_or_create_dirs_refuses_a_symlinked_component() {
        let home = std::env::temp_dir().join(format!("warden-decoy-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(home.join("elsewhere"), home.join(".electrum")).unwrap();
        let fd = warden_common::safe_fs::open_dir_nofollow(&home.canonicalize().unwrap(), None).unwrap();
        let (uid, gid) = (nix::unistd::getuid().as_raw(), nix::unistd::getgid().as_raw());
        assert!(open_or_create_dirs(&fd, ".electrum/wallets", uid, gid).is_err());
        assert!(!home.join("elsewhere/wallets").exists(), "nothing may be created through the symlink");
        assert!(open_or_create_dirs(&fd, ".bitcoin", uid, gid).is_ok());
        std::fs::remove_dir_all(&home).ok();
    }
}
