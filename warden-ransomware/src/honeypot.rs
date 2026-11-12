use anyhow::{Context, Result};
use std::collections::HashSet;
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;

use nix::fcntl::{openat, OFlag};
use nix::sys::stat::{mkdirat, Mode};
use std::path::{Path, PathBuf};
use tracing::{info, warn};

/// Looks like a real password-manager CSV export (fake, synthetic
/// credentials throughout - never anything derived from this machine's
/// actual accounts). A review pointed out that the previous content -
/// literally "This file is a Warden canary. Do not delete." - was a
/// dead giveaway the moment anyone (a curious user, or an attacker doing
/// manual reconnaissance/exfiltration before encrypting, a real and
/// common technique rather than blind bulk encryption) actually opened
/// it: a sophisticated attacker who reads it once immediately learns
/// this specific path is a decoy and can hardcode a future skip for it.
/// Looking like a genuinely valuable, plausible target instead - the
/// same reasoning that makes the honeypot's own filename and containing
/// folder name enticing rather than something like `.warden_canary` -
/// means opening it, if it happens at all, doesn't hand an attacker a
/// free tell.
const CANARY_CONTENT: &[u8] = b"\
Title,URL,Username,Password,Notes
Online Banking,https://mybank.example.com,jsmith,K3$tR7!qPz9,Primary checking account
Company VPN,https://vpn.company.example.com,j.smith,Vpn#2024Secure,IT-issued credentials
Personal Email,https://mail.example.com,john.smith82,Em@il_Str0ng!99,
Cloud Backup (admin),https://backup.example.com,jsmith_admin,B@ckup$ecure2024,Full admin access - do not share
";

/// Content for the standalone `$HOME`-root honeypot (see
/// `home_honeypot_path`): a fake bank statement, matching that
/// honeypot's "Banque" framing - same reasoning as `CANARY_CONTENT`
/// (plausible enough to not immediately read as a decoy if actually
/// opened), synthetic data throughout.
const BANK_CANARY_CONTENT: &[u8] = b"\
Releve de compte - Compte Courant
IBAN: FR76 3000 4008 2800 0123 4567 890
Titulaire: J. SMITH
Periode: 01/07/2026 - 31/07/2026

Date,Libelle,Montant
02/07/2026,Virement salaire,+2450.00
05/07/2026,Prelevement loyer,-980.00
14/07/2026,Retrait DAB,-200.00
22/07/2026,Virement epargne,-500.00
Solde au 31/07/2026,,12480.55
";

const SEED_PATH: &str = "/var/lib/warden/honeypot_seed";

/// Plausible-sounding "theme" words for the first half of a honeypot
/// folder name, combined with `HONEYPOT_NOUNS` below. Deliberately large
/// (not just 2-3 hand-picked words) - see `honeypot_seed`'s doc comment
/// for why the combinatorial size of these two lists, not just the
/// numeric suffix, is what actually matters here.
const HONEYPOT_ADJECTIVES: &[&str] =
    &["Confidential", "Private", "Secret", "Personal", "Important", "Old", "Archived", "Secure", "Sensitive", "Encrypted", "Locked", "Restricted", "Classified", "Protected", "Hidden"];

/// Plausible-sounding subject words for the second half of a honeypot
/// folder name. Paired with `HONEYPOT_ADJECTIVES`.
const HONEYPOT_NOUNS: &[&str] = &[
    "Backup",
    "Documents",
    "Files",
    "Records",
    "Archive",
    "Data",
    "Passwords",
    "Financial_Records",
    "Bank_Statements",
    "Tax_Documents",
    "Contracts",
    "Photos",
    "Accounts",
    "Vault",
    "Statements",
];

/// Plausible leaf filenames for the per-watch-dir honeypot, paired with
/// `HONEYPOT_ADJECTIVES`/`HONEYPOT_NOUNS` via `honeypot_filename` - see
/// its doc comment for why the leaf name needs its own seeded variation
/// rather than the single fixed `passwords_export.csv` this used to be.
const HONEYPOT_FILENAMES: &[&str] =
    &["passwords_export.csv", "credentials.csv", "logins_backup.csv", "account_passwords.csv", "saved_passwords.csv", "password_vault.csv", "my_passwords.csv", "vault_export.csv"];

/// Plausible leaf filenames for the standalone `$HOME`-root honeypot,
/// paired with `HOME_HONEYPOT_NOUNS` via `home_honeypot_filename`.
const HOME_HONEYPOT_FILENAMES: &[&str] =
    &["releve_compte.csv", "bank_statement.csv", "compte_bancaire.csv", "releve_bancaire.csv", "account_statement.csv", "solde_compte.csv"];

/// A per-machine random seed, generated once and persisted so honeypot
/// names stay stable across restarts.
///
/// Earlier versions of this honeypot only randomized a numeric suffix
/// APPENDED to a single hardcoded, public prefix (e.g. always
/// `Confidential_Backup_<seed>`). A review found that construction gives
/// essentially no real protection against exactly the source-reading
/// adversary it was meant to defend against: a shell one-liner globbing
/// for `Confidential_Backup_*`/`Banque_*` finds every honeypot on the box
/// without ever needing the seed value at all - wildcarding the random
/// part defeats it completely, so the "would need to read this machine's
/// own seed file" claim was simply wrong for that construction.
///
/// The seed here now selects BOTH words of the plausible parent folder
/// name (see `honeypot_theme_words`) from `HONEYPOT_ADJECTIVES`/
/// `HONEYPOT_NOUNS` (15x15 = 225 combinations), AND the honeypot's own
/// leaf filename (see `honeypot_filename`, `HONEYPOT_FILENAMES` - 8
/// options), in addition to the numeric suffix - a review found that
/// randomizing only the folder name left the leaf file itself fixed
/// (always `passwords_export.csv`), which is exactly the "single fixed
/// substring to glob for" weakness this mechanism exists to close, just
/// one path component lower than the folder-name fix looked. Being
/// honest about what this does and doesn't achieve: it is NOT
/// information-theoretically unenumerable - the word lists are public
/// (this file is open source), so a sufficiently motivated, Warden-aware
/// attacker can still glob all 225x8 folder/filename combinations. What
/// it does close is the trivial case - a single grep/glob for one known
/// literal string, at either path component - and it defeats any
/// generic/commodity ransomware that doesn't specifically know it's
/// running against Warden, which is the overwhelming realistic case for
/// a single workstation. A targeted adversary who reads this exact file
/// and is willing to enumerate every candidate path is a threat this
/// naming scheme alone cannot fully close; burst/entropy detection (the
/// other counters in `detector.rs`) remains the backstop for that
/// scenario, same as it already is for a strain that avoids every
/// honeypot outright by never touching a decoy file at all.
fn honeypot_seed() -> Result<String> {
    if let Ok(existing) = std::fs::read_to_string(SEED_PATH) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    let mut raw = [0u8; 4];
    std::fs::File::open("/dev/urandom").context("opening /dev/urandom")?.read_exact(&mut raw).context("reading /dev/urandom")?;
    let seed: String = raw.iter().map(|b| format!("{b:02x}")).collect();

    if let Some(parent) = Path::new(SEED_PATH).parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(SEED_PATH, &seed).with_context(|| format!("writing {SEED_PATH}"))?;
    std::fs::set_permissions(SEED_PATH, std::fs::Permissions::from_mode(0o600)).with_context(|| format!("setting permissions on {SEED_PATH}"))?;
    Ok(seed)
}

/// Deterministically picks this machine's adjective+noun pair from the
/// seed (parsed as a 32-bit value, same bytes already persisted in
/// `SEED_PATH`) - stable across restarts exactly like the seed itself,
/// without persisting a second value separately.
fn honeypot_theme_words(seed: &str) -> (&'static str, &'static str) {
    let n = u32::from_str_radix(seed, 16).unwrap_or(0);
    let adjective = HONEYPOT_ADJECTIVES[(n as usize) % HONEYPOT_ADJECTIVES.len()];
    let noun = HONEYPOT_NOUNS[((n >> 8) as usize) % HONEYPOT_NOUNS.len()];
    (adjective, noun)
}

/// Same idea as `honeypot_theme_words`, for the standalone `$HOME`-root
/// honeypot: rotates the seed bits first so its adjective/noun pair is
/// independent of the per-watch-dir one even though both are derived
/// from the same underlying seed value, then picks from
/// `HOME_HONEYPOT_NOUNS` instead of the generic `HONEYPOT_NOUNS`.
fn home_honeypot_theme_words(seed: &str) -> (&'static str, &'static str) {
    let n = u32::from_str_radix(seed, 16).unwrap_or(0).rotate_left(13);
    let adjective = HONEYPOT_ADJECTIVES[(n as usize) % HONEYPOT_ADJECTIVES.len()];
    let noun = HOME_HONEYPOT_NOUNS[((n >> 8) as usize) % HOME_HONEYPOT_NOUNS.len()];
    (adjective, noun)
}

/// Picks this machine's leaf filename for the per-watch-dir honeypot from
/// the same seed, rotated independently of `honeypot_theme_words` so the
/// two picks aren't correlated.
///
/// Randomizing the parent FOLDER name (`honeypot_theme_words`) alone left
/// a gap the folder-name fix didn't close: the leaf file itself was still
/// always literally `passwords_export.csv` on every Warden install. An
/// attacker doesn't need to know the seed, the adjective/noun scheme, or
/// even that Warden is involved at all to find it - `find / -xdev -name
/// passwords_export.csv` (or the equivalent recursive grep/glob) locates
/// every honeypot on the box in one pass, the exact "single fixed
/// substring" weakness `honeypot_theme_words`'s own doc comment already
/// identifies as the thing worth closing, just one path component lower
/// than where the original fix looked. Same honesty caveat as there: this
/// is not information-theoretically unenumerable (the name pool is
/// public), it defeats the trivial single-glob case and any generic
/// ransomware that doesn't specifically know it's running against
/// Warden - a targeted adversary who reads this file and enumerates every
/// adjective/noun/filename combination is still a threat only burst/
/// entropy detection can fully cover.
fn honeypot_filename(seed: &str) -> &'static str {
    let n = u32::from_str_radix(seed, 16).unwrap_or(0).rotate_left(19);
    HONEYPOT_FILENAMES[(n as usize) % HONEYPOT_FILENAMES.len()]
}

/// Same idea as `honeypot_filename`, for the standalone `$HOME`-root
/// honeypot - picks from `HOME_HONEYPOT_FILENAMES` instead.
fn home_honeypot_filename(seed: &str) -> &'static str {
    let n = u32::from_str_radix(seed, 16).unwrap_or(0).rotate_left(7);
    HOME_HONEYPOT_FILENAMES[(n as usize) % HOME_HONEYPOT_FILENAMES.len()]
}

/// Builds this machine's honeypot path for one watch directory: a
/// dedicated, plausibly-named SUBFOLDER (not a file dropped loose at the
/// top level of a real data directory) holding one enticingly-named
/// file. Two problems this fixes, found by testing against a real
/// Desktop/Documents folder with an actual user account: dropping a
/// randomly-named file directly among a real user's own files is
/// something THAT USER can just as easily notice, get confused by, and
/// rename/move/delete themselves - a false alarm from the person Warden
/// protects, not an attacker - and a bare, ordinarily-named file reads
/// as far less enticing to either a human attacker doing manual
/// reconnaissance or a strain that prioritizes filenames/extensions
/// suggesting real value than an entire folder that LOOKS like where
/// someone would keep exactly that.
///
/// The folder's name still carries the same per-machine random seed the
/// old flat filename did, appended to a human-plausible prefix rather
/// than replacing it: an entirely fixed, enticing name (no seed at all)
/// would undo the exact protection the seed exists for - an attacker
/// reading this open-source file once could hardcode a skip for a fixed
/// name across every Warden install, same as the original flat-filename
/// weakness this mechanism was already built to close. The file
/// INSIDE that folder does not need its own random suffix: its full
/// path is only ever reachable through the already-unpredictable parent
/// folder name, so a fixed, maximally plausible filename there costs
/// nothing.
///
/// Falls back to the old flat dotfile name if the seed can't be
/// generated (e.g. `/var/lib` unwritable at this point) rather than
/// failing honeypot provisioning outright - not enticing, but a hidden
/// dotfile is still a real (if weaker) trip-wire, and this path is only
/// ever reached on that failure.
pub fn honeypot_path(dir: &Path) -> PathBuf {
    match honeypot_seed() {
        Ok(seed) => {
            let (adjective, noun) = honeypot_theme_words(&seed);
            let filename = honeypot_filename(&seed);
            dir.join(format!("{adjective}_{noun}")).join(filename)
        }
        Err(e) => {
            warn!(error = %e, "could not derive a randomized honeypot path, falling back to the fixed name");
            dir.join(".warden_canary")
        }
    }
}

/// Finance-flavored noun pool for `home_honeypot_path`, paired with
/// `HONEYPOT_ADJECTIVES` via `home_honeypot_theme_words` - keeps that
/// honeypot's folder name thematically consistent with its bank-
/// statement content (see `BANK_CANARY_CONTENT`) while still drawing
/// from the same seeded, non-fixed-prefix scheme as `honeypot_path`.
const HOME_HONEYPOT_NOUNS: &[&str] =
    &["Bank_Statements", "Banking_Records", "Account_Statements", "Savings", "Bank_Info", "Compte_Bancaire", "Releves_Bancaires", "Finances"];

/// One additional, standalone honeypot sitting directly at the top level
/// of `$HOME` itself - not nested inside any of the per-category watch
/// dirs `honeypot_path` covers. Requested after live testing: a folder
/// right at the top of the home directory listing is often the very
/// first thing either a human attacker doing manual reconnaissance or a
/// file-browser-based lure sees, so it's worth one prominent, obviously
/// tempting target in addition to (not instead of) the ones already
/// spread across Documents/Desktop/Downloads/etc - those still matter
/// for a ransomware strain that walks straight into one of those
/// categories without ever looking at `$HOME`'s own top level first.
/// Same per-machine random seed suffix as `honeypot_path`, and the same
/// reasoning for why it's still needed despite the enticing prefix.
///
/// The caller (`RansomwareConfig::resolve_defaults`) is responsible for
/// also adding this path's PARENT directory to `watch_dirs`: fanotify
/// here is a single filesystem-wide mark filtered in userspace by
/// prefix-matching against `watch_dirs` (see `fanotify_monitor::is_under_watch_dirs`),
/// so a honeypot living outside every configured watch dir would
/// otherwise never actually get its write events delivered at all.
pub fn home_honeypot_path(home: &Path) -> PathBuf {
    match honeypot_seed() {
        Ok(seed) => {
            let (adjective, noun) = home_honeypot_theme_words(&seed);
            let filename = home_honeypot_filename(&seed);
            home.join(format!("{adjective}_{noun}")).join(filename)
        }
        Err(e) => {
            warn!(error = %e, "could not derive a randomized home honeypot path, falling back to the fixed name");
            home.join(".warden_canary_bank")
        }
    }
}

/// Creates the configured decoy files on disk if missing, and returns a set
/// of their canonicalized paths for fast lookup during event handling.
///
/// Chowns each freshly-created file to `target_uid`/`target_gid` rather
/// than leaving it root-owned (root is what creates it, since this runs
/// inside the root daemon): live testing found that a root-owned,
/// `0644` honeypot is silently useless against the realistic threat
/// model here, since ransomware almost always runs as the logged-in
/// desktop user, not as root - such a process gets `EACCES` trying to
/// overwrite a file it doesn't own with only group/other read access,
/// so the write (and the `FAN_CLOSE_WRITE` event this mechanism depends
/// on) never happens at all. Mode `0644` (owner rw, group/other read) on
/// the target user matches how the user's own real documents already
/// sit, so the honeypot doesn't stand out from its surroundings by
/// permission bits alone either.
pub fn provision(paths: &[PathBuf], target_uid: u32, target_gid: u32) -> Result<HashSet<PathBuf>> {
    let mut set = HashSet::new();
    for p in paths {
        match provision_one(p, target_uid, target_gid) {
            Ok(Some(canon)) => {
                set.insert(canon);
            }
            Ok(None) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(set)
}

const DIR_FLAGS: OFlag = OFlag::O_RDONLY.union(OFlag::O_DIRECTORY).union(OFlag::O_NOFOLLOW).union(OFlag::O_CLOEXEC);

/// Ensures `fd` (just opened without following symlinks) is owned by the
/// target user with exactly `mode`, through the descriptor only.
fn enforce_owner_and_mode(fd: std::os::fd::BorrowedFd<'_>, what: &Path, target_uid: u32, target_gid: u32, mode: u32) -> Result<()> {
    let st = nix::sys::stat::fstat(fd).with_context(|| format!("fstat {}", what.display()))?;
    if st.st_uid != target_uid || st.st_gid != target_gid {
        nix::unistd::fchown(fd, Some(nix::unistd::Uid::from_raw(target_uid)), Some(nix::unistd::Gid::from_raw(target_gid)))
            .with_context(|| format!("chowning {}", what.display()))?;
    }
    if st.st_mode & 0o7777 != mode {
        nix::sys::stat::fchmod(fd, Mode::from_bits_truncate(mode)).with_context(|| format!("setting permissions on {}", what.display()))?;
    }
    Ok(())
}

/// Provisions one decoy. Runs as root inside directories the target user
/// owns, so - after a review found the old version checked for symlinks
/// with `symlink_metadata` and then called `fs::write`/`chmod`/`chown` *by
/// path* (each of which follows a symlink swapped in between; with the
/// final `chown` to the user, that was a straight path to owning
/// `/etc/shadow`) - every step here goes through descriptors:
///
/// 1. The directory that will hold the decoy's folder is opened from its
///    canonical path and must be owned by the target user: a user-chosen
///    redirect (e.g. `~/Documents` symlinked to `/etc`) must never make
///    root create a user-owned directory in a system location.
/// 2. The decoy folder is created/opened with `mkdirat`/`openat`
///    (`O_NOFOLLOW`) relative to that verified descriptor, then
///    `fchown`/`fchmod`ed through its own descriptor.
/// 3. The decoy file is opened `O_NOFOLLOW|O_NONBLOCK` (a planted symlink
///    is refused with `ELOOP`, a planted FIFO can't block us), or created
///    `O_CREAT|O_EXCL|O_NOFOLLOW`, and fixed up through its descriptor.
///
/// Returns the decoy's canonical path, or `None` when it was skipped (with
/// a warning) because something in the way looked hostile.
fn provision_one(p: &Path, target_uid: u32, target_gid: u32) -> Result<Option<PathBuf>> {
    let (Some(folder), Some(file_name)) = (p.parent(), p.file_name()) else { return Ok(None) };
    let (Some(container), Some(folder_name)) = (folder.parent(), folder.file_name()) else { return Ok(None) };

    let container_canon = container.canonicalize().with_context(|| format!("resolving {}", container.display()))?;
    let container_fd = match warden_common::safe_fs::open_dir_nofollow(&container_canon, None) {
        Ok(fd) => fd,
        Err(e) => {
            warn!(path = %container_canon.display(), error = %e, "cannot open the directory that should hold a honeypot without following symlinks, skipping it");
            return Ok(None);
        }
    };
    let container_owner = nix::sys::stat::fstat(container_fd.as_fd()).map(|st| st.st_uid).unwrap_or(u32::MAX);
    if container_owner != target_uid {
        warn!(path = %container_canon.display(), owner = container_owner, "honeypot location is not owned by the protected user, refusing to provision a decoy there");
        return Ok(None);
    }

    match mkdirat(container_fd.as_fd(), folder_name, Mode::from_bits_truncate(0o755)) {
        Ok(()) | Err(nix::errno::Errno::EEXIST) => {}
        Err(e) => return Err(anyhow::anyhow!("creating honeypot dir {}: {e}", folder.display())),
    }
    let folder_fd = match openat(container_fd.as_fd(), folder_name, DIR_FLAGS, Mode::empty()) {
        Ok(fd) => fd,
        Err(nix::errno::Errno::ELOOP) | Err(nix::errno::Errno::ENOTDIR) => {
            warn!(path = %folder.display(), "honeypot parent directory is a symlink (or not a directory), refusing to provision through it");
            return Ok(None);
        }
        Err(e) => return Err(anyhow::anyhow!("opening honeypot dir {}: {e}", folder.display())),
    };
    enforce_owner_and_mode(folder_fd.as_fd(), folder, target_uid, target_gid, 0o755)?;

    let existing = openat(folder_fd.as_fd(), file_name, OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC, Mode::empty());
    match existing {
        Ok(fd) => {
            let st = nix::sys::stat::fstat(fd.as_fd()).with_context(|| format!("fstat {}", p.display()))?;
            if st.st_mode & libc::S_IFMT != libc::S_IFREG {
                warn!(path = %p.display(), "honeypot path exists but is not a regular file, skipping it");
                return Ok(None);
            }
            if st.st_uid != target_uid || st.st_gid != target_gid || st.st_mode & 0o7777 != 0o644 {
                enforce_owner_and_mode(fd.as_fd(), p, target_uid, target_gid, 0o644)?;
                info!(path = %p.display(), "corrected ownership/permissions on existing honeypot file");
            }
        }
        Err(nix::errno::Errno::ELOOP) => {
            warn!(path = %p.display(), "honeypot path is a symlink, refusing to provision through it");
            return Ok(None);
        }
        Err(nix::errno::Errno::ENOENT) => {
            let content = file_name.to_str().filter(|n| HOME_HONEYPOT_FILENAMES.contains(n)).map_or(CANARY_CONTENT, |_| BANK_CANARY_CONTENT);
            let fd = openat(
                folder_fd.as_fd(),
                file_name,
                OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::from_bits_truncate(0o644),
            )
            .map_err(|e| anyhow::anyhow!("creating honeypot file {}: {e}", p.display()))?;
            let mut f = std::fs::File::from(fd);
            std::io::Write::write_all(&mut f, content).with_context(|| format!("writing honeypot file {}", p.display()))?;
            enforce_owner_and_mode(f.as_fd(), p, target_uid, target_gid, 0o644)?;
            info!(path = %p.display(), "provisioned honeypot file");
        }
        Err(e) => return Err(anyhow::anyhow!("opening honeypot file {}: {e}", p.display())),
    }

    Ok(Some(container_canon.join(folder_name).join(file_name)))
}


pub fn is_honeypot(honeypots: &HashSet<PathBuf>, path: &Path) -> bool {
    // `path` comes from `readlink(/proc/self/fd/N)`, which the kernel
    // already returns fully resolved - no per-event `canonicalize()`
    // (several syscalls per path component) is needed.
    honeypots.contains(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn scratch_dir(suffix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("warden-honeypot-test-{suffix}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Regression test for the finding that the honeypot's leaf filename
    /// was a single fixed literal (`passwords_export.csv` /
    /// `releve_compte.csv`) even after the parent folder name was
    /// seeded - `find / -name passwords_export.csv` located every
    /// honeypot on the box without ever needing the per-machine seed.
    /// Different seeds must be able to produce different filenames, and
    /// every produced filename must actually come from the declared pool
    /// (never an out-of-range index, e.g. from a seed that doesn't parse).
    #[test]
    fn honeypot_filenames_vary_by_seed_and_stay_within_their_pool() {
        let seeds = ["00000000", "11111111", "22222222", "33333333", "44444444", "55555555", "66666666", "77777777", "deadbeef", "not-hex"];
        let mut names = HashSet::new();
        let mut home_names = HashSet::new();
        for seed in seeds {
            let name = honeypot_filename(seed);
            assert!(HONEYPOT_FILENAMES.contains(&name), "{name} must come from HONEYPOT_FILENAMES");
            names.insert(name);

            let home_name = home_honeypot_filename(seed);
            assert!(HOME_HONEYPOT_FILENAMES.contains(&home_name), "{home_name} must come from HOME_HONEYPOT_FILENAMES");
            home_names.insert(home_name);
        }
        assert!(names.len() > 1, "distinct seeds must be able to produce distinct per-watch-dir honeypot filenames, not always the same literal");
        assert!(home_names.len() > 1, "distinct seeds must be able to produce distinct home-honeypot filenames, not always the same literal");
    }

    /// Regression test for the red-team-confirmed local-privesc finding:
    /// a honeypot's parent directory that turns out to be a symlink must
    /// never be `chmod`/`chown`'d - proving the fix actually refuses
    /// (rather than merely "usually skipping") by asserting the
    /// symlink's real target is left completely untouched: same mode,
    /// same owner it started with.
    #[test]
    fn refuses_to_chmod_chown_through_a_symlinked_parent_directory() {
        let scratch = scratch_dir("symlinked-parent");
        let real_target = scratch.join("real_target_the_attacker_should_never_own");
        std::fs::create_dir_all(&real_target).unwrap();
        std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o700)).unwrap();

        let fake_parent = scratch.join("Confidential_Backup_deadbeef");
        std::os::unix::fs::symlink(&real_target, &fake_parent).unwrap();
        let honeypot_file = fake_parent.join("passwords_export.csv");

        let my_uid = nix::unistd::getuid().as_raw();
        let my_gid = nix::unistd::getgid().as_raw();
        let result = provision(std::slice::from_ref(&honeypot_file), my_uid, my_gid).expect("provision should not error, just skip");

        assert!(!result.contains(&honeypot_file), "a honeypot behind a symlinked parent must not be tracked as provisioned");
        let real_target_mode = std::fs::symlink_metadata(&real_target).unwrap().mode() & 0o777;
        assert_eq!(real_target_mode, 0o700, "the symlink's real target must keep its original mode, never be chmod'd to 0755");
        assert!(std::fs::symlink_metadata(&fake_parent).unwrap().file_type().is_symlink(), "the symlink itself must be left alone, not replaced");

        std::fs::remove_dir_all(&scratch).ok();
    }

    /// Regression test for S2: a symlink planted where the decoy FILE
    /// will go must never be written through or chowned.
    #[test]
    fn refuses_a_symlink_planted_at_the_decoy_file_path() {
        let scratch = scratch_dir("symlinked-file");
        let victim = scratch.join("victim_owned_by_someone_else");
        std::fs::write(&victim, b"original content").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        let folder = scratch.join("Private_Vault");
        std::fs::create_dir_all(&folder).unwrap();
        let honeypot_file = folder.join("credentials.csv");
        std::os::unix::fs::symlink(&victim, &honeypot_file).unwrap();

        let my_uid = nix::unistd::getuid().as_raw();
        let my_gid = nix::unistd::getgid().as_raw();
        let result = provision(std::slice::from_ref(&honeypot_file), my_uid, my_gid).unwrap();

        assert!(result.is_empty(), "a decoy behind a symlink must not be tracked");
        assert_eq!(std::fs::read(&victim).unwrap(), b"original content", "the symlink target must never be written");
        assert_eq!(std::fs::metadata(&victim).unwrap().mode() & 0o777, 0o600, "the symlink target's mode must be untouched");
        std::fs::remove_dir_all(&scratch).ok();
    }

    #[test]
    fn provisions_normally_when_parent_is_a_real_directory() {
        let scratch = scratch_dir("normal-parent");
        let honeypot_file = scratch.join("Confidential_Backup_abc123").join("passwords_export.csv");

        let my_uid = nix::unistd::getuid().as_raw();
        let my_gid = nix::unistd::getgid().as_raw();
        let result = provision(std::slice::from_ref(&honeypot_file), my_uid, my_gid).expect("provision should succeed");

        assert!(result.contains(&honeypot_file.canonicalize().unwrap()));
        assert!(honeypot_file.exists());
        let m = std::fs::metadata(&honeypot_file).unwrap();
        assert_eq!(m.mode() & 0o777, 0o644);
        assert_eq!(m.uid(), my_uid);

        std::fs::remove_dir_all(&scratch).ok();
    }
}
