use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Linux's `NAME_MAX`: the hard kernel limit on a single path component,
/// in bytes. `take` below must never build a `quarantine_name` longer
/// than this - see its doc comment.
const QUARANTINE_NAME_MAX_BYTES: usize = 255;

/// Upper bound on the total size of everything sitting in quarantine.
/// Only consulted on the cross-device *copy* path (a same-filesystem
/// `rename` costs no extra space at all): without it, anything able to
/// make a module detect many large files on a filesystem other than
/// `/var/lib/warden`'s (`/tmp` is a tmpfs on most desktops) could fill
/// `/var` - and with it the system's logs, package database and
/// everything else that shares that filesystem - one quarantined copy at
/// a time. Past the cap the file is neutralized in place instead (see
/// `take`), never left untouched.
const QUARANTINE_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

use anyhow::{bail, Context, Result};
use nix::fcntl::{Flock, FlockArg, OFlag};
use nix::sys::stat::Mode;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use crate::safe_fs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub quarantined_at_unix: u64,
    pub module: String,
    pub pid: i32,
    pub reason: String,
    pub original_path: String,
    /// The file's name inside the quarantine directory, and its stable
    /// identifier: `{timestamp}_{module}_{pid}_{fingerprint}_{sanitized
    /// original path}`, unique by construction (see `take`) - a GUI
    /// restore action references an entry by this, not by
    /// `original_path` (which isn't unique across repeated detections of
    /// the same file over time).
    pub quarantine_name: String,
    /// Permission bits (mode & 0o7777 - includes setuid/setgid/sticky) and
    /// ownership captured at the moment of quarantine, so `restore` can
    /// put them back explicitly rather than assuming the move preserved
    /// them (the cross-device copy path never does).
    #[serde(default)]
    pub original_mode: u32,
    #[serde(default)]
    pub original_uid: u32,
    #[serde(default)]
    pub original_gid: u32,
    /// SHA-256 of the quarantined content, computed while it was being
    /// moved/copied - evidence for an analyst (a hash to look up or pivot
    /// on) and an integrity reference for the quarantined copy itself.
    /// Empty for entries written before this field existed.
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size_bytes: u64,
}

/// Moves files a detection module flagged as malicious out of harm's way and
/// keeps an append-only JSONL manifest so the user (or the GUI) can
/// review/restore them later. Shared across every detection module so
/// quarantined evidence always lands in one place.
#[derive(Clone)]
pub struct Quarantine {
    dir: PathBuf,
}

/// What `take` did with the content it copied, when it had to copy.
enum CopyOutcome {
    Copied { sha256: String, size: u64 },
    OverQuota,
}

impl Quarantine {
    /// Creates (or reuses) the quarantine directory and enforces `0700`
    /// on it explicitly - never trusts the umask, and re-applies the mode
    /// even if the directory already existed. It holds raw malware samples
    /// and ransomware-affected user documents alongside a manifest naming
    /// exactly what was flagged and why.
    pub fn new(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating quarantine dir {}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).with_context(|| format!("setting permissions on {}", dir.display()))?;
        Ok(Self { dir: dir.to_path_buf() })
    }

    fn used_bytes(&self) -> u64 {
        fs::read_dir(&self.dir).into_iter().flatten().flatten().filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum()
    }

    /// Copies an already-opened source into a brand new `dest`, hashing
    /// as it goes. `dest` is created `O_EXCL|O_NOFOLLOW` with mode `0600`
    /// and never inherits the source's mode: copying a setuid source's
    /// mode bits would hit `RestrictSUIDSGID=true` in the systemd unit
    /// (a seccomp-level refusal to set either bit), which used to make
    /// quarantining a live setuid backdoor fail on every single attempt.
    /// The real original mode is still recorded in the manifest.
    fn copy_open_file_to(&self, mut source: &File, dest: &Path) -> std::io::Result<CopyOutcome> {
        let size = source.metadata()?.len();
        if self.used_bytes().saturating_add(size) > QUARANTINE_MAX_TOTAL_BYTES {
            return Ok(CopyOutcome::OverQuota);
        }
        source.seek(SeekFrom::Start(0))?;
        let mut destination = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(dest)?;

        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut copied = 0u64;
        loop {
            let n = std::io::Read::read(&mut source, &mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            destination.write_all(&buf[..n])?;
            copied += n as u64;
        }
        destination.sync_all()?;
        Ok(CopyOutcome::Copied { sha256: hasher.finalize().iter().map(|b| format!("{b:02x}")).collect(), size: copied })
    }

    fn build_quarantine_name(stamp: u64, module: &str, pid: i32, original: &Path) -> String {
        let sanitized = original.to_string_lossy().replace('/', "_");
        // The flattened original path can be up to PATH_MAX (4096 bytes),
        // while a single path component is capped at NAME_MAX (255): an
        // unbounded name used to make both `rename` and the copy fallback
        // fail with ENAMETOOLONG - a 100% reliable Enforce-mode bypass for
        // file-only modules. The readable tail is truncated to fit; the
        // fingerprint (SHA-256 of the full, untruncated path) is what
        // keeps two overlong paths sharing a prefix from colliding.
        let fingerprint = &safe_fs::sha256_hex_of(safe_fs::path_bytes(original))[..16];
        let prefix = format!("{stamp}_{module}_{pid}_{fingerprint}_");
        let budget = QUARANTINE_NAME_MAX_BYTES.saturating_sub(prefix.len());
        let mut cut = budget.min(sanitized.len());
        while cut > 0 && !sanitized.is_char_boundary(cut) {
            cut -= 1;
        }
        let name = format!("{prefix}{}", &sanitized[..cut]);
        debug_assert!(name.len() <= QUARANTINE_NAME_MAX_BYTES);
        name
    }

    /// Moves `original` into quarantine and records it in the manifest.
    /// Returns `Ok(None)` if the file was already gone by the time we got to
    /// it (e.g. the process deleted it itself).
    ///
    /// A symlink is never followed: it is removed itself instead. Anything
    /// other than a regular file (a FIFO, device, socket or directory) is
    /// refused - opening a FIFO used to block the calling module forever.
    ///
    /// Same-filesystem: `rename(2)` (never follows symlinks, atomic).
    /// Cross-device (always the case under the unit's `ProtectSystem=strict`,
    /// where every `ReadWritePaths=` entry is its own bind mount): the
    /// content is read through ONE descriptor opened `O_NOFOLLOW`, and the
    /// original is only unlinked afterwards if the path still names that
    /// exact inode - a review found the old path-based `File::open` would
    /// follow a symlink swapped in after the initial check, making root
    /// copy an arbitrary file of the attacker's choosing into quarantine.
    ///
    /// Past `QUARANTINE_MAX_TOTAL_BYTES`, the file is neutralized in place
    /// (`fchmod 000` on the same descriptor - no longer readable, writable
    /// or executable by its owner) and an error explains why it was not
    /// moved, so the detection is still reported as not fully remediated.
    pub fn take(&self, original: &Path, module: &str, pid: i32, reason: &str) -> Result<Option<PathBuf>> {
        let Ok(meta) = fs::symlink_metadata(original) else {
            return Ok(None);
        };
        if meta.file_type().is_symlink() {
            warn!(path = %original.display(), pid, "path to quarantine is a symlink, refusing to follow it; removing the symlink itself instead");
            let _ = fs::remove_file(original);
            return Ok(None);
        }
        if !meta.is_file() {
            bail!("refusing to quarantine {}: not a regular file", original.display());
        }

        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let quarantine_name = Self::build_quarantine_name(stamp, module, pid, original);
        let dest = self.dir.join(&quarantine_name);

        let (original_mode, original_uid, original_gid, sha256, size_bytes) = match fs::rename(original, &dest) {
            Ok(()) => {
                // `rename` moved whatever inode the path named at that
                // instant; describe what actually landed in quarantine
                // (root-only directory, nothing can swap it any more).
                let moved = safe_fs::open_regular_nofollow(&dest).with_context(|| format!("opening quarantined copy {}", dest.display()))?;
                let m = moved.metadata()?;
                let mut reader = &moved;
                let sha = safe_fs::sha256_hex(&mut reader).unwrap_or_default();
                // Drop any setuid/setgid bit on the inert copy: it was
                // moved, not copied, so it would otherwise keep them.
                if m.mode() & 0o6000 != 0 {
                    let _ = nix::sys::stat::fchmod(moved.as_fd(), Mode::from_bits_truncate(0o600));
                }
                (m.mode() & 0o7777, m.uid(), m.gid(), sha, m.len())
            }
            Err(_) => {
                let source = match safe_fs::open_regular_nofollow(original) {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e).with_context(|| format!("opening {} for quarantine without following symlinks", original.display())),
                };
                let src_meta = source.metadata()?;
                match self.copy_open_file_to(&source, &dest).with_context(|| format!("copying {} to quarantine", original.display()))? {
                    CopyOutcome::OverQuota => {
                        let _ = nix::sys::stat::fchmod(source.as_fd(), Mode::empty());
                        bail!(
                            "quarantine is over its {} GiB cap: {} was neutralized in place (mode 000) instead of being moved",
                            QUARANTINE_MAX_TOTAL_BYTES >> 30,
                            original.display()
                        );
                    }
                    CopyOutcome::Copied { sha256, size } => {
                        // Only unlink the original if the path STILL names
                        // the inode we just copied - otherwise something
                        // replaced it in the meantime and deleting it would
                        // destroy a file we never inspected.
                        match fs::symlink_metadata(original) {
                            Ok(now) if !now.file_type().is_symlink() && now.dev() == src_meta.dev() && now.ino() == src_meta.ino() => {
                                let _ = fs::remove_file(original);
                            }
                            Ok(_) => warn!(path = %original.display(), "path was replaced after being copied to quarantine; leaving the new file in place"),
                            Err(_) => {}
                        }
                        (src_meta.mode() & 0o7777, src_meta.uid(), src_meta.gid(), sha256, size)
                    }
                }
            }
        };

        info!(original = %original.display(), quarantined_as = %dest.display(), module, pid, sha256 = %sha256, "file quarantined");

        if let Err(e) = self.append_manifest(&ManifestEntry {
            quarantined_at_unix: stamp,
            module: module.to_string(),
            pid,
            reason: reason.to_string(),
            original_path: original.display().to_string(),
            quarantine_name: quarantine_name.clone(),
            original_mode,
            original_uid,
            original_gid,
            sha256,
            size_bytes,
        }) {
            error!(error = %e, "failed to write quarantine manifest entry");
        }

        Ok(Some(dest))
    }

    fn manifest_path(&self) -> PathBuf {
        self.dir.join("manifest.jsonl")
    }

    fn lock_path(&self) -> PathBuf {
        self.dir.join("manifest.lock")
    }

    /// Exclusive `flock(2)` shared by every process touching this
    /// quarantine directory (`warden`, `warden-exec`, `warden-network`,
    /// one-shot pkexec actions). Held for `restore()`'s entire
    /// read-modify-write and around every append, so a concurrent `take()`
    /// can never be silently dropped by a restore's stale-snapshot rewrite.
    fn lock_manifest(&self) -> Result<Flock<fs::File>> {
        let path = self.lock_path();
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        Flock::lock(f, FlockArg::LockExclusive).map_err(|(_, e)| anyhow::anyhow!("flock on {}: {e}", path.display()))
    }

    fn append_manifest(&self, entry: &ManifestEntry) -> Result<()> {
        let _lock = self.lock_manifest()?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.manifest_path())
            .with_context(|| format!("opening {}", self.manifest_path().display()))?;
        // `.mode()` only applies on creation; a manifest from an older
        // install keeps its looser mode unless re-asserted on the handle.
        f.set_permissions(fs::Permissions::from_mode(0o600)).with_context(|| format!("hardening permissions on {}", self.manifest_path().display()))?;
        // One `write_all` of the complete line: a single write(2) to an
        // O_APPEND fd is atomic with respect to other writers, a pair is not.
        let mut line = serde_json::to_string(entry)?;
        line.push('\n');
        f.write_all(line.as_bytes())?;
        Ok(())
    }

    /// Every file currently sitting in quarantine, for the GUI to list.
    /// Malformed lines are skipped rather than failing the whole read.
    pub fn list(&self) -> Result<Vec<ManifestEntry>> {
        let data = match fs::read_to_string(self.manifest_path()) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", self.manifest_path().display())),
        };

        let mut entries = Vec::new();
        for line in data.lines() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<ManifestEntry>(line) {
                Ok(e) => entries.push(e),
                Err(e) => warn!(error = %e, "skipping malformed quarantine manifest line"),
            }
        }
        Ok(entries)
    }

    /// Moves a quarantined file back to its original location and removes
    /// it from the manifest - the GUI's "restore" action for a false
    /// positive. Runs as root (via pkexec), into a directory that very
    /// often belongs to an unprivileged user, so every step is descriptor-
    /// based and never follows a symlink:
    ///
    /// 1. The destination directory is opened by walking its path one
    ///    component at a time with `O_NOFOLLOW` (missing components are
    ///    created relative to their verified parent). A symlink planted
    ///    anywhere along the original path makes the restore fail instead
    ///    of redirecting it - a review found the old `File::open(parent)`
    ///    followed such a link, letting a user-owned process steer a
    ///    root-run restore into `/etc/profile.d` or similar.
    /// 2. Original owner and mode are applied with `fchown`/`fchmod` to the
    ///    quarantined file *while it is still inside the root-only
    ///    quarantine directory*. The old code applied them by path AFTER
    ///    the move, into the user's directory: swapping the restored file
    ///    for a symlink in that window made root `chown` an arbitrary file
    ///    (e.g. `/etc/shadow`) to the user.
    /// 3. `renameat2(..., RENAME_NOREPLACE)` between the two directory fds:
    ///    atomic, and a pre-existing file - including a dangling symlink -
    ///    makes it fail with `EEXIST` instead of being overwritten.
    /// 4. Cross-device fallback: the content is copied into a file created
    ///    `O_CREAT|O_EXCL|O_NOFOLLOW` relative to the verified directory fd
    ///    (the old `fs::copy` followed a dangling symlink at the
    ///    destination and wrote the quarantined content through it as root).
    pub fn restore(&self, quarantine_name: &str) -> Result<PathBuf> {
        let _lock = self.lock_manifest()?;
        let entries = self.list()?;
        let Some(entry) = entries.iter().find(|e| e.quarantine_name == quarantine_name) else {
            bail!("no quarantined file with id {quarantine_name:?}");
        };
        if entry.quarantine_name.contains('/') || entry.quarantine_name.starts_with('.') {
            bail!("refusing a malformed quarantine id {:?}", entry.quarantine_name);
        }

        let dest = PathBuf::from(&entry.original_path);
        let dest_parent = dest.parent().context("restore destination has no parent directory")?;
        let dest_name = dest.file_name().context("restore destination has no file name")?;

        let source_dir = safe_fs::open_dir_nofollow(&self.dir, None).with_context(|| format!("opening quarantine dir {}", self.dir.display()))?;
        let dest_dir = safe_fs::open_dir_nofollow(dest_parent, Some(0o755)).with_context(|| {
            format!("opening {} without following symlinks (the original location may have been replaced by a symlink - refusing to restore through it)", dest_parent.display())
        })?;

        let source_fd = nix::fcntl::openat(source_dir.as_fd(), entry.quarantine_name.as_str(), OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::empty())
            .with_context(|| format!("opening quarantined file {}", entry.quarantine_name))?;
        let source = File::from(source_fd);
        if !source.metadata()?.is_file() {
            bail!("quarantined entry {} is not a regular file", entry.quarantine_name);
        }

        let uid = Some(nix::unistd::Uid::from_raw(entry.original_uid));
        let gid = Some(nix::unistd::Gid::from_raw(entry.original_gid));
        let mode = Mode::from_bits_truncate(entry.original_mode & 0o7777);

        match nix::fcntl::renameat2(source_dir.as_fd(), entry.quarantine_name.as_str(), dest_dir.as_fd(), dest_name, nix::fcntl::RenameFlags::RENAME_NOREPLACE) {
            Ok(()) => {
                // Same inode, now at its original name. Ownership first:
                // chown(2) clears setuid/setgid, so the mode must come after.
                // Applied through the descriptor opened in the root-only
                // directory before the move - never by path.
                nix::unistd::fchown(source.as_fd(), uid, gid).with_context(|| format!("restoring ownership on {}", dest.display()))?;
                nix::sys::stat::fchmod(source.as_fd(), mode).with_context(|| format!("restoring permissions on {}", dest.display()))?;
            }
            Err(nix::errno::Errno::EEXIST) => bail!("cannot restore: {} already exists", dest.display()),
            Err(nix::errno::Errno::EXDEV) => {
                let out_fd = nix::fcntl::openat(
                    dest_dir.as_fd(),
                    dest_name,
                    OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::from_bits_truncate(0o600),
                )
                .map_err(|e| if e == nix::errno::Errno::EEXIST { anyhow::anyhow!("cannot restore: {} already exists", dest.display()) } else { anyhow::anyhow!("creating {}: {e}", dest.display()) })?;
                let mut out = File::from(out_fd);
                let mut src = &source;
                std::io::copy(&mut src, &mut out).with_context(|| format!("copying quarantined content back to {}", dest.display()))?;
                nix::unistd::fchown(out.as_fd(), uid, gid).with_context(|| format!("restoring ownership on {}", dest.display()))?;
                nix::sys::stat::fchmod(out.as_fd(), mode).with_context(|| format!("restoring permissions on {}", dest.display()))?;
                out.sync_all().ok();
                let _ = nix::unistd::unlinkat(source_dir.as_fd(), entry.quarantine_name.as_str(), nix::unistd::UnlinkatFlags::NoRemoveDir);
            }
            Err(e) => return Err(e).with_context(|| format!("restoring {} to {}", entry.quarantine_name, dest.display())),
        }

        let remaining: Vec<&ManifestEntry> = entries.iter().filter(|e| e.quarantine_name != quarantine_name).collect();
        self.rewrite_manifest(&remaining)?;

        info!(
            quarantine_name,
            restored_to = %dest.display(),
            mode = format!("{:o}", entry.original_mode),
            uid = entry.original_uid,
            gid = entry.original_gid,
            "file restored from quarantine"
        );
        Ok(dest)
    }

    /// Atomic rewrite (temp file + fsync + rename) of the whole manifest -
    /// `restore` is a rare, deliberate action, so "write the new state,
    /// then swap it in" is worth its simplicity and never leaves a torn
    /// manifest behind.
    fn rewrite_manifest(&self, entries: &[&ManifestEntry]) -> Result<()> {
        let mut data = String::new();
        for entry in entries {
            data.push_str(&serde_json::to_string(entry)?);
            data.push('\n');
        }
        safe_fs::write_atomic(&self.manifest_path(), data.as_bytes(), 0o600).with_context(|| format!("replacing {}", self.manifest_path().display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("warden-quarantine-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn my_ids() -> (u32, u32) {
        (nix::unistd::getuid().as_raw(), nix::unistd::getgid().as_raw())
    }

    #[test]
    fn take_then_list_then_restore_round_trips() {
        let qdir = temp_dir("roundtrip");
        let quarantine = Quarantine::new(&qdir).unwrap();

        let src_dir = temp_dir("roundtrip-src");
        fs::create_dir_all(&src_dir).unwrap();
        let original = src_dir.join("payload.sh");
        fs::write(&original, b"echo hi").unwrap();
        fs::set_permissions(&original, fs::Permissions::from_mode(0o750)).unwrap();

        let dest = quarantine.take(&original, "yara", -1, "matched a rule").unwrap().unwrap();
        assert!(dest.exists());
        assert!(!original.exists());

        let listed = quarantine.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].original_path, original.display().to_string());
        assert_eq!(listed[0].sha256, safe_fs::sha256_hex_of(b"echo hi"), "the manifest must record the content hash");
        assert_eq!(listed[0].size_bytes, 7);

        let restored = quarantine.restore(&listed[0].quarantine_name).unwrap();
        assert_eq!(restored, original);
        assert_eq!(fs::read(&original).unwrap(), b"echo hi");
        assert_eq!(fs::metadata(&original).unwrap().mode() & 0o7777, 0o750, "the original mode must come back");
        assert!(!dest.exists());
        assert!(quarantine.list().unwrap().is_empty());

        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }

    /// The copy path must never carry the source's setuid/setgid bits onto
    /// the quarantined copy (blocked by `RestrictSUIDSGID=true`, and an
    /// inert copy has no business keeping them anyway).
    #[test]
    fn copied_quarantine_file_never_keeps_setuid() {
        let qdir = temp_dir("no-setuid-copy");
        let quarantine = Quarantine::new(&qdir).unwrap();
        let src_dir = temp_dir("no-setuid-copy-src");
        fs::create_dir_all(&src_dir).unwrap();
        let src = src_dir.join("setuid_source");
        fs::write(&src, b"fake elf content").unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o6755)).unwrap();

        let dest = qdir.join("copy");
        let source = safe_fs::open_regular_nofollow(&src).unwrap();
        assert!(matches!(quarantine.copy_open_file_to(&source, &dest).unwrap(), CopyOutcome::Copied { .. }));

        assert_eq!(fs::read(&dest).unwrap(), b"fake elf content");
        assert_eq!(fs::symlink_metadata(&dest).unwrap().mode() & 0o7000, 0, "the quarantined copy must never carry setuid/setgid/sticky bits");

        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }

    /// Same guarantee on the same-filesystem `rename` path, which moves
    /// the inode itself and would otherwise keep its bits.
    #[test]
    fn renamed_quarantine_file_has_setuid_stripped_but_original_mode_recorded() {
        let qdir = temp_dir("rename-setuid");
        let quarantine = Quarantine::new(&qdir).unwrap();
        let src_dir = temp_dir("rename-setuid-src");
        fs::create_dir_all(&src_dir).unwrap();
        let src = src_dir.join("backdoor");
        fs::write(&src, b"x").unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o4755)).unwrap();

        let dest = quarantine.take(&src, "privesc", -1, "test").unwrap().unwrap();
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o7000, 0);
        assert_eq!(quarantine.list().unwrap()[0].original_mode, 0o4755);

        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }

    #[test]
    fn concurrent_appends_do_not_lose_or_corrupt_entries() {
        let qdir = temp_dir("concurrent-append");
        let quarantine = std::sync::Arc::new(Quarantine::new(&qdir).unwrap());

        let handles: Vec<_> = (0..8)
            .map(|i| {
                let q = quarantine.clone();
                std::thread::spawn(move || {
                    for j in 0..20 {
                        q.append_manifest(&ManifestEntry {
                            quarantined_at_unix: 0,
                            module: "test".to_string(),
                            pid: i,
                            reason: "concurrency test".to_string(),
                            original_path: format!("/tmp/f-{i}-{j}"),
                            quarantine_name: format!("entry-{i}-{j}"),
                            original_mode: 0,
                            original_uid: 0,
                            original_gid: 0,
                            sha256: String::new(),
                            size_bytes: 0,
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(quarantine.list().unwrap().len(), 8 * 20, "every concurrently appended entry must survive intact and parseable");
        fs::remove_dir_all(&qdir).ok();
    }

    #[test]
    fn concurrent_take_during_restore_does_not_lose_the_new_entry() {
        let qdir = temp_dir("concurrent-restore-take");
        let quarantine = std::sync::Arc::new(Quarantine::new(&qdir).unwrap());

        let src_dir = temp_dir("concurrent-restore-take-src");
        fs::create_dir_all(&src_dir).unwrap();
        let first = src_dir.join("first.sh");
        fs::write(&first, b"echo hi").unwrap();
        quarantine.take(&first, "yara", -1, "first").unwrap().unwrap();
        let first_id = quarantine.list().unwrap()[0].quarantine_name.clone();

        let restore_handle = {
            let q = quarantine.clone();
            std::thread::spawn(move || q.restore(&first_id))
        };
        let take_handle = {
            let q = quarantine.clone();
            let second = src_dir.join("second.sh");
            std::thread::spawn(move || {
                fs::write(&second, b"echo bye").unwrap();
                q.take(&second, "yara", -1, "second")
            })
        };

        restore_handle.join().unwrap().unwrap();
        take_handle.join().unwrap().unwrap();

        let remaining = quarantine.list().unwrap();
        assert_eq!(remaining.len(), 1, "the concurrently-quarantined second file must still be recorded");
        assert!(remaining[0].original_path.ends_with("second.sh"));

        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }

    #[test]
    fn take_succeeds_on_an_overlong_original_path() {
        let qdir = temp_dir("overlong-name");
        let quarantine = Quarantine::new(&qdir).unwrap();

        let src_dir = temp_dir("overlong-name-src");
        let long_name = "a".repeat(200);
        let nested = src_dir.join(&long_name).join(&long_name).join("payload.sh");
        fs::create_dir_all(nested.parent().unwrap()).unwrap();
        fs::write(&nested, b"echo hi").unwrap();

        let dest = quarantine.take(&nested, "yara", -1, "matched a rule").unwrap().unwrap();
        assert!(dest.exists());
        assert!(!nested.exists());
        assert!(dest.file_name().unwrap().len() <= QUARANTINE_NAME_MAX_BYTES);

        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }

    #[test]
    fn truncated_overlong_names_still_stay_unique() {
        let qdir = temp_dir("overlong-name-unique");
        let quarantine = Quarantine::new(&qdir).unwrap();

        let src_dir = temp_dir("overlong-name-unique-src");
        let shared_prefix = "b".repeat(200);
        let dir_a = src_dir.join(format!("{shared_prefix}-first"));
        let dir_b = src_dir.join(format!("{shared_prefix}-second"));
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let file_a = dir_a.join("payload.sh");
        let file_b = dir_b.join("payload.sh");
        fs::write(&file_a, b"echo a").unwrap();
        fs::write(&file_b, b"echo b").unwrap();

        let dest_a = quarantine.take(&file_a, "yara", -1, "a").unwrap().unwrap();
        let dest_b = quarantine.take(&file_b, "yara", -1, "b").unwrap().unwrap();
        assert_ne!(dest_a, dest_b);

        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }

    #[test]
    fn restore_refuses_to_overwrite_existing_file() {
        let qdir = temp_dir("no-overwrite");
        let quarantine = Quarantine::new(&qdir).unwrap();

        let src_dir = temp_dir("no-overwrite-src");
        fs::create_dir_all(&src_dir).unwrap();
        let original = src_dir.join("payload.sh");
        fs::write(&original, b"echo hi").unwrap();

        let dest = quarantine.take(&original, "yara", -1, "matched a rule").unwrap().unwrap();
        let listed = quarantine.list().unwrap();
        fs::write(&original, b"a legitimate new file").unwrap();

        assert!(quarantine.restore(&listed[0].quarantine_name).is_err());
        assert!(dest.exists(), "quarantined copy should be untouched after a refused restore");

        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }

    /// Regression test for S1: a dangling symlink planted at the original
    /// path must make the restore fail (`EEXIST`) - the old cross-device
    /// `fs::copy` wrote straight through it as root.
    #[test]
    fn restore_refuses_a_dangling_symlink_at_the_destination() {
        let qdir = temp_dir("dangling-dest");
        let quarantine = Quarantine::new(&qdir).unwrap();
        let src_dir = temp_dir("dangling-dest-src");
        fs::create_dir_all(&src_dir).unwrap();
        let original = src_dir.join("payload.sh");
        fs::write(&original, b"malicious").unwrap();
        quarantine.take(&original, "yara", -1, "t").unwrap().unwrap();
        let id = quarantine.list().unwrap()[0].quarantine_name.clone();

        let victim = src_dir.join("victim_that_must_not_be_created");
        std::os::unix::fs::symlink(&victim, &original).unwrap();

        assert!(quarantine.restore(&id).is_err());
        assert!(!victim.exists(), "nothing may be written through the planted symlink");
        assert_eq!(quarantine.list().unwrap().len(), 1, "the entry must stay in quarantine");

        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }

    /// Regression test for S1: the original parent directory replaced by a
    /// symlink pointing somewhere else must make the restore fail instead
    /// of landing the file (with its original owner/mode) in that other
    /// directory.
    #[test]
    fn restore_refuses_when_the_original_parent_became_a_symlink() {
        let qdir = temp_dir("symlinked-parent");
        let quarantine = Quarantine::new(&qdir).unwrap();
        let base = temp_dir("symlinked-parent-src");
        let parent = base.join("autostart");
        fs::create_dir_all(&parent).unwrap();
        let original = parent.join("evil.desktop");
        fs::write(&original, b"[Desktop Entry]").unwrap();
        quarantine.take(&original, "persistence", -1, "t").unwrap().unwrap();
        let id = quarantine.list().unwrap()[0].quarantine_name.clone();

        let elsewhere = base.join("sensitive_system_dir");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::remove_dir(&parent).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &parent).unwrap();

        assert!(quarantine.restore(&id).is_err());
        assert!(!elsewhere.join("evil.desktop").exists(), "the restore must not be redirected through the symlink");

        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&base).ok();
    }

    /// Regression test for S13: a FIFO at the path to quarantine must be
    /// refused promptly, not block the calling module forever.
    #[test]
    fn take_refuses_a_fifo_without_blocking() {
        let qdir = temp_dir("fifo");
        let quarantine = Quarantine::new(&qdir).unwrap();
        let src_dir = temp_dir("fifo-src");
        fs::create_dir_all(&src_dir).unwrap();
        let fifo = src_dir.join("pipe");
        nix::unistd::mkfifo(&fifo, Mode::from_bits_truncate(0o600)).unwrap();
        assert!(quarantine.take(&fifo, "yara", -1, "t").is_err());
        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }

    #[test]
    fn restore_reapplies_original_owner() {
        let qdir = temp_dir("owner");
        let quarantine = Quarantine::new(&qdir).unwrap();
        let src_dir = temp_dir("owner-src");
        fs::create_dir_all(&src_dir).unwrap();
        let original = src_dir.join("f");
        fs::write(&original, b"x").unwrap();
        quarantine.take(&original, "yara", -1, "t").unwrap().unwrap();
        let id = quarantine.list().unwrap()[0].quarantine_name.clone();
        quarantine.restore(&id).unwrap();
        let m = fs::metadata(&original).unwrap();
        assert_eq!((m.uid(), m.gid()), my_ids());
        fs::remove_dir_all(&qdir).ok();
        fs::remove_dir_all(&src_dir).ok();
    }
}
