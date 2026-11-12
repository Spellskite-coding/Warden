//! Symlink-safe, descriptor-based filesystem primitives for code running as
//! root inside directories an unprivileged user can write to.
//!
//! Every function here exists because a review found the same bug class in
//! several modules: "check a path with `symlink_metadata`, then act on the
//! same path with a call that follows symlinks" (`fs::write`, `chmod`,
//! `chown`, `fs::copy`, `read_to_string`). Between the check and the act, a
//! process owning the containing directory can swap the final component (or
//! any intermediate directory) for a symlink, and the root daemon then
//! writes, chowns or reads an arbitrary file of the attacker's choosing.
//! The fix is always the same shape: open once, without following symlinks,
//! and then only ever operate on the resulting file descriptor.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path};

use nix::fcntl::{openat, OFlag};
use nix::sys::stat::{mkdirat, Mode};

fn io_err(e: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(e as i32)
}

/// Opens directory `path` by walking it one component at a time from `/`,
/// with `O_NOFOLLOW` on every step - so a symlink anywhere along the path
/// (not just in the final component, which is all a plain `O_NOFOLLOW`
/// open would catch) makes this fail with `ELOOP`/`ENOTDIR` instead of
/// being silently followed. `..` components are refused outright.
///
/// With `create_missing = Some(mode)`, a missing component is created with
/// `mkdirat` (relative to the already-opened, already-verified parent fd,
/// so there is no window where the new directory can be redirected).
pub fn open_dir_nofollow(path: &Path, create_missing: Option<u32>) -> io::Result<OwnedFd> {
    if !path.is_absolute() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not an absolute path", path.display())));
    }
    let dir_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut current: OwnedFd = File::open("/")?.into();
    for component in path.components() {
        let name: &OsStr = match component {
            Component::RootDir => continue,
            Component::CurDir => continue,
            Component::Normal(n) => n,
            Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} contains a '..' component", path.display())));
            }
        };
        let next = match openat(current.as_fd(), name, dir_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::ENOENT) if create_missing.is_some() => {
                let mode = Mode::from_bits_truncate(create_missing.unwrap_or(0o755));
                match mkdirat(current.as_fd(), name, mode) {
                    Ok(()) | Err(nix::errno::Errno::EEXIST) => {}
                    Err(e) => return Err(io_err(e)),
                }
                openat(current.as_fd(), name, dir_flags, Mode::empty()).map_err(io_err)?
            }
            Err(e) => return Err(io_err(e)),
        };
        current = next;
    }
    Ok(current)
}

/// Opens `path` read-only without following a final-component symlink and
/// without ever blocking on a FIFO (`O_NONBLOCK` makes a read-only FIFO
/// open return immediately), then insists via `fstat` on the *opened*
/// descriptor that it is a regular file. A FIFO, socket, device or
/// directory is refused with `InvalidInput`.
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a regular file", path.display())));
    }
    Ok(file)
}

/// Reads a regular file (see `open_regular_nofollow`), refusing anything
/// larger than `max_bytes` - checked both up front against `fstat` and
/// during the read itself, so a file that keeps growing while being read
/// can't sneak past the cap either.
pub fn read_regular_capped(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open_regular_nofollow(path)?;
    read_file_capped(file, max_bytes, path)
}

/// Same cap logic as `read_regular_capped`, for an already-opened file.
pub fn read_file_capped(file: File, max_bytes: u64, path_for_errors: &Path) -> io::Result<Vec<u8>> {
    let len = file.metadata()?.len();
    if len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is {len} bytes, over the {max_bytes}-byte cap", path_for_errors.display()),
        ));
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} grew past the {max_bytes}-byte cap while being read", path_for_errors.display())));
    }
    Ok(buf)
}

/// Atomically replaces `path` with `data` (temporary file in the same
/// directory, `fsync`, then `rename`), so a crash or a full disk mid-write
/// can never leave a truncated config/exceptions file behind - a truncated
/// exceptions file parses as "no exceptions", and a truncated config
/// refuses to start the daemon at all. The temporary file is created with
/// `O_EXCL|O_NOFOLLOW` and given `mode` before any data lands in it.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory"))?;
    let file_name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = parent.join(&tmp_name);

    let _ = std::fs::remove_file(&tmp_path);
    let result = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&tmp_path)?;
        nix::sys::stat::fchmod(f.as_fd(), Mode::from_bits_truncate(mode)).map_err(io_err)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp_path, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

/// Hex SHA-256 of everything readable from `reader`.
pub fn sha256_hex(reader: &mut impl Read) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Hex SHA-256 of a byte string - used for collision-proof identifiers.
pub fn sha256_hex_of(bytes: &[u8]) -> String {
    let mut slice = bytes;
    sha256_hex(&mut slice).unwrap_or_default()
}

/// `(st_dev, st_ino)` of an open file - the identity to compare when
/// checking that a path still names the exact inode a detection was made
/// against.
pub fn identity(file: &File) -> io::Result<(u64, u64)> {
    let m = file.metadata()?;
    Ok((m.dev(), m.ino()))
}

/// Where the inode behind `fd` lives *now*. The kernel keeps
/// `/proc/self/fd/N` up to date across renames, so this follows a file
/// that was renamed after the event naming it was delivered - the classic
/// "close, get detected, rename away before quarantine runs" evasion
/// (a rename generates no new `FAN_CLOSE_WRITE`, so the renamed file was
/// never looked at again and quarantine found nothing at the old path).
/// Falls back to `original` when the inode is unlinked or the current
/// name no longer refers to the same inode.
pub fn current_path_of_fd(fd: std::os::fd::BorrowedFd<'_>, original: &Path) -> std::path::PathBuf {
    use std::os::fd::AsRawFd;
    let Ok(now) = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())) else { return original.to_path_buf() };
    if now.as_os_str().as_bytes().ends_with(b" (deleted)") {
        return original.to_path_buf();
    }
    let Ok(fd_meta) = nix::sys::stat::fstat(fd) else { return original.to_path_buf() };
    match std::fs::symlink_metadata(&now) {
        Ok(m) if !m.file_type().is_symlink() && m.dev() == fd_meta.st_dev && m.ino() == fd_meta.st_ino => now,
        _ => original.to_path_buf(),
    }
}

/// Lossless byte view of a path, for hashing.
pub fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("warden-safefs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn open_dir_nofollow_refuses_a_symlinked_intermediate_component() {
        let d = scratch("dir-symlink");
        let real = d.join("real");
        std::fs::create_dir_all(real.join("inner")).unwrap();
        std::os::unix::fs::symlink(&real, d.join("link")).unwrap();
        assert!(open_dir_nofollow(&real.join("inner"), None).is_ok());
        assert!(open_dir_nofollow(&d.join("link").join("inner"), None).is_err(), "a symlink in the middle of the path must not be followed");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn open_dir_nofollow_creates_missing_components() {
        let d = scratch("dir-create");
        let target = d.join("a/b/c");
        assert!(open_dir_nofollow(&target, Some(0o700)).is_ok());
        assert!(target.is_dir());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn open_dir_nofollow_refuses_parent_dir_components() {
        assert!(open_dir_nofollow(Path::new("/tmp/../etc"), None).is_err());
    }

    #[test]
    fn open_regular_nofollow_refuses_symlinks_and_fifos_without_blocking() {
        let d = scratch("regular");
        let real = d.join("real.txt");
        std::fs::write(&real, b"hello").unwrap();
        std::os::unix::fs::symlink(&real, d.join("link.txt")).unwrap();
        nix::unistd::mkfifo(&d.join("fifo"), Mode::from_bits_truncate(0o600)).unwrap();

        assert!(open_regular_nofollow(&real).is_ok());
        assert!(open_regular_nofollow(&d.join("link.txt")).is_err(), "symlink must be refused");
        assert!(open_regular_nofollow(&d.join("fifo")).is_err(), "a FIFO must be refused - and this call must return, not block");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn read_regular_capped_enforces_the_cap() {
        let d = scratch("capped");
        let f = d.join("big");
        std::fs::write(&f, vec![b'a'; 2048]).unwrap();
        assert_eq!(read_regular_capped(&f, 4096).unwrap().len(), 2048);
        assert!(read_regular_capped(&f, 1024).is_err());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn current_path_of_fd_follows_a_rename() {
        let d = scratch("follow-rename");
        let a = d.join("dropped.sh");
        std::fs::write(&a, b"payload").unwrap();
        let f = File::open(&a).unwrap();
        let b = d.join("renamed_away.sh");
        std::fs::rename(&a, &b).unwrap();
        assert_eq!(current_path_of_fd(f.as_fd(), &a), b);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn write_atomic_replaces_content_and_sets_mode() {
        let d = scratch("atomic");
        let f = d.join("config.toml");
        std::fs::write(&f, b"old").unwrap();
        write_atomic(&f, b"new content", 0o600).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"new content");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1, "no temporary file left behind");
        std::fs::remove_dir_all(&d).ok();
    }
}
