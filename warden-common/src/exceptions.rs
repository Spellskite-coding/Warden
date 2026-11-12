use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tracing::warn;

/// A single per-machine trust list, shared by every detection module:
/// one entry per binary a human has deliberately exempted, anchored on
/// *both* its path and a SHA-256 of its current on-disk content. Lives
/// next to `config.toml`, but is written only by `warden --add-exception`/
/// `--remove-exception` (a one-shot privileged CLI mode, meant to be
/// invoked via `pkexec` from the GUI) - never by the long-running daemon
/// itself, and never reachable through the GUI's normal control socket.
///
/// That split matters: the control socket is gated only on the
/// connecting *uid* (see `warden_core::control`), which is the right bar
/// for read-only queries and even restoring one already-quarantined
/// file, but "add a standing exemption" is a far more powerful bypass
/// primitive - malware already running as the desktop user (e.g. via a
/// browser exploit) could otherwise silently whitelist itself through
/// that same channel. Requiring a real `pkexec` authentication (the
/// actual root/admin password, not just "is this the right uid") for
/// every exception added is a deliberate, requested defense-in-depth
/// choice, not an oversight to simplify later.
pub const EXCEPTIONS_PATH: &str = "/etc/warden/exceptions.toml";

/// A `File` exception anchors on both its path and a SHA-256 of its
/// current content - the strong, recommended form, immune to an attacker
/// swapping the binary at that path for something malicious.
///
/// A `Directory` exception anchors on path prefix alone, with no
/// integrity check on what's underneath: exempting an entire tree of
/// files that legitimately change on their own (an app's install
/// directory that gets overwritten on every auto-update, so a single
/// file's hash would go stale immediately) is only possible by giving up
/// the hash guarantee for everything under it. It exists for that case
/// specifically - prefer a `File` exception whenever a single stable
/// binary is what actually needs exempting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Exception {
    File { path: String, sha256: String },
    Directory { path: String },
}

impl Exception {
    pub fn path(&self) -> &str {
        match self {
            Exception::File { path, .. } => path,
            Exception::Directory { path, .. } => path,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ExceptionsFile {
    #[serde(default)]
    exceptions: Vec<Exception>,
}

pub fn sha256_of_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    crate::safe_fs::sha256_hex(&mut f).with_context(|| format!("reading {}", path.display()))
}

fn load() -> Result<ExceptionsFile> {
    match fs::read_to_string(EXCEPTIONS_PATH) {
        Ok(data) => toml::from_str(&data).with_context(|| format!("parsing {EXCEPTIONS_PATH}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ExceptionsFile::default()),
        Err(e) => Err(e).with_context(|| format!("reading {EXCEPTIONS_PATH}")),
    }
}

/// Atomic replace (temp file + fsync + rename): a crash or full disk in
/// the middle of a plain `fs::write` used to be able to leave a truncated
/// file behind, which then failed to parse - and a file that fails to
/// parse means every `is_exempt` call returns false (fail-closed, but it
/// silently drops every exception the operator deliberately added).
/// World-readable (0644) on purpose: the GUI lists exceptions by reading
/// this file directly as the desktop user; it holds paths and hashes,
/// nothing secret, and only root can write it.
fn save(file: &ExceptionsFile) -> Result<()> {
    if let Some(parent) = Path::new(EXCEPTIONS_PATH).parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let data = toml::to_string_pretty(file).context("serializing exceptions")?;
    crate::safe_fs::write_atomic(Path::new(EXCEPTIONS_PATH), data.as_bytes(), 0o644).with_context(|| format!("writing {EXCEPTIONS_PATH}"))?;
    invalidate_cache();
    Ok(())
}

pub fn list() -> Result<Vec<Exception>> {
    Ok(load()?.exceptions)
}

/// Adds (or updates, if the same path was already exempted) an exception
/// for `path`. A directory gets a hash-less `Directory` exception; a file
/// is hashed fresh right now and gets a `File` exception - never trusts a
/// caller-supplied hash. Canonicalizes the path first so `../` tricks or
/// a relative path passed on the CLI can't produce an exception that
/// silently doesn't match what a detection module later resolves via
/// `/proc/<pid>/exe` (always an absolute, canonical path).
pub fn add(path: &Path) -> Result<Exception> {
    let canonical = path.canonicalize().with_context(|| format!("resolving {}", path.display()))?;
    let entry = if canonical.is_dir() {
        Exception::Directory { path: canonical.to_string_lossy().to_string() }
    } else {
        let sha256 = sha256_of_file(&canonical)?;
        Exception::File { path: canonical.to_string_lossy().to_string(), sha256 }
    };

    let mut file = load()?;
    file.exceptions.retain(|e| e.path() != entry.path());
    file.exceptions.push(entry.clone());
    save(&file)?;
    Ok(entry)
}

pub fn remove(path: &Path) -> Result<()> {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let path_str = canonical.to_string_lossy().to_string();
    let mut file = load()?;
    file.exceptions.retain(|e| e.path() != path_str);
    save(&file)
}

/// Identity of a file's current content, cheap to obtain with one `fstat`:
/// if any of these changed, the content may have changed and the cached
/// hash is no longer trustworthy. `ctime` is the important one - it is
/// updated by the kernel on every write, truncate, chmod or rename and
/// can't be set back by userspace (unlike `mtime`, which `touch -d` can).
type ContentKey = (u64, u64, u64, i64, i64, i64, i64);

fn content_key(meta: &fs::Metadata) -> ContentKey {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino(), meta.size(), meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec())
}

/// Process-wide cache in front of `exceptions.toml` and of file hashes.
/// `is_exempt` used to re-read and re-parse the TOML file AND re-hash the
/// whole candidate file with SHA-256 on every single call - for a large
/// binary on a hot path that is real CPU and I/O, and it scaled with the
/// event rate an attacker controls. The list is reloaded only when the
/// file's own content key changes; a file hash is reused only while the
/// candidate's content key (inode, size, mtime, ctime) is unchanged.
struct Cache {
    list_key: Option<ContentKey>,
    list: Vec<Exception>,
    hashes: std::collections::HashMap<std::path::PathBuf, (ContentKey, String)>,
}

const HASH_CACHE_MAX_ENTRIES: usize = 1024;

fn cache() -> &'static std::sync::Mutex<Cache> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Cache>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(Cache { list_key: None, list: Vec::new(), hashes: std::collections::HashMap::new() }))
}

fn invalidate_cache() {
    if let Ok(mut c) = cache().lock() {
        c.list_key = None;
        c.hashes.clear();
    }
}

fn current_list() -> Vec<Exception> {
    let key = fs::metadata(EXCEPTIONS_PATH).ok().map(|m| content_key(&m));
    let mut c = match cache().lock() {
        Ok(c) => c,
        Err(poisoned) => poisoned.into_inner(),
    };
    if key.is_some() && c.list_key == key {
        return c.list.clone();
    }
    match load() {
        Ok(f) => {
            c.list = f.exceptions;
            c.list_key = key;
        }
        Err(e) => {
            // Fail closed: an unreadable/unparseable list exempts nothing.
            warn!(error = %e, "could not load the exceptions list - treating it as empty");
            c.list.clear();
            c.list_key = None;
        }
    }
    c.list.clone()
}

/// SHA-256 of an already-opened file, served from the cache when its
/// content key is unchanged since it was last hashed.
fn cached_hash(cache_path: &Path, file: &mut fs::File) -> Option<String> {
    let key = content_key(&file.metadata().ok()?);
    if let Ok(c) = cache().lock() {
        if let Some((k, h)) = c.hashes.get(cache_path) {
            if *k == key {
                return Some(h.clone());
            }
        }
    }
    let hash = crate::safe_fs::sha256_hex(file).ok()?;
    if let Ok(mut c) = cache().lock() {
        if c.hashes.len() >= HASH_CACHE_MAX_ENTRIES {
            c.hashes.clear();
        }
        c.hashes.insert(cache_path.to_path_buf(), (key, hash.clone()));
    }
    Some(hash)
}

/// Core matcher. `open_content` opens the bytes that must match a `File`
/// exception's hash - the file at `path` for a plain path check, or the
/// executing image itself (`/proc/<pid>/exe`) for a process check.
fn matches_exception(path: &Path, open_content: impl Fn() -> std::io::Result<fs::File>) -> bool {
    let exceptions = current_list();
    if exceptions.is_empty() {
        return false;
    }
    let path_str = path.to_string_lossy();

    for entry in &exceptions {
        match entry {
            Exception::File { path: exempt_path, sha256 } => {
                if exempt_path.as_str() != path_str {
                    continue;
                }
                let Ok(mut f) = open_content() else { continue };
                match cached_hash(path, &mut f) {
                    Some(actual) if actual.eq_ignore_ascii_case(sha256) => return true,
                    Some(_) => warn!(path = %path.display(), "exempted path has an unexpected hash - not exempting it via this entry (binary changed since the exception was added, or this is spoofing)"),
                    None => {}
                }
            }
            Exception::Directory { path: dir_path } => {
                if path.starts_with(dir_path) {
                    return true;
                }
            }
        }
    }
    false
}

/// Whether `path` currently matches a configured exception. A `File`
/// exception requires the file's *current* content to hash to the
/// recorded digest (cached by content key, see `Cache`): replacing an
/// exempted binary invalidates its exception automatically. A
/// `Directory` exception matches by path prefix alone.
pub fn is_exempt(path: &Path) -> bool {
    matches_exception(path, || fs::File::open(path))
}

/// Same as `is_exempt`, for a running process. The path comes from
/// `readlink(/proc/<pid>/exe)`, but - unlike before - the hash is computed
/// over `/proc/<pid>/exe` *opened as a file*, which the kernel resolves to
/// the exact inode the process is executing. Hashing "whatever currently
/// sits at that path" let a process run one binary while a different,
/// exempted one occupied the path by the time it was checked.
pub fn is_exempt_pid(pid: i32) -> bool {
    let proc_exe = format!("/proc/{pid}/exe");
    let Ok(exe_path) = fs::read_link(&proc_exe) else { return false };
    matches_exception(&exe_path, || fs::File::open(&proc_exe))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_of_file_is_deterministic_and_content_sensitive() {
        let path = std::env::temp_dir().join(format!("warden-exceptions-test-{}.txt", std::process::id()));

        std::fs::write(&path, b"hello world").unwrap();
        let first = sha256_of_file(&path).unwrap();
        let second = sha256_of_file(&path).unwrap();
        assert_eq!(first, second, "hashing the same content twice should give the same digest");
        assert_eq!(first.len(), 64, "sha256 hex digest should be 64 characters");

        std::fs::write(&path, b"different content").unwrap();
        let third = sha256_of_file(&path).unwrap();
        assert_ne!(first, third, "changed content should change the digest");

        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn exception_variants_round_trip_through_toml() {
        let file = ExceptionsFile {
            exceptions: vec![
                Exception::File { path: "/usr/bin/cat".to_string(), sha256: "a".repeat(64) },
                Exception::Directory { path: "/opt/some-app".to_string() },
            ],
        };
        let serialized = toml::to_string_pretty(&file).expect("serializing exceptions with mixed variants");
        let parsed: ExceptionsFile = toml::from_str(&serialized).expect("parsing exceptions with mixed variants back");
        assert_eq!(parsed.exceptions, file.exceptions);
    }

    #[test]
    fn directory_exception_covers_paths_underneath_it_but_not_siblings() {
        let dir_entry = Exception::Directory { path: "/opt/some-app".to_string() };
        assert!(Path::new("/opt/some-app/bin/tool").starts_with(dir_entry.path()));
        assert!(Path::new("/opt/some-app").starts_with(dir_entry.path()));
        assert!(!Path::new("/opt/some-app-evil/tool").starts_with(dir_entry.path()));
    }
}
