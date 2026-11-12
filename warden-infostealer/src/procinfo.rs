//! Small `/proc` helpers for attributing a credential-store open.

use std::path::{Path, PathBuf};

pub fn exe_of(pid: i32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// Fields after the `(comm)` of `/proc/<pid>/stat`: state, ppid, pgrp,
/// session, ... Parsed from the last `)`, since comm may contain spaces
/// or parentheses.
fn stat_fields(pid: i32) -> Option<Vec<String>> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    Some(stat.rsplit_once(')')?.1.split_whitespace().map(str::to_string).collect())
}

pub fn pgid_of(pid: i32) -> Option<i32> {
    stat_fields(pid)?.get(2)?.parse().ok()
}




pub fn cmdline_of(pid: i32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|raw| raw.split(|&b| b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect())
        .unwrap_or_default()
}

/// For an interpreter process (`python3 stealer.py`), the script file it
/// runs: the first non-option argument that names an existing regular
/// file, resolved against the process's cwd if relative. `None` for inline
/// code (`python3 -c ...`, `bash -c ...`).
pub fn script_of(pid: i32) -> Option<PathBuf> {
    let args = cmdline_of(pid);
    for arg in args.iter().skip(1) {
        if arg == "-c" || arg == "-e" || arg == "-m" {
            return None;
        }
        if arg.starts_with('-') {
            continue;
        }
        let p = Path::new(arg);
        let full = if p.is_absolute() { p.to_path_buf() } else { std::fs::read_link(format!("/proc/{pid}/cwd")).ok()?.join(p) };
        return std::fs::symlink_metadata(&full).ok().filter(|m| m.is_file()).map(|_| full);
    }
    None
}

pub use warden_common::process::is_user_writable_location;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_attributes_are_readable() {
        let me = std::process::id() as i32;
        assert!(exe_of(me).is_some());
        assert!(pgid_of(me).is_some());
        assert!(!cmdline_of(me).is_empty());
    }

    #[test]
    fn script_of_finds_the_script_argument() {
        let dir = std::env::temp_dir().join(format!("warden-procinfo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("s.sh");
        std::fs::write(&script, "sleep 5\n").unwrap();
        let mut child = std::process::Command::new("sh").arg(&script).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(script_of(child.id() as i32), Some(script.clone()));
        child.kill().ok();
        child.wait().ok();
        std::fs::remove_dir_all(&dir).ok();
    }
}
