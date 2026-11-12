//! The credential stores an infostealer goes after on a Linux desktop, and
//! which programs legitimately open each of them.
//!
//! A store is identified by a short id (`"firefox"`, `"ssh-keys"`, ...).
//! Detection counts *distinct stores* opened by untrusted processes, so a
//! store is deliberately "one application's secrets": a stealer sweeping
//! Firefox, Chrome and Brave touches three stores, while Firefox reading
//! its own profile touches one store it is trusted for.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Browser,
    BrowserWallet,
    Wallet,
    SshKey,
    Gpg,
    Cloud,
    DevToken,
    Messenger,
    Keyring,
    PasswordManager,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Browser => "browser credentials/cookies",
            Category::BrowserWallet => "browser crypto-wallet extension",
            Category::Wallet => "crypto wallet",
            Category::SshKey => "SSH private keys",
            Category::Gpg => "GnuPG private keys",
            Category::Cloud => "cloud credentials",
            Category::DevToken => "developer tokens",
            Category::Messenger => "messenger session",
            Category::Keyring => "desktop keyring",
            Category::PasswordManager => "password manager database",
        }
    }
}

/// Which files inside a store directory count as an access to the store.
#[derive(Debug, Clone, Copy)]
pub enum FileFilter {
    /// Exactly these names.
    Names(&'static [&'static str]),
    /// Names starting with this prefix, except names ending with the given
    /// suffix (`id_*` but not `id_*.pub`).
    PrefixExcept(&'static str, &'static str),
    /// Names ending with one of these suffixes.
    Suffixes(&'static [&'static str]),
    /// Names starting with this prefix.
    Prefix(&'static str),
    /// Every file in the directory.
    Any,
}

impl FileFilter {
    pub fn matches(&self, name: &str) -> bool {
        match self {
            FileFilter::Names(names) => names.contains(&name),
            FileFilter::PrefixExcept(prefix, except_suffix) => name.starts_with(prefix) && !name.ends_with(except_suffix),
            FileFilter::Suffixes(suffixes) => suffixes.iter().any(|sfx| name.ends_with(sfx)),
            FileFilter::Prefix(prefix) => name.starts_with(prefix),
            FileFilter::Any => true,
        }
    }
}

/// One directory pattern of a store, relative to `$HOME`. A `*` component
/// matches any single directory name (browser profiles).
#[derive(Debug, Clone, Copy)]
pub struct DirPattern {
    pub rel: &'static str,
    pub files: FileFilter,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub id: &'static str,
    pub category: Category,
    pub dirs: Vec<DirPattern>,
    /// Executable basenames allowed to open this store (still subject to
    /// `is_trusted_location`).
    pub trusted_exes: &'static [&'static str],
}

const BROWSER_FILES: FileFilter = FileFilter::Names(&["Login Data", "Login Data For Account", "Cookies", "Web Data", "Local State"]);
const FIREFOX_FILES: FileFilter = FileFilter::Names(&["logins.json", "key4.db", "key3.db", "cookies.sqlite", "signons.sqlite", "cert9.db", "formhistory.sqlite"]);

/// Chromium-family browsers: (store id, profile roots under $HOME - native,
/// Flatpak, Snap - and trusted executable names).
pub const CHROMIUM_FAMILY: &[(&str, &[&str], &[&str])] = &[
    ("chrome", &[".config/google-chrome", ".var/app/com.google.Chrome/config/google-chrome"], &["chrome", "google-chrome", "google-chrome-stable"]),
    ("chromium", &[".config/chromium", ".var/app/org.chromium.Chromium/config/chromium", "snap/chromium/common/chromium"], &["chromium", "chromium-browser", "chrome"]),
    ("brave", &[".config/BraveSoftware/Brave-Browser", ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"], &["brave", "brave-browser"]),
    ("edge", &[".config/microsoft-edge", ".var/app/com.microsoft.Edge/config/microsoft-edge"], &["msedge", "microsoft-edge"]),
    ("vivaldi", &[".config/vivaldi", ".var/app/com.vivaldi.Vivaldi/config/vivaldi"], &["vivaldi-bin", "vivaldi"]),
    ("opera", &[".config/opera", ".var/app/com.opera.Opera/config/opera"], &["opera"]),
];

/// Pseudo-store for secrets read through the desktop keyring API (Secret
/// Service / KWallet over D-Bus) rather than by opening files - reported
/// by `warden-notify-helper`, not by fanotify.
pub const KEYRING_API_STORE_ID: &str = "keyring-api";

/// Chrome Web Store ids of the most targeted wallet extensions (MetaMask,
/// Phantom, Coinbase Wallet, TronLink, Binance Wallet, Rabby).
const WALLET_EXTENSION_IDS: &[&str] = &[
    "nkbihfbeogaeaoehlefnkodbefgpgknn",
    "bfnaelmomeimhlpmgjnjophhpkkoljpa",
    "hnfanknocfeofbddgcijnmhnfnkdnaad",
    "ibnejdfjmmkpcnlpebklmnkoeoihofec",
    "fhbohimaelbohpjbbldcngcnapndodjp",
    "acmacodkjbdgmoleebolmdjonilkdbch",
];

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// The full catalog. Built once at startup (the few leaked strings are the
/// generated chromium-family patterns; the catalog lives for the whole
/// process anyway).
pub fn default_catalog() -> Vec<Store> {
    let mut stores = vec![
        Store {
            id: "firefox",
            category: Category::Browser,
            dirs: vec![
                DirPattern { rel: ".mozilla/firefox/*", files: FIREFOX_FILES },
                DirPattern { rel: "snap/firefox/common/.mozilla/firefox/*", files: FIREFOX_FILES },
                DirPattern { rel: ".var/app/org.mozilla.firefox/.mozilla/firefox/*", files: FIREFOX_FILES },
            ],
            trusted_exes: &["firefox", "firefox-esr", "firefox-bin"],
        },
        Store {
            id: "thunderbird",
            category: Category::Browser,
            dirs: vec![DirPattern { rel: ".thunderbird/*", files: FIREFOX_FILES }, DirPattern { rel: ".var/app/org.mozilla.Thunderbird/.thunderbird/*", files: FIREFOX_FILES }],
            trusted_exes: &["thunderbird", "thunderbird-bin"],
        },
        Store {
            id: "ssh-keys",
            category: Category::SshKey,
            dirs: vec![DirPattern { rel: ".ssh", files: FileFilter::PrefixExcept("id_", ".pub") }],
            trusted_exes: &["ssh", "ssh-add", "ssh-agent", "ssh-keygen", "scp", "sftp", "git", "git-remote-https"],
        },
        Store {
            id: "gnupg",
            category: Category::Gpg,
            dirs: vec![DirPattern { rel: ".gnupg/private-keys-v1.d", files: FileFilter::Any }],
            trusted_exes: &["gpg-agent", "gpg", "gpg2", "gpgsm"],
        },
        Store { id: "aws", category: Category::Cloud, dirs: vec![DirPattern { rel: ".aws", files: FileFilter::Names(&["credentials"]) }], trusted_exes: &["aws"] },
        Store {
            id: "gcloud",
            category: Category::Cloud,
            dirs: vec![DirPattern { rel: ".config/gcloud", files: FileFilter::Names(&["credentials.db", "access_tokens.db", "application_default_credentials.json"]) }],
            trusted_exes: &["gcloud"],
        },
        Store {
            id: "azure",
            category: Category::Cloud,
            dirs: vec![DirPattern { rel: ".azure", files: FileFilter::Names(&["msal_token_cache.json", "accessTokens.json", "msal_token_cache.bin"]) }],
            trusted_exes: &["az"],
        },
        Store {
            id: "kubernetes",
            category: Category::Cloud,
            dirs: vec![DirPattern { rel: ".kube", files: FileFilter::Names(&["config"]) }],
            trusted_exes: &["kubectl", "helm", "k9s", "kubectx", "kubens", "minikube", "kind"],
        },
        Store {
            id: "docker-auth",
            category: Category::DevToken,
            dirs: vec![DirPattern { rel: ".docker", files: FileFilter::Names(&["config.json"]) }],
            trusted_exes: &["docker", "dockerd", "podman", "buildah", "skopeo"],
        },
        Store {
            id: "git-credentials",
            category: Category::DevToken,
            dirs: vec![DirPattern { rel: "", files: FileFilter::Names(&[".git-credentials", ".netrc"]) }],
            trusted_exes: &["git", "git-remote-https", "git-credential-store", "curl"],
        },
        Store {
            id: "package-tokens",
            category: Category::DevToken,
            dirs: vec![DirPattern { rel: "", files: FileFilter::Names(&[".npmrc", ".pypirc"]) }],
            trusted_exes: &["npm", "node", "twine", "pip", "pip3", "yarn", "pnpm"],
        },
        Store {
            id: "github-cli",
            category: Category::DevToken,
            dirs: vec![DirPattern { rel: ".config/gh", files: FileFilter::Names(&["hosts.yml"]) }],
            trusted_exes: &["gh"],
        },
        Store {
            id: "discord",
            category: Category::Messenger,
            dirs: vec![
                DirPattern { rel: ".config/discord/Local Storage/leveldb", files: FileFilter::Any },
                DirPattern { rel: ".config/discordcanary/Local Storage/leveldb", files: FileFilter::Any },
                DirPattern { rel: ".config/discordptb/Local Storage/leveldb", files: FileFilter::Any },
            ],
            trusted_exes: &["Discord", "discord", "DiscordCanary", "DiscordPTB"],
        },
        Store {
            id: "telegram",
            category: Category::Messenger,
            dirs: vec![DirPattern { rel: ".local/share/TelegramDesktop/tdata", files: FileFilter::Any }],
            trusted_exes: &["Telegram", "telegram-desktop"],
        },
        Store {
            id: "signal",
            category: Category::Messenger,
            dirs: vec![DirPattern { rel: ".config/Signal", files: FileFilter::Names(&["config.json"]) }, DirPattern { rel: ".config/Signal/sql", files: FileFilter::Any }],
            trusted_exes: &["signal-desktop", "Signal"],
        },
        Store {
            id: "gnome-keyring",
            category: Category::Keyring,
            dirs: vec![DirPattern { rel: ".local/share/keyrings", files: FileFilter::Any }],
            trusted_exes: &["gnome-keyring-daemon", "seahorse", "gnome-keyring-d"],
        },
        Store {
            id: "kwallet",
            category: Category::Keyring,
            dirs: vec![DirPattern { rel: ".local/share/kwalletd", files: FileFilter::Any }],
            trusted_exes: &["kwalletd5", "kwalletd6", "ksecretd", "kwalletmanager5"],
        },
        Store { id: "electrum", category: Category::Wallet, dirs: vec![DirPattern { rel: ".electrum/wallets", files: FileFilter::Any }], trusted_exes: &["electrum"] },
        Store {
            id: "bitcoin-core",
            category: Category::Wallet,
            dirs: vec![DirPattern { rel: ".bitcoin", files: FileFilter::Names(&["wallet.dat"]) }, DirPattern { rel: ".bitcoin/wallets/*", files: FileFilter::Names(&["wallet.dat"]) }],
            trusted_exes: &["bitcoind", "bitcoin-qt"],
        },
        Store {
            id: "ethereum-keystore",
            category: Category::Wallet,
            dirs: vec![DirPattern { rel: ".ethereum/keystore", files: FileFilter::Any }],
            trusted_exes: &["geth", "clef"],
        },
        Store {
            id: "exodus",
            category: Category::Wallet,
            dirs: vec![DirPattern { rel: ".config/Exodus/exodus.wallet", files: FileFilter::Any }],
            trusted_exes: &["Exodus", "exodus"],
        },
    ];

    stores.extend([
        Store {
            id: "filezilla",
            category: Category::DevToken,
            dirs: vec![DirPattern { rel: ".config/filezilla", files: FileFilter::Names(&["sitemanager.xml", "recentservers.xml", "filezilla.xml"]) }],
            trusted_exes: &["filezilla"],
        },
        Store {
            id: "remmina",
            category: Category::DevToken,
            dirs: vec![
                DirPattern { rel: ".local/share/remmina", files: FileFilter::Suffixes(&[".remmina"]) },
                DirPattern { rel: ".config/remmina", files: FileFilter::Names(&["remmina.pref"]) },
            ],
            trusted_exes: &["remmina"],
        },
        Store { id: "rclone", category: Category::Cloud, dirs: vec![DirPattern { rel: ".config/rclone", files: FileFilter::Names(&["rclone.conf"]) }], trusted_exes: &["rclone"] },
        Store {
            id: "bitwarden",
            category: Category::PasswordManager,
            dirs: vec![
                DirPattern { rel: ".config/Bitwarden", files: FileFilter::Names(&["data.json"]) },
                DirPattern { rel: ".var/app/com.bitwarden.desktop/config/Bitwarden", files: FileFilter::Names(&["data.json"]) },
            ],
            trusted_exes: &["bitwarden", "Bitwarden"],
        },
        Store { id: "pidgin", category: Category::Messenger, dirs: vec![DirPattern { rel: ".purple", files: FileFilter::Names(&["accounts.xml"]) }], trusted_exes: &["pidgin", "finch"] },
        Store {
            id: "slack",
            category: Category::Messenger,
            dirs: vec![DirPattern { rel: ".config/Slack", files: FileFilter::Names(&["Cookies"]) }, DirPattern { rel: ".config/Slack/Local Storage/leveldb", files: FileFilter::Any }],
            trusted_exes: &["slack", "Slack"],
        },
        Store {
            id: "steam",
            category: Category::DevToken,
            dirs: vec![
                DirPattern { rel: ".local/share/Steam", files: FileFilter::Prefix("ssfn") },
                DirPattern { rel: ".local/share/Steam/config", files: FileFilter::Names(&["loginusers.vdf", "config.vdf"]) },
                DirPattern { rel: ".steam/steam", files: FileFilter::Prefix("ssfn") },
            ],
            trusted_exes: &["steam", "steamwebhelper"],
        },
        Store { id: "postgres", category: Category::DevToken, dirs: vec![DirPattern { rel: "", files: FileFilter::Names(&[".pgpass"]) }], trusted_exes: &["psql", "pg_dump", "pg_dumpall", "pg_restore", "pgcli"] },
        Store { id: "mysql", category: Category::DevToken, dirs: vec![DirPattern { rel: "", files: FileFilter::Names(&[".my.cnf", ".mylogin.cnf"]) }], trusted_exes: &["mysql", "mariadb", "mysqldump", "mariadb-dump"] },
        Store { id: "s3cmd", category: Category::Cloud, dirs: vec![DirPattern { rel: "", files: FileFilter::Names(&[".s3cfg"]) }], trusted_exes: &["s3cmd"] },
        Store { id: "vault", category: Category::Cloud, dirs: vec![DirPattern { rel: "", files: FileFilter::Names(&[".vault-token"]) }], trusted_exes: &["vault"] },
        Store {
            id: "terraform",
            category: Category::Cloud,
            dirs: vec![DirPattern { rel: ".terraform.d", files: FileFilter::Names(&["credentials.tfrc.json"]) }],
            trusted_exes: &["terraform", "tofu"],
        },
        Store { id: KEYRING_API_STORE_ID, category: Category::Keyring, dirs: Vec::new(), trusted_exes: &[] },
    ]);

    // KeePass databases can live anywhere: no static directory pattern,
    // their directories are discovered at resolve time (see
    // `discover_keepass_dirs`).
    stores.push(Store {
        id: KEEPASS_STORE_ID,
        category: Category::PasswordManager,
        dirs: Vec::new(),
        trusted_exes: &["keepassxc", "KeePassXC", "keepassxc-cli", "keepass2", "mono", "mono-sgen"],
    });

    let mut wallet_dirs: Vec<DirPattern> = Vec::new();
    let mut wallet_trusted: Vec<&'static str> = Vec::new();
    for &(id, bases, trusted) in CHROMIUM_FAMILY {
        let mut dirs = Vec::new();
        for base in bases {
            dirs.push(DirPattern { rel: base, files: FileFilter::Names(&["Local State"]) });
            dirs.push(DirPattern { rel: leak(format!("{base}/*")), files: BROWSER_FILES });
            dirs.push(DirPattern { rel: leak(format!("{base}/*/Network")), files: BROWSER_FILES });
            for ext in WALLET_EXTENSION_IDS {
                wallet_dirs.push(DirPattern { rel: leak(format!("{base}/*/Local Extension Settings/{ext}")), files: FileFilter::Any });
            }
        }
        stores.push(Store { id, category: Category::Browser, dirs, trusted_exes: trusted });
        wallet_trusted.extend_from_slice(trusted);
    }
    stores.push(Store {
        id: "browser-wallet-extensions",
        category: Category::BrowserWallet,
        dirs: wallet_dirs,
        trusted_exes: Box::leak(wallet_trusted.into_boxed_slice()),
    });

    stores
}

pub const KEEPASS_STORE_ID: &str = "keepass";
const KEEPASS_FILES: FileFilter = FileFilter::Suffixes(&[".kdbx", ".kdb"]);

/// Bounds on the home-directory search for KeePass databases, re-run at
/// every catalog refresh (once a minute).
const KEEPASS_SEARCH_DEPTH: usize = 3;
const KEEPASS_SEARCH_MAX_ENTRIES: usize = 20_000;

/// Directories holding KeePass/KeePassXC databases: the ones the
/// applications themselves remember (KeePassXC's `LastOpenedDatabases` /
/// `LastActiveDatabase`, KeePass 2's `<Path>` entries), plus any `*.kdbx`
/// found by a shallow, bounded walk of the home directory (hidden
/// directories and other filesystems skipped).
pub fn discover_keepass_dirs(home: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();

    for ini in [home.join(".config/keepassxc/keepassxc.ini"), home.join(".cache/keepassxc/keepassxc.ini")] {
        let Ok(text) = warden_common::safe_fs::read_regular_capped(&ini, 1024 * 1024) else { continue };
        for line in String::from_utf8_lossy(&text).lines() {
            let Some((key, value)) = line.split_once('=') else { continue };
            if !matches!(key.trim(), "LastOpenedDatabases" | "LastActiveDatabase" | "LastDatabases") {
                continue;
            }
            for item in value.split(',') {
                let p = item.trim().trim_matches('"');
                if p.starts_with('/') {
                    files.push(PathBuf::from(p));
                }
            }
        }
    }
    if let Ok(xml) = warden_common::safe_fs::read_regular_capped(&home.join(".config/KeePass/KeePass.config.xml"), 4 * 1024 * 1024) {
        let xml = String::from_utf8_lossy(&xml);
        for chunk in xml.split("<Path>").skip(1) {
            if let Some(p) = chunk.split("</Path>").next() {
                if p.starts_with('/') {
                    files.push(PathBuf::from(p.trim()));
                }
            }
        }
    }

    if let Ok(home_meta) = std::fs::symlink_metadata(home) {
        use std::os::unix::fs::MetadataExt;
        let dev = home_meta.dev();
        let mut stack = vec![(home.to_path_buf(), 0usize)];
        let mut seen = 0usize;
        'walk: while let Some((dir, depth)) = stack.pop() {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                seen += 1;
                if seen > KEEPASS_SEARCH_MAX_ENTRIES {
                    break 'walk;
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_dir() {
                    if depth < KEEPASS_SEARCH_DEPTH && !name.starts_with('.') && entry.metadata().is_ok_and(|m| m.dev() == dev) {
                        stack.push((entry.path(), depth + 1));
                    }
                } else if ft.is_file() && KEEPASS_FILES.matches(&name) {
                    files.push(entry.path());
                }
            }
        }
    }

    let mut dirs: Vec<PathBuf> = files.iter().filter_map(|f| f.parent()).filter_map(|d| d.canonicalize().ok()).collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

/// Root-owned locations a trusted application binary may run from. A
/// binary named `firefox` in `~/Downloads` is NOT the browser.
pub fn is_trusted_location(exe: &Path) -> bool {
    warden_common::process::is_system_location(exe)
}

/// Programs that legitimately read every file under `$HOME` (desktop
/// search indexers). Deliberately NOT including backup tools or archivers:
/// "`tar` everything credential-shaped, then upload it" is a real
/// living-off-the-land stealer technique. Add a hash-anchored exception
/// for your backup tool instead.
pub const GLOBAL_TRUSTED_EXES: &[&str] = &["tracker-miner-fs-3", "tracker-extract-3", "baloo_file", "baloo_file_extractor", "localsearch-3", "localsearch-extractor-3"];

/// Script interpreters: never trusted by name (an infostealer written in
/// Python runs as `python3`), and their script argument is what gets
/// quarantined in Enforce mode.
pub fn is_interpreter(exe_name: &str) -> bool {
    warden_common::process::is_interpreter(exe_name)
}

/// Expands one relative pattern under `home`, following `*` components
/// through real directories, returning canonical directory paths.
pub fn expand(home: &Path, rel: &str) -> Vec<PathBuf> {
    let mut current = vec![home.to_path_buf()];
    for component in rel.split('/').filter(|c| !c.is_empty()) {
        let mut next = Vec::new();
        for dir in &current {
            if component == "*" {
                for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                    if entry.file_type().is_ok_and(|t| t.is_dir()) {
                        next.push(entry.path());
                    }
                }
            } else {
                let candidate = dir.join(component);
                if candidate.is_dir() {
                    next.push(candidate);
                }
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    current.into_iter().filter_map(|p| p.canonicalize().ok()).collect()
}

/// A concrete, existing directory to watch, with what it means.
#[derive(Debug, Clone)]
pub struct WatchedDir {
    pub store: usize,
    pub files: FileFilter,
}

/// Resolves the whole catalog against `home`: every existing store
/// directory, mapped to (store index, file filter). When two patterns
/// resolve to the same directory (`$HOME` itself for the dotfile stores),
/// both are kept.
pub fn resolve(catalog: &[Store], home: &Path) -> HashMap<PathBuf, Vec<WatchedDir>> {
    let mut map: HashMap<PathBuf, Vec<WatchedDir>> = HashMap::new();
    for (idx, store) in catalog.iter().enumerate() {
        for pattern in &store.dirs {
            for dir in expand(home, pattern.rel) {
                map.entry(dir).or_default().push(WatchedDir { store: idx, files: pattern.files });
            }
        }
        if store.id == KEEPASS_STORE_ID {
            for dir in discover_keepass_dirs(home) {
                map.entry(dir).or_default().push(WatchedDir { store: idx, files: KEEPASS_FILES });
            }
        }
    }
    map
}

/// What to watch in permission mode (`FAN_OPEN_PERM`): the individual
/// credential FILES of every store directory, and whole directories only
/// where everything inside is secret (`FileFilter::Any`: wallet
/// directories, keyrings, messenger session stores). Deliberately never a
/// directory like `$HOME` or a browser profile as a whole: every open in
/// a permission-marked directory waits for Warden's answer, and shells and
/// browsers open hundreds of unrelated files there.
pub fn permission_targets(map: &HashMap<PathBuf, Vec<WatchedDir>>) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for (dir, watched) in map {
        if watched.iter().any(|w| matches!(w.files, FileFilter::Any)) {
            dirs.push(dir.clone());
            continue;
        }
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if entry.file_type().is_ok_and(|t| t.is_file()) && watched.iter().any(|w| w.files.matches(name)) {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    dirs.sort();
    (files, dirs)
}

/// The store a file belongs to, if any.
pub fn classify(map: &HashMap<PathBuf, Vec<WatchedDir>>, path: &Path) -> Option<usize> {
    let dir = path.parent()?;
    let name = path.file_name()?.to_str()?;
    map.get(dir)?.iter().find(|w| w.files.matches(name)).map(|w| w.store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_filter_matches_private_keys_only() {
        let f = FileFilter::PrefixExcept("id_", ".pub");
        assert!(f.matches("id_ed25519"));
        assert!(f.matches("id_rsa"));
        assert!(!f.matches("id_ed25519.pub"));
        assert!(!f.matches("known_hosts"));
        assert!(!f.matches("config"));
    }

    #[test]
    fn store_ids_are_unique() {
        let cat = default_catalog();
        let mut ids: Vec<&str> = cat.iter().map(|s| s.id).collect();
        ids.sort();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len());
    }

    #[test]
    fn trusted_location_rules() {
        assert!(is_trusted_location(Path::new("/usr/lib/firefox/firefox")));
        assert!(is_trusted_location(Path::new("/opt/google/chrome/chrome")));
        assert!(!is_trusted_location(Path::new("/home/u/Downloads/firefox")));
        assert!(!is_trusted_location(Path::new("/tmp/firefox")));
        assert!(!is_trusted_location(Path::new("/usr/bin/firefox (deleted)")));
        assert!(!is_trusted_location(Path::new("/memfd:x (deleted)")));
    }

    #[test]
    fn resolve_and_classify_a_fake_home() {
        let home = std::env::temp_dir().join(format!("warden-infostealer-catalog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".mozilla/firefox/abcd.default-release")).unwrap();
        std::fs::create_dir_all(home.join(".config/google-chrome/Default/Network")).unwrap();
        std::fs::create_dir_all(home.join(".config/google-chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn")).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join(".var/app/com.google.Chrome/config/google-chrome/Default")).unwrap();
        std::fs::create_dir_all(home.join("Documents")).unwrap();
        std::fs::write(home.join("Documents/Personal.kdbx"), b"fake").unwrap();
        // Holds no .kdbx the walk could find: only known through the config.
        std::fs::create_dir_all(home.join("Coffre")).unwrap();
        let home = home.canonicalize().unwrap();
        std::fs::create_dir_all(home.join(".config/keepassxc")).unwrap();
        std::fs::write(home.join(".config/keepassxc/keepassxc.ini"), format!("[General]\nLastOpenedDatabases={}/Coffre/remembered.kdbx\n", home.display())).unwrap();

        let cat = default_catalog();
        let map = resolve(&cat, &home);
        let id = |p: &str| classify(&map, &home.join(p)).map(|i| cat[i].id);

        assert_eq!(id(".mozilla/firefox/abcd.default-release/logins.json"), Some("firefox"));
        assert_eq!(id(".mozilla/firefox/abcd.default-release/prefs.js"), None);
        assert_eq!(id(".config/google-chrome/Default/Login Data"), Some("chrome"));
        assert_eq!(id(".config/google-chrome/Default/Network/Cookies"), Some("chrome"));
        assert_eq!(id(".config/google-chrome/Local State"), Some("chrome"));
        assert_eq!(id(".config/google-chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log"), Some("browser-wallet-extensions"));
        assert_eq!(id(".ssh/id_ed25519"), Some("ssh-keys"));
        assert_eq!(id(".ssh/id_ed25519.pub"), None);
        assert_eq!(id(".git-credentials"), Some("git-credentials"));
        assert_eq!(id(".var/app/com.google.Chrome/config/google-chrome/Default/Login Data"), Some("chrome"), "Flatpak Chrome is covered");
        assert_eq!(id(".pgpass"), Some("postgres"));
        assert_eq!(id(".bashrc"), None);
        assert_eq!(id("Documents/Personal.kdbx"), Some("keepass"));
        assert_eq!(id("Documents/notes.txt"), None);
        assert_eq!(id("Coffre/remembered.kdbx"), Some("keepass"), "database remembered by KeePassXC's config, outside the walk's reach");

        // Permission marks: individual secret files, whole dirs only when
        // everything inside is secret - never $HOME or a profile as a whole.
        std::fs::write(home.join(".mozilla/firefox/abcd.default-release/logins.json"), b"x").unwrap();
        std::fs::write(home.join(".mozilla/firefox/abcd.default-release/prefs.js"), b"x").unwrap();
        let (files, dirs) = permission_targets(&map);
        assert!(files.contains(&home.join(".mozilla/firefox/abcd.default-release/logins.json")));
        assert!(!files.iter().any(|f| f.ends_with("prefs.js")));
        assert!(files.contains(&home.join("Documents/Personal.kdbx")));
        assert!(dirs.contains(&home.join(".config/google-chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn").canonicalize().unwrap()));
        assert!(!dirs.contains(&home), "never the home directory as a whole");
        std::fs::remove_dir_all(&home).ok();
    }
}
