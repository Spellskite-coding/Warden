#!/usr/bin/env bash
#
# Warden EDR installer.
#
# Builds Warden from the source tree this script lives in and installs it
# on THIS machine: binaries to /usr/local/bin, config to /etc/warden,
# state to /var/lib/warden, systemd units, and (best-effort) the desktop
# GUI + its icon. Meant to be run once per machine, and re-run to upgrade
# an existing install in place.
#
# This script itself runs privileged system operations (installing
# packages, compiling and installing binaries, writing systemd units).
# Read it before running it, the way you would any installer that asks
# for root.

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="/usr/local/bin"
CONFIG_DIR="/etc/warden"
STATE_DIR="/var/lib/warden"
SYSTEMD_DIR="/etc/systemd/system"
SHARE_DIR="/usr/share/warden"

log()  { echo -e "\033[1;32m==>\033[0m $*"; }
warn() { echo -e "\033[1;33m==> warning:\033[0m $*" >&2; }
die()  { echo -e "\033[1;31m==> error:\033[0m $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

[ "$(id -u)" -eq 0 ] || die "must be run as root (it installs system packages, systemd units, and binaries owned by root)"

if [ ! -f /etc/os-release ]; then
    die "cannot identify the distro: /etc/os-release is missing"
fi
# shellcheck disable=SC1091
. /etc/os-release
DISTRO_ID="${ID:-unknown}"
DISTRO_ID_LIKE="${ID_LIKE:-}"

log "detected distro: ${PRETTY_NAME:-$DISTRO_ID} (id=$DISTRO_ID)"

# ---------------------------------------------------------------------------
# Step 0: dependency check - fail fast, before touching the system at all,
# if a hard prerequisite the user has to supply themselves is missing.
# Nothing below this point runs (no apt/dnf/pacman, no writes anywhere)
# until this passes, so a missing dependency never leaves the system
# half-modified.
# ---------------------------------------------------------------------------

# rustup installs Rust per-user, not system-wide - so the common case is
# a regular user (often the one invoking `sudo ./install.sh`) already
# has cargo on THEIR OWN PATH, but root's PATH never sees it. But this
# script can equally be run from a genuine root login/session with no
# other account at all (e.g. a minimal Debian install nobody bothered
# creating a separate user on) - `$SUDO_USER` is only ever set when
# invoked *through* `sudo`, so that case looks just like "cargo is
# missing" here. INSTALL_FOR_USER picks the right account either way:
# the sudo-invoking user if there is one, otherwise root itself, since
# there's no one else to install it for.
INSTALL_FOR_USER="${SUDO_USER:-root}"
INSTALL_FOR_HOME="$(getent passwd "$INSTALL_FOR_USER" | cut -d: -f6)"

# Runs a command AS $INSTALL_FOR_USER, so anything it writes (a fresh
# rustup install, a `cargo binstall`-fetched binary under ~/.cargo/bin) is
# owned by that user, not by root - important since these land inside
# their home directory and they'll keep using that toolchain themselves
# outside of Warden. (root's own $HOME is pointed at $INSTALL_FOR_HOME
# too, further down, so a plain `cargo build` run directly as root still
# finds the right toolchain; this helper is specifically for steps whose
# *output* should belong to the target user.) PATH is set explicitly
# because a non-login, non-interactive `bash -c` never sources
# .bashrc/.profile (where rustup's installer normally adds its bin dir),
# so it wouldn't otherwise see rustup/cargo at all.
# $INSTALL_FOR_HOME (a passwd `home` field, via `getent`) is passed as an
# actual environment variable to the nested `bash -c`, not spliced into
# the command string itself: a review pointed out that splicing it in
# directly (`"PATH=\"$INSTALL_FOR_HOME/.cargo/bin:...\"; $1"`, evaluated
# as literal shell text by the nested bash) would let a `"`/`$(...)`/
# backtick in that field break out of the intended quoting and execute
# as root. Not reachable through a normal local `useradd`, but realistic
# for an LDAP/SSSD-backed account with a self-service `homeDirectory`
# attribute - and this script runs as root, so it's worth closing rather
# than trusting every possible NSS backend to sanitize that field.
# `VAR=value cmd` prefix-assignment (and `env VAR=value cmd`) both pass
# the value as one literal argv element with no re-parsing, unlike
# embedding it inside a string that a later `bash -c` interprets as code.
run_as_install_user() {
    # shellcheck disable=SC2016 # deliberately unexpanded here - $INSTALL_FOR_HOME/$PATH expand inside the nested bash -c, not this one
    local cmd='PATH="$INSTALL_FOR_HOME/.cargo/bin:$PATH"; '"$1"
    if [ "$INSTALL_FOR_USER" = "root" ]; then
        INSTALL_FOR_HOME="$INSTALL_FOR_HOME" bash -c "$cmd"
    else
        sudo -u "$INSTALL_FOR_USER" env "INSTALL_FOR_HOME=$INSTALL_FOR_HOME" bash -c "$cmd"
    fi
}

# Installs rustup for $INSTALL_FOR_USER and puts its bin dir on PATH for
# the rest of this script.
install_rustup_for() {
    log "installing rustup for $INSTALL_FOR_USER"
    run_as_install_user 'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile default'
}

# Prepends $INSTALL_FOR_USER's rustup-managed `~/.cargo/bin` to PATH
# whenever it exists, even if a `cargo` is ALSO already reachable via the
# plain system PATH (e.g. root's own PATH). A review found the previous
# version only looked at `~/.cargo/bin` as a fallback when `command -v
# cargo` had already failed - so a distro-packaged `cargo` sitting
# earlier on PATH than any rustup toolchain silently won every time, even
# when a perfectly good rustup install existed right there in
# `$INSTALL_FOR_HOME/.cargo/bin`. rustup's stable channel is what this
# workspace's `Cargo.lock` is actually built and tested against, so it
# should always be preferred when available, not merely used as a last
# resort.
if [ -n "$INSTALL_FOR_HOME" ] && [ -x "$INSTALL_FOR_HOME/.cargo/bin/cargo" ]; then
    export PATH="$INSTALL_FOR_HOME/.cargo/bin:$PATH"
fi

# The minimum rustc version this workspace's current Cargo.lock actually
# needs. Found live: a system-packaged `cargo` (1.85.0, from an unrelated
# apt package - nothing this script installs itself) on root's PATH, with
# no rustup toolchain to prefer it over, passed the old "does cargo
# exist" check and then failed the real build two steps later with a
# cargo dependency-resolution wall of text ("requires rustc 1.91.0",
# repeated for two dozen crates) instead of a clear, actionable message.
# Bump this if a future dependency update raises the real requirement
# further - a value left too low just means this check silently stops
# catching that later case and cargo's own opaque error resurfaces, same
# as before this fix existed.
MIN_RUSTC_VERSION="1.91.0"

# True if `cargo` is on PATH AND its rustc is at least $MIN_RUSTC_VERSION.
# `sort -V` (version sort) on the two-line input puts the smaller version
# first; if that's still $MIN_RUSTC_VERSION after sorting, $found_version
# is >= it.
cargo_is_usable() {
    command -v cargo >/dev/null 2>&1 || return 1
    local found_version
    found_version="$(rustc --version 2>/dev/null | awk '{print $2}')"
    [ -n "$found_version" ] || return 1
    [ "$(printf '%s\n%s\n' "$MIN_RUSTC_VERSION" "$found_version" | sort -V | head -n1)" = "$MIN_RUSTC_VERSION" ]
}

if ! cargo_is_usable; then
    if command -v cargo >/dev/null 2>&1; then
        warn "found cargo, but rustc $(rustc --version 2>/dev/null | awk '{print $2}') is older than the $MIN_RUSTC_VERSION this workspace's Cargo.lock needs."
    else
        warn "cargo/rustc not found."
    fi
    if [ -t 0 ]; then
        read -r -p "Install/upgrade rustup now for '$INSTALL_FOR_USER' to build Warden? [y/N] " reply
    else
        reply="n"
        warn "not running interactively - skipping the prompt."
    fi

    if [[ "$reply" =~ ^[Yy]$ ]]; then
        if install_rustup_for; then
            export PATH="$INSTALL_FOR_HOME/.cargo/bin:$PATH"
        else
            die "rustup installation failed. Install Rust yourself (https://rustup.rs) and re-run this script."
        fi
    else
        die "a recent enough cargo/rustc (>= $MIN_RUSTC_VERSION) is required to build Warden from source. Install or update Rust via rustup (https://rustup.rs) for '$INSTALL_FOR_USER' and re-run this script. Nothing on this system has been changed yet."
    fi

    cargo_is_usable || die "cargo/rustc still isn't usable (or still too old) after installing rustup for '$INSTALL_FOR_USER' - check the output above."
fi
log "found cargo: $(cargo --version)"

# From here on, make root's own $HOME match the account cargo/rustup
# actually live under. Under `sudo ./install.sh` (the normal case) $HOME
# stays /root for this whole script even after PATH above was pointed at
# $INSTALL_FOR_USER's cargo bin dir - and a rustup-provided cargo/rustc,
# invoked directly as root with that hijacked PATH, still resolves
# toolchains and the registry under $HOME (i.e. /root), not under the
# target user's real ~/.rustup and ~/.cargo. Confirmed on a real box:
# without this, `cargo build`/`rustup toolchain install` here silently
# used or created a second, separate install under /root instead of the
# one actually set up for $INSTALL_FOR_USER. Harmless when cargo turned
# out to be the distro-packaged one instead (e.g. apt's) - that doesn't
# key off $HOME at all. This only affects root's own environment for the
# rest of this script (build steps still run as root; only their
# *toolchain lookup* changes) - the separate `run_as_install_user` helper
# below is for steps that should also be *owned* by the target user, like
# installing bpf-linker into their own ~/.cargo/bin.
export HOME="$INSTALL_FOR_HOME"

# ---------------------------------------------------------------------------
# Step 1: OS packages
#
# All four branches below (apt/dnf/pacman/zypper) have been exercised
# end-to-end for real: apt on two real VMs (Debian 13, Ubuntu 25.10),
# dnf/pacman/zypper each in a dedicated systemd-as-PID1 Docker test image
# (see docker/Dockerfile.test.fedora/.arch/.opensuse) - full build,
# install, and a live detection confirmed on every one.
# ---------------------------------------------------------------------------

# `pkexec`'s providing package name is not stable even within one distro
# family: Debian 13 (trixie) split the long-standing `policykit-1` into
# separate `pkexec`/`polkitd` packages - found live, the hard way, when
# `policykit-1` alone made `apt-get install` (with it in the same
# invocation as every other build dependency) abort *entirely*, since a
# single unresolvable package name fails the whole command. Isolated into
# its own best-effort step for exactly that reason: a naming mismatch
# here must degrade to "the GUI's pkexec-gated actions won't work,
# everything else still installs" - not take down the rest of the
# install over one optional package.
install_polkit_apt() {
    if apt-get install -y --no-install-recommends policykit-1 2>/dev/null; then
        return
    fi
    if apt-get install -y --no-install-recommends pkexec polkitd 2>/dev/null; then
        return
    fi
    warn "could not install policykit-1 or pkexec+polkitd - the GUI's authenticated actions (restore, exceptions, quarantine-file, mode switch) will not work until you install your distro's PolicyKit package by hand"
}

install_packages() {
    # `policykit-1`/`polkit` (whichever name the distro uses) is not a
    # build dependency - it's what actually *provides* `pkexec`, which
    # every consequential GUI action (restore from quarantine, add/remove
    # exception, manual quarantine, mode switch) shells out to for real
    # root authentication (see `warden-gui/src/ui.rs`'s `run_pkexec_warden`).
    # Found live: a minimal install with no desktop environment already
    # pulling it in as a dependency (a bare Debian VM, every one of this
    # project's own systemd-test containers) has no `pkexec` on `PATH` at
    # all, and every one of those GUI buttons fails immediately with
    # "Could not run pkexec: No such file or directory" - not a crash,
    # but a silently unusable GUI for anything that actually matters. A
    # full desktop install (GNOME/KDE/...) almost always already has this,
    # which is exactly why it went unnoticed until tested on a minimal one.
    case "$DISTRO_ID" in
        debian | ubuntu | kali | linuxmint | pop)
            log "installing build dependencies via apt (validated path)"
            apt-get update -qq
            apt-get install -y --no-install-recommends \
                build-essential pkg-config curl git \
                libgtk-4-dev libadwaita-1-dev \
                clang llvm libelf-dev
            install_polkit_apt
            ;;
        fedora | rhel | rocky | almalinux | centos)
            log "installing build dependencies via dnf (validated end-to-end on Fedora)"
            if command -v dnf5 >/dev/null 2>&1 || dnf --version >/dev/null 2>&1; then
                dnf install -y dnf-plugins-core
                dnf config-manager --set-enabled crb 2>/dev/null || dnf config-manager --set-enabled powertools 2>/dev/null || true
            fi
            dnf install -y gcc pkgconf-pkg-config make curl git \
                gtk4-devel libadwaita-devel glib2-devel gobject-introspection-devel \
                pango-devel cairo-devel cairo-gobject-devel gdk-pixbuf2-devel graphene-devel \
                clang llvm elfutils-libelf-devel \
                polkit
            ;;
        arch | manjaro)
            log "installing build dependencies via pacman (validated end-to-end on Arch)"
            pacman -Sy --needed --noconfirm base-devel pkgconf curl git gtk4 libadwaita clang llvm libelf polkit
            ;;
        opensuse* | sles)
            log "installing build dependencies via zypper (validated end-to-end on openSUSE)"
            zypper --non-interactive install gcc pkg-config curl git gtk4-devel libadwaita-devel clang llvm libelf-devel polkit
            ;;
        *)
            if [[ "$DISTRO_ID_LIKE" == *debian* ]]; then
                warn "unrecognized distro id '$DISTRO_ID' but ID_LIKE contains debian - trying the apt path"
                apt-get update -qq
                apt-get install -y --no-install-recommends build-essential pkg-config curl git libgtk-4-dev libadwaita-1-dev clang llvm libelf-dev
                install_polkit_apt
            else
                die "unsupported distro '$DISTRO_ID' - install build-essential/gcc, pkg-config, gtk4-devel, libadwaita-devel, clang/llvm, libelf-devel, and policykit/polkit manually, then re-run"
            fi
            ;;
    esac
}

install_packages

# ---------------------------------------------------------------------------
# Step 2: nightly Rust toolchain, for the eBPF modules only
# ---------------------------------------------------------------------------

# eBPF (exec/network modules) needs a nightly toolchain + bpf-linker + the
# nightly rust-src component, on top of the stable toolchain the rest of
# the workspace builds with. Best-effort: warn and skip those two modules
# rather than failing the whole install if this can't be set up.

# rustup can be installed for $INSTALL_FOR_USER even when Step 0 never
# needed to look in $INSTALL_FOR_HOME/.cargo/bin itself - e.g. the
# distro-packaged cargo (apt's `cargo`) satisfies Step 0's check directly
# on root's own PATH, so root's PATH is never extended there. Check for
# rustup under the target user's cargo bin dir explicitly here too, or
# this section would wrongly conclude rustup is missing and skip eBPF
# even when a working rustup + bpf-linker install already exists.
if ! command -v rustup >/dev/null 2>&1 && [ -x "$INSTALL_FOR_HOME/.cargo/bin/rustup" ]; then
    export PATH="$INSTALL_FOR_HOME/.cargo/bin:$PATH"
fi

EBPF_AVAILABLE=1
if ! command -v rustup >/dev/null 2>&1; then
    # A real, common case: `cargo`/`rustc` installed via the distro's own
    # package (e.g. `apt install cargo`) rather than rustup - satisfies
    # Step 0's check, but there is no toolchain manager to fetch a
    # nightly with, and distro-packaged rustc is stable-only.
    warn "rustup not found (cargo appears to be distro-packaged, not rustup-installed)."
    warn "Without it, warden-exec/warden-network (fileless-exec and network detection) cannot be built."

    if [ -t 0 ]; then
        read -r -p "Install rustup now for '$INSTALL_FOR_USER' to enable them? [y/N] " reply
    else
        reply="n"
        warn "not running interactively - skipping the prompt."
    fi

    if [[ "$reply" =~ ^[Yy]$ ]]; then
        if install_rustup_for; then
            export PATH="$INSTALL_FOR_HOME/.cargo/bin:$PATH"
            log "rustup installed: $(rustup --version | head -1)"
        else
            warn "rustup installation failed - skipping warden-exec/warden-network"
            EBPF_AVAILABLE=0
        fi
    else
        warn "skipping warden-exec/warden-network. To enable them later, install Rust via rustup (https://rustup.rs) and re-run this script."
        EBPF_AVAILABLE=0
    fi
fi
if [ "$EBPF_AVAILABLE" -eq 1 ] && ! run_as_install_user 'rustup toolchain list 2>/dev/null | grep -q nightly'; then
    warn "no nightly Rust toolchain found - attempting to install one for the eBPF modules (exec/network)"
    if ! run_as_install_user 'rustup toolchain install nightly --component rust-src'; then
        warn "installing the nightly toolchain failed - skipping warden-exec/warden-network"
        EBPF_AVAILABLE=0
    fi
fi
if [ "$EBPF_AVAILABLE" -eq 1 ] && ! command -v bpf-linker >/dev/null 2>&1; then
    log "installing bpf-linker for the eBPF modules"
    # bpf-linker links against libLLVM and must match the exact LLVM build
    # used by the Rust nightly toolchain - not any system-packaged LLVM.
    # Verified the hard way: on a real box, apt's llvm-21 AND llvm-19 both
    # fail `cargo install bpf-linker` identically ("undefined symbol:
    # LLVMParseIRInContext2"), proving it's not just "too new a version".
    # bpf-linker's own docs discourage `cargo install` for regular users
    # for exactly this reason and recommend a prebuilt binary instead, so
    # that's the primary path here: cargo-binstall fetches one already
    # linked against a matching LLVM, sidestepping the mismatch entirely.
    # It always resolves bpf-linker's latest release, which itself tracks
    # rustc nightly's LLVM on a rolling basis - so as long as both rustup's
    # nightly and bpf-linker stay on "latest" (as this script always
    # installs them), they stay compatible; pinning either one on its own
    # is what would break this. `cargo install` from source is kept as a
    # last-resort fallback only, for a box with no network access to
    # GitHub releases.
    if ! run_as_install_user 'command -v cargo-binstall >/dev/null 2>&1 || curl -L --proto "=https" --tlsv1.2 -sSf https://raw.githubusercontent.com/cargo-bins/cargo-binstall/main/install-from-binstall-release.sh | bash'; then
        warn "installing cargo-binstall failed"
    fi
    if run_as_install_user 'cargo binstall bpf-linker -y'; then
        :
    elif run_as_install_user 'cargo install bpf-linker'; then
        warn "installed bpf-linker by compiling from source (cargo-binstall unavailable) - this can fail if the system's LLVM doesn't match rustc nightly's exactly"
    else
        warn "installing bpf-linker failed - skipping warden-exec/warden-network"
        EBPF_AVAILABLE=0
    fi
fi
if [ "$EBPF_AVAILABLE" -eq 0 ]; then
    warn "eBPF toolchain unavailable - skipping warden-exec/warden-network (fileless-exec and network detection)."
    warn "Core protection (ransomware, persistence, privesc, yara) is unaffected."
fi

# ---------------------------------------------------------------------------
# Step 3: figure out the target desktop user
# ---------------------------------------------------------------------------

TARGET_USER="${WARDEN_TARGET_USER:-${SUDO_USER:-}}"
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
    read -r -p "Desktop username Warden should protect and notify: " TARGET_USER
fi
id "$TARGET_USER" >/dev/null 2>&1 || die "no such user: $TARGET_USER"
log "target user: $TARGET_USER"

# ---------------------------------------------------------------------------
# Step 4: stop any existing install before touching its files
#
# Learned the hard way tonight: persistence watches /etc/systemd/system
# for new/changed unit files and /etc/cron.d, /etc/sudoers.d etc. for new
# entries, and will happily quarantine this script's own unit files or a
# config edit as "suspicious" if Warden is still running while this
# script writes them - it can't tell a legitimate upgrade from an
# attacker doing the exact same thing. Stopping first sidesteps this
# entirely, the same way installing a systemd unit before Warden's first
# start does.
# ---------------------------------------------------------------------------

if systemctl list-unit-files warden.service >/dev/null 2>&1; then
    log "stopping existing Warden services before upgrading"
    # One unit per call: a single `systemctl stop a b c` is refused as a
    # whole when one unit isn't installed (no eBPF units on this machine),
    # which left the old daemon running through the upgrade - still
    # watching (and quarantining) the very files being replaced, and never
    # restarted by `enable --now` afterwards since it was already active.
    for unit in warden.service warden-exec.service warden-network.service; do
        systemctl stop "$unit" 2>/dev/null || true
    done
fi

# ---------------------------------------------------------------------------
# Step 5: build
# ---------------------------------------------------------------------------

log "building the core workspace (warden, warden-common, detection modules, warden-notify-helper)"
# --locked: build exactly the dependency versions recorded in
# Cargo.lock (already committed to the repo) rather than letting cargo
# silently re-resolve to newer semver-compatible releases at install
# time - a one-line change that matters for a security tool people are
# asked to build from source and run as root: a "works on my machine"
# install using different transitive dependency versions than whatever
# was actually reviewed/tested is exactly the kind of drift that
# should fail loudly (a missing/stale Cargo.lock entry) rather than
# silently resolve to something never audited.
( cd "$REPO_DIR" && cargo build --release --workspace --locked )

GUI_BUILT=0
# A review pointed out that redirecting to a fixed, predictable /tmp path
# (as this used to) is a classic local root-file-clobber primitive: this
# script runs as root, /tmp is world-writable, and any local user could
# pre-create /tmp/warden-gui-build.log as a symlink to an arbitrary file
# before this runs - root would then open (and truncate) whatever that
# symlink points at. `mktemp` creates a fresh file itself (O_EXCL under
# the hood), so there's nothing for a pre-planted symlink to redirect.
WARDEN_GUI_BUILD_LOG="$(mktemp /tmp/warden-gui-build.XXXXXX.log)"
if cargo build --release -p warden-gui --manifest-path "$REPO_DIR/warden-gui/Cargo.toml" --locked 2>"$WARDEN_GUI_BUILD_LOG"; then
    GUI_BUILT=1
else
    warn "warden-gui failed to build (see $WARDEN_GUI_BUILD_LOG) - continuing without the GUI"
fi

EBPF_BUILT=0
if [ "$EBPF_AVAILABLE" -eq 1 ]; then
    log "building the eBPF workspace (warden-exec, warden-network)"
    if ( cd "$REPO_DIR/ebpf-probe" && cargo build --release --locked ); then
        EBPF_BUILT=1
    else
        warn "eBPF workspace failed to build - continuing without warden-exec/warden-network"
    fi
fi

# ---------------------------------------------------------------------------
# Step 6: install binaries
# ---------------------------------------------------------------------------

log "installing binaries to $BIN_DIR"
install -m 755 -o root -g root "$REPO_DIR/target/release/warden" "$BIN_DIR/warden"
install -m 755 -o root -g root "$REPO_DIR/target/release/warden-notify-helper" "$BIN_DIR/warden-notify-helper"

if [ "$GUI_BUILT" -eq 1 ]; then
    install -m 755 -o root -g root "$REPO_DIR/target/release/warden-gui" "$BIN_DIR/warden-gui"
fi
if [ "$EBPF_BUILT" -eq 1 ]; then
    install -m 755 -o root -g root "$REPO_DIR/ebpf-probe/target/release/warden-exec" "$BIN_DIR/warden-exec"
    install -m 755 -o root -g root "$REPO_DIR/ebpf-probe/target/release/warden-network" "$BIN_DIR/warden-network"
fi

# Warden's detection code embeds the very patterns it looks for as literal
# strings (e.g. "/dev/tcp/" for reverse-shell detection), which end up
# baked into the compiled binaries themselves - so Warden's own YARA
# content scanner can flag its own executables as suspicious. These are
# root-owned paths this script just built and installed, not something a
# regular user could plant something into, and each exception is a `File`
# exception - hash-pinned to what was JUST installed - so swapping one of
# these binaries out later invalidates the exception automatically. Runs
# on every (re)install, keeping the hash current. Deliberately narrow:
# only the binaries themselves, never the systemd units or config, so
# tampering with those still gets detected.
log "exempting Warden's own binaries from its own detection"
for bin in "$BIN_DIR/warden" "$BIN_DIR/warden-notify-helper" "$BIN_DIR/warden-gui" "$BIN_DIR/warden-exec" "$BIN_DIR/warden-network"; do
    [ -x "$bin" ] || continue
    "$BIN_DIR/warden" --add-exception "$bin" >/dev/null
done

# ---------------------------------------------------------------------------
# Step 7: config (never overwrite an existing one - this is an upgrade
# path too, and a re-run must not clobber a config someone has already
# tuned)
# ---------------------------------------------------------------------------

mkdir -p "$CONFIG_DIR"
if [ ! -f "$CONFIG_DIR/config.toml" ]; then
    # Asked interactively (with a non-interactive/env-var override, same
    # pattern as the rustup-install prompt above and $WARDEN_TARGET_USER)
    # rather than always defaulting to enforce: a first-time user who
    # just wants to watch what Warden would do before trusting it to
    # actually kill/quarantine things has no way to express that at
    # install time otherwise, and would need to know in advance that
    # --set-mode or the GUI exists to switch afterward. Only asked when
    # writing a FRESH config - an upgrade re-run never reaches this
    # branch at all (see the block comment above), so this can't
    # surprise-flip an existing install's mode.
    INSTALL_MODE="${WARDEN_INSTALL_MODE:-}"
    if [ -n "$INSTALL_MODE" ] && [ "$INSTALL_MODE" != "enforce" ] && [ "$INSTALL_MODE" != "monitor" ]; then
        warn "WARDEN_INSTALL_MODE='$INSTALL_MODE' is not 'enforce' or 'monitor', ignoring it"
        INSTALL_MODE=""
    fi
    if [ -z "$INSTALL_MODE" ]; then
        if [ -t 0 ]; then
            echo
            echo "Warden can start in one of two modes (switchable anytime later from the"
            echo "GUI, or by re-running 'warden --set-mode <mode>'):"
            echo "  enforce  - kills/quarantines detected threats immediately"
            echo "  monitor  - only logs/notifies what it would have done, no action taken"
            read -r -p "Install in enforce or monitor mode? [E/m] " mode_reply
            if [[ "$mode_reply" =~ ^[Mm] ]]; then
                INSTALL_MODE="monitor"
            else
                INSTALL_MODE="enforce"
            fi
        else
            INSTALL_MODE="enforce"
            warn "not running interactively - defaulting to enforce mode (set WARDEN_INSTALL_MODE=monitor before running this script, or switch from the GUI afterward, if you'd rather watch first)"
        fi
    fi

    log "writing config to $CONFIG_DIR/config.toml (mode=$INSTALL_MODE)"
    cat > "$CONFIG_DIR/config.toml" <<EOF
# Warden EDR configuration.
#
# mode: "enforce" actually kills/quarantines/strips what it detects;
# "monitor" only logs/notifies what it would have done. Flip this here
# (or from the GUI's Dashboard, which also requires your root/admin
# password to change) at any time.
mode = "$INSTALL_MODE"
target_user = "$TARGET_USER"
EOF
else
    log "existing config found at $CONFIG_DIR/config.toml, leaving it untouched"
fi

# ---------------------------------------------------------------------------
# Step 8: state directories
# ---------------------------------------------------------------------------

# $STATE_DIR itself, not just its quarantine/ leaf, needs an explicit
# chmod: mkdir -p creates any missing parent with the process's current
# umask (often 0022/0755), and only the leaf directory was hardened
# below - review found this left a narrow but real window where, on a
# freshly installed machine, /var/lib/warden was listable (filenames
# only - quarantine/, history.jsonl, honeypot_seed - never their
# content, which is separately protected at 0600/0700 each) by any local
# user until whichever of `warden`/`warden-exec`/`warden-network`
# happens to touch the path first at runtime re-hardens it themselves.
mkdir -p "$STATE_DIR/quarantine"
chmod 700 "$STATE_DIR"
chmod 700 "$STATE_DIR/quarantine"

# ---------------------------------------------------------------------------
# Step 9: systemd units
# ---------------------------------------------------------------------------

log "installing systemd units"
install -m 644 -o root -g root "$REPO_DIR/systemd/warden.service" "$SYSTEMD_DIR/warden.service"

# Dedicated polkit action for the GUI's `pkexec warden ...` calls, so the
# authentication prompt says what is being approved (see the file's own
# comment). Harmless if polkit isn't installed - pkexec then doesn't work
# at all, which the dependency step above already warns about.
if [ -d /usr/share/polkit-1/actions ]; then
    install -m 644 -o root -g root "$REPO_DIR/polkit/org.warden.manage.policy" /usr/share/polkit-1/actions/org.warden.manage.policy
fi

# warden.service ships with ProtectSystem=strict (the whole filesystem
# read-only except /dev, /proc, /sys, and RuntimeDirectory=warden) - see
# that file's own comment for why. Everything else Warden actually
# writes to depends on the target user (their $HOME, whose exact locale-
# named subdirectories vary) and can't be hardcoded into a file this repo
# ships, so it's computed here, at install time, into a drop-in instead
# of editing the unit file directly - the same pattern this script
# already uses for config.toml (never overwritten on re-run, since a
# drop-in this script fully owns and regenerates every run is simpler and
# safer than trying to hand-merge into a file an admin might have
# customized).
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
[ -n "$TARGET_HOME" ] || die "could not resolve a home directory for target user '$TARGET_USER'"
log "writing systemd sandboxing drop-in (ReadWritePaths for $TARGET_USER's home, scratch dirs, and the system dirs persistence/privesc can quarantine/strip)"
mkdir -p "$SYSTEMD_DIR/warden.service.d"
{
    echo "[Service]"
    # Each path prefixed with '-': systemd's "ignore if this path doesn't
    # exist" marker, since which of /etc/cron.d, /etc/sudoers.d, etc.
    # actually exist varies by distro (exactly the same reasoning
    # `warden-privesc::config::existing_only` already applies in Rust for
    # its own watch-dir list) - a missing one here must not stop the
    # service from starting at all.
    for path in \
        "$STATE_DIR" \
        "$TARGET_HOME" \
        /tmp /var/tmp /dev/shm \
        /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin \
        /etc/cron.d /etc/sudoers.d /etc/systemd/system /etc/xdg/autostart /etc/profile.d /var/spool/cron \
        /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly \
        /etc/systemd/user /etc/ld.so.conf.d /etc/udev/rules.d /etc/update-motd.d /etc/apt/apt.conf.d
    do
        echo "ReadWritePaths=-$path"
    done
} > "$SYSTEMD_DIR/warden.service.d/10-paths.conf"
chmod 644 "$SYSTEMD_DIR/warden.service.d/10-paths.conf"

UNITS="warden.service"
if [ "$EBPF_BUILT" -eq 1 ]; then
    install -m 644 -o root -g root "$REPO_DIR/systemd/warden-exec.service" "$SYSTEMD_DIR/warden-exec.service"
    install -m 644 -o root -g root "$REPO_DIR/systemd/warden-network.service" "$SYSTEMD_DIR/warden-network.service"
    UNITS="$UNITS warden-exec.service warden-network.service"
fi

systemctl daemon-reload
# shellcheck disable=SC2086  # $UNITS is a deliberately space-separated list of unit names
systemctl enable --now $UNITS
log "Warden services started: $UNITS"

# ---------------------------------------------------------------------------
# Step 10: GUI - icon, .desktop entry, branding asset
# ---------------------------------------------------------------------------

if [ "$GUI_BUILT" -eq 1 ]; then
    log "installing the GUI's icon and desktop entry"
    mkdir -p "$SHARE_DIR"
    install -m 644 -o root -g root "$REPO_DIR/branding/logo.png" "$SHARE_DIR/logo.png"

    for sz in 16 32 48 64 128 256; do
        icon_dir="/usr/share/icons/hicolor/${sz}x${sz}/apps"
        mkdir -p "$icon_dir"
        install -m 644 -o root -g root "$REPO_DIR/warden-gui/data/icons/warden-${sz}.png" "$icon_dir/warden.png"
    done
    mkdir -p /usr/share/icons/hicolor/scalable/apps
    install -m 644 -o root -g root "$REPO_DIR/warden-gui/data/icons/warden.svg" /usr/share/icons/hicolor/scalable/apps/warden.svg

    install -m 644 -o root -g root "$REPO_DIR/warden-gui/data/warden-gui.desktop" /usr/share/applications/warden-gui.desktop

    gtk-update-icon-cache -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

echo
log "Warden installed."
# Read back the actual configured mode rather than assuming - it's
# whatever was chosen above on a fresh install, or anything an existing
# config.toml already had (this script never touches one that exists).
CURRENT_MODE="$(grep -E '^\s*mode\s*=' "$CONFIG_DIR/config.toml" 2>/dev/null | head -1 | sed -E 's/^\s*mode\s*=\s*"?([a-z]+)"?.*/\1/')"
echo "  Config:    $CONFIG_DIR/config.toml (mode=${CURRENT_MODE:-enforce})"
echo "  Services:  systemctl status $UNITS"
echo "  Logs:      journalctl -u warden.service -f"
if [ "$GUI_BUILT" -eq 1 ]; then
    echo "  GUI:       search for \"Warden\" in your application launcher, or run warden-gui"
else
    echo "  GUI:       not built - see $WARDEN_GUI_BUILD_LOG"
fi
if [ "$EBPF_BUILT" -eq 0 ]; then
    echo "  Note:      exec/network (eBPF) modules were not installed - core protection is still active"
fi
