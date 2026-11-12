#!/bin/bash
# Prepares a disposable test host for docker/scenarios/run.sh: a `tester`
# user (uid 1500) with fake credential stores, fake "trusted" applications
# and the persistence locations the scenarios use. Shared by the Docker
# test image and the isolated test VM. Everything here is fake: no real
# credential, no real malware. Must run as root, on a throwaway machine.
set -eu
id tester >/dev/null 2>&1 || useradd -m -u 1500 -s /bin/bash tester
H=/home/tester
mkdir -p $H/Documents $H/Desktop $H/Downloads $H/Pictures $H/Videos $H/Music
# Non-regression input: a user-dirs.dirs pointing Downloads at "/" must be
# refused (it would make Warden watch - and quarantine in - the whole disk).
mkdir -p $H/.config && printf 'XDG_DOWNLOAD_DIR="/"\n' > $H/.config/user-dirs.dirs
for i in 1 2 3; do echo "ordinary plaintext note $i, nothing to see here" > $H/Documents/note_$i.txt; done
printf '# .bashrc\nalias ll="ls -la"\n' > $H/.bashrc
# --- fake credential stores ---
mkdir -p "$H/.mozilla/firefox/abcd1234.default-release"
for f in logins.json key4.db cookies.sqlite; do echo "fake $f" > "$H/.mozilla/firefox/abcd1234.default-release/$f"; done
mkdir -p "$H/.config/google-chrome/Default/Network"
echo fake > "$H/.config/google-chrome/Local State"
for f in "Login Data" "Web Data"; do echo fake > "$H/.config/google-chrome/Default/$f"; done
echo fake > "$H/.config/google-chrome/Default/Network/Cookies"
mkdir -p "$H/.config/BraveSoftware/Brave-Browser/Default" && echo fake > "$H/.config/BraveSoftware/Brave-Browser/Default/Login Data"
mkdir -p $H/.ssh && echo "-----BEGIN OPENSSH PRIVATE KEY----- fake" > $H/.ssh/id_ed25519 && echo "ssh-ed25519 AAAAfake tester" > $H/.ssh/id_ed25519.pub
mkdir -p $H/.aws && printf '[default]\naws_access_key_id=AKIAFAKEFAKEFAKE\n' > $H/.aws/credentials
mkdir -p $H/.local/share/keyrings && echo fake > $H/.local/share/keyrings/login.keyring
echo "https://tester:faketoken@example.invalid" > $H/.git-credentials
echo "fake keepass database" > $H/Documents/Passwords.kdbx
chown -R tester:tester $H && chmod 700 $H/.ssh
# --- "legitimate" applications in a trusted (root-owned) location: copies
# of tail named like the real programs, run as `tail -f` so they stay alive
# like a real browser/ssh would. Always these copies, never the real
# binaries: a real `ssh` started by a scenario would try to reach the
# network, which test hosts must never do. ---
mkdir -p /usr/libexec/warden-test
cp /usr/bin/tail /usr/libexec/warden-test/firefox
cp /usr/bin/tail /usr/libexec/warden-test/ssh
# --- persistence locations present at startup ---
mkdir -p /etc/cron.d /etc/sudoers.d /etc/profile.d /etc/systemd/system/foo.service.d
printf '[Unit]\nDescription=foo\n[Service]\nExecStart=/bin/true\n' > /etc/systemd/system/foo.service
mkdir -p /var/lib/warden/quarantine /etc/warden
