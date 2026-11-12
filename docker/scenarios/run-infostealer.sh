#!/bin/bash
# Infostealer protection scenarios: prevention (fanotify permission events),
# the desktop-keyring sensor (Secret Service over the user's session bus,
# with a real gnome-keyring-daemon) and ptrace hardening. Run as root on an
# isolated test VM after setup.sh - it needs a real kernel with permission
# events, and it changes kernel.yama.ptrace_scope (restored at the end).
# Simulations only: fake secrets, bash/python scripts. No network.
set -u
H=/home/tester
HIST=/var/lib/warden/history.jsonl
LOG=/var/log/warden-infostealer.log
BUS=unix:path=/run/user/1500/bus
PASS=0; FAIL=0
as_tester() { setpriv --reuid=1500 --regid=1500 --init-groups --reset-env -- env HOME=$H XDG_RUNTIME_DIR=/run/user/1500 DBUS_SESSION_BUS_ADDRESS=$BUS "$@"; }
as_tester_job() { setpriv --reuid=1500 --regid=1500 --init-groups --reset-env -- setsid -w env HOME=$H XDG_RUNTIME_DIR=/run/user/1500 DBUS_SESSION_BUS_ADDRESS=$BUS "$@"; }
pass() { PASS=$((PASS + 1)); echo "  PASS  $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL  $1"; }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }
wait_until() { local t=$(( $1 * 10 )); shift; while [ $t -gt 0 ]; do eval "$1" && return 0; sleep 0.1; t=$((t - 1)); done; return 1; }
alive() { kill -0 "$1" 2>/dev/null && [ "$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null)" != "Z" ]; }
killed_by_sigkill() { wait "$1" 2>/dev/null; [ $? -eq 137 ]; }
count() { grep -c "$1" "$HIST" 2>/dev/null || true; }
plainlog() { sed 's/\x1b\[[0-9;]*m//g' "$LOG"; }   # tracing output carries ANSI colour codes
start_daemon() {   # mode
    printf 'mode = "%s"\ntarget_user = "tester"\n[infostealer]\nwindow_secs = 5\n' "$1" > /etc/warden/config.toml
    : > "$LOG"
    /usr/local/bin/warden --config /etc/warden/config.toml >>"$LOG" 2>&1 &
    WARDEN=$!
    wait_until 60 "grep -q 'warden ready' $LOG"
}
stop_daemon() { kill "$WARDEN" 2>/dev/null; wait "$WARDEN" 2>/dev/null; pkill -x warden-notify-he 2>/dev/null; pkill -f warden-notify-helper 2>/dev/null; sleep 0.5; }

PTRACE_BEFORE=$(cat /proc/sys/kernel/yama/ptrace_scope)
# Start from the weak value so the hardening is really exercised (earlier
# enforce-mode suites may already have raised it); restored at the end.
echo 0 > /proc/sys/kernel/yama/ptrace_scope

echo "== desktop session for the protected user: session bus + unlocked gnome-keyring"
mkdir -p /run/user/1500 && chown tester:tester /run/user/1500 && chmod 700 /run/user/1500
rm -f $H/.local/share/keyrings/login.keyring    # setup.sh's fake file; gnome-keyring creates a real one
as_tester dbus-daemon --session --address=$BUS --fork --print-pid > /tmp/warden-is-dbus.pid
sleep 0.5
echo -n testpass | as_tester gnome-keyring-daemon --unlock --components=secrets --daemonize >/dev/null 2>&1
sleep 1
mkdir -p /usr/libexec/warden-test /tmp/warden-is
cp /usr/bin/python3 /usr/libexec/warden-test/chrome      # "the browser": trusted name, system location
cat > /tmp/warden-is/keyring.py <<'PY'
import sys, time, gi
gi.require_version("Secret", "1")
from gi.repository import Secret
chrome = Secret.Schema.new("chrome_libsecret_os_crypt_password_v2", Secret.SchemaFlags.DONT_MATCH_NAME, {"application": Secret.SchemaAttributeType.STRING})
other = Secret.Schema.new("org.example.app", Secret.SchemaFlags.NONE, {"service": Secret.SchemaAttributeType.STRING})
op = sys.argv[1]
if op == "store":
    Secret.password_store_sync(chrome, {"application": "chrome"}, Secret.COLLECTION_DEFAULT, "Chrome Safe Storage", "fake-chrome-key", None)
    Secret.password_store_sync(other, {"service": "mail"}, Secret.COLLECTION_DEFAULT, "mail password", "fake-mail-pw", None)
elif op == "chrome":
    print(Secret.password_lookup_sync(chrome, {"application": "chrome"}, None))
elif op == "generic":
    print(Secret.password_lookup_sync(other, {"service": "mail"}, None))
time.sleep(float(sys.argv[2]) if len(sys.argv) > 2 else 0)
PY
chmod 644 /tmp/warden-is/keyring.py
check "secrets stored in the real keyring by the (trusted) browser" "as_tester /usr/libexec/warden-test/chrome /tmp/warden-is/keyring.py store"

echo "== enforce mode, prevention on"
start_daemon enforce
check "daemon ready" "grep -q 'warden ready' $LOG"
check "prevention active (fanotify permission events)" "plainlog | grep 'infostealer monitor loop started' | grep -q 'prevention=true'"
check "keyring sensor attached to the session bus" "wait_until 20 'grep -q \"watching keyring\" $LOG'"
check "ptrace_scope raised from 0 to 1" "[ \"\$(cat /proc/sys/kernel/yama/ptrace_scope)\" = 1 ]"

echo "== keyring: the browser reading its own key is fine; anything else is an alert"
before=$(count 'browser master key')
as_tester /usr/libexec/warden-test/chrome /tmp/warden-is/keyring.py chrome >/dev/null
sleep 2
check "trusted browser reads its master key: no alert" "[ \$(count 'browser master key') -eq $before ]"
mkdir -p $H/Downloads/.upd && cp /tmp/warden-is/keyring.py $H/Downloads/.upd/sync.py && chown -R tester:tester $H/Downloads/.upd
as_tester_job python3 $H/Downloads/.upd/sync.py chrome 30 >/dev/null 2>&1 &
K=$!
check "script asking the keyring for Chrome's key: alert" "wait_until 10 '[ \$(count \"browser master key\") -gt $before ]'"
check "...script killed" "wait_until 5 '! alive $K' && killed_by_sigkill $K"
check "...script quarantined" "wait_until 5 '[ ! -e $H/Downloads/.upd/sync.py ]'"

sleep 6
before=$(count 'keyring-api')
as_tester_job bash -c "python3 /tmp/warden-is/keyring.py generic; cat $H/.ssh/id_ed25519 $H/.aws/credentials > /dev/null; sleep 30" >/dev/null 2>&1 &
G=$!
check "generic keyring read + 2 credential files by one script: alert counting the keyring" "wait_until 10 '[ \$(count \"keyring-api\") -gt $before ]'"
kill $G 2>/dev/null; wait $G 2>/dev/null

echo "== prevention: the open that crosses the threshold never happens"
sleep 6
rm -rf /tmp/.loot3
as_tester_job bash -c 'mkdir -p /tmp/.loot3; for f in ~/Documents/Passwords.kdbx ~/.mozilla/firefox/*/logins.json "$HOME/.config/google-chrome/Default/Login Data" "$HOME/.config/BraveSoftware/Brave-Browser/Default/Login Data" ~/.ssh/id_ed25519 ~/.aws/credentials ~/.git-credentials; do cp "$f" /tmp/.loot3/ 2>>/tmp/.loot3.err; done; sleep 30' &
P=$!
wait_until 15 "! alive $P"
LOOT=$(ls /tmp/.loot3 2>/dev/null | wc -l)
echo "  secrets copied: $LOOT/7"
check "at most 2 stores stolen (the 3rd open was refused)" "[ $LOOT -le 2 ]"
# The process is frozen (SIGSTOP) before the kernel is even answered, so it
# never gets to print the EPERM it receives - check the outcome instead.
check "the 3rd store (Chrome) was never copied" "[ ! -e '/tmp/.loot3/Login Data' ]"
check "history records the refused open" "grep 'possible infostealer' $HIST | tail -1 | grep -q 'was refused'"
check "stealer job killed" "killed_by_sigkill $P"

sleep 6
DECOY=$(ls $H/.electrum/wallets/default_wallet 2>/dev/null)
as_tester_job bash -c "cat '$DECOY' > /tmp/.decoy-copy; sleep 30" &
D=$!
check "decoy-reading job killed" "wait_until 5 '! alive $D' && killed_by_sigkill $D"
check "...nothing was read from the decoy" "[ ! -s /tmp/.decoy-copy ]"
check "...critical alert recording the refused open" "wait_until 5 'grep \"infostealer decoy opened\" $HIST | tail -1 | grep -q \"open was refused\"'"
rm -f /tmp/.decoy-copy

sleep 6
before=$(count 'possible infostealer')
cp /usr/bin/tail /usr/libexec/warden-test/firefox
as_tester_job bash -c "/usr/libexec/warden-test/firefox -n 1 $H/.mozilla/firefox/abcd1234.default-release/logins.json $H/.mozilla/firefox/abcd1234.default-release/key4.db >/dev/null; cat $H/.ssh/id_ed25519 $H/.aws/credentials >/dev/null"
sleep 2
check "a trusted program that exits within microseconds is still identified (no alert)" "[ \$(count 'possible infostealer') -eq $before ]"
check "the user reading their own SSH key works" "as_tester cat $H/.ssh/id_ed25519 >/dev/null"

echo "== fail-safe: if Warden dies, nothing stays blocked"
kill -9 "$WARDEN"; wait "$WARDEN" 2>/dev/null
check "credential file readable within 2 s after the daemon is SIGKILLed" "timeout 2 setpriv --reuid=1500 --regid=1500 --init-groups -- cat $H/.git-credentials >/dev/null"
pkill -f warden-notify-helper 2>/dev/null

echo "== monitor mode: detect and report, never block or kill"
sleep 1
start_daemon monitor
check "no prevention in monitor mode" "plainlog | grep 'infostealer monitor loop started' | grep -q 'prevention=false'"
rm -rf /tmp/.loot4
as_tester_job bash -c 'mkdir -p /tmp/.loot4; for f in ~/Documents/Passwords.kdbx ~/.mozilla/firefox/*/logins.json "$HOME/.config/google-chrome/Default/Login Data" ~/.ssh/id_ed25519; do cp "$f" /tmp/.loot4/; done' 2>/dev/null
check "monitor mode: every copy succeeded" "[ \$(ls /tmp/.loot4 | wc -l) -eq 4 ]"
check "...but it was reported" "wait_until 5 'grep \"possible infostealer\" $HIST | tail -1 | grep -q \"monitor mode\"'"
stop_daemon

echo "== cleanup"
echo "$PTRACE_BEFORE" > /proc/sys/kernel/yama/ptrace_scope
check "ptrace_scope restored to its original value ($PTRACE_BEFORE)" "[ \"\$(cat /proc/sys/kernel/yama/ptrace_scope)\" = $PTRACE_BEFORE ]"
pkill -KILL -u 1500 2>/dev/null
rm -rf /tmp/warden-is /tmp/warden-is-dbus.pid /tmp/.loot3 /tmp/.loot3.err /tmp/.loot4 /run/user/1500 /usr/libexec/warden-test/chrome
echo
echo "RESULT (infostealer): $PASS passed, $FAIL failed"
exit $FAIL
