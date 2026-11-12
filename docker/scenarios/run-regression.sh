#!/bin/bash
# Non-regression suite: replays, against the real daemon in enforce mode,
# the proofs of concept of every bypass found by earlier audits (see
# PROGRESS.md) plus the bugs fixed since. Each one must stay fixed.
# Simulations only (fake files, random bytes, EICAR) - never real malware,
# no network. Run as root on a disposable test host after setup.sh.
set -u
H=/home/tester
HIST=/var/lib/warden/history.jsonl
QDIR=/var/lib/warden/quarantine
LOG=/var/log/warden-regression.log
PASS=0; FAIL=0
as_tester() { setpriv --reuid=1500 --regid=1500 --init-groups --reset-env -- "$@"; }
as_tester_job() { setpriv --reuid=1500 --regid=1500 --init-groups --reset-env -- setsid -w "$@"; }
pass() { PASS=$((PASS + 1)); echo "  PASS  $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL  $1"; }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }
wait_until() { local t=$(( $1 * 10 )); shift; while [ $t -gt 0 ]; do eval "$1" && return 0; sleep 0.1; t=$((t - 1)); done; return 1; }
alive() { kill -0 "$1" 2>/dev/null && [ "$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null)" != "Z" ]; }
hist() { grep -c "$1" "$HIST" 2>/dev/null || true; }
ransom_count() { grep -c '"module":"ransomware"' "$HIST" 2>/dev/null || true; }
yara_count() { grep -c '"module":"yara"' "$HIST" 2>/dev/null || true; }
EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
CRON_LINE='* * * * * root /tmp/.x/run'

printf 'mode = "enforce"\ntarget_user = "tester"\n' > /etc/warden/config.toml
/usr/local/bin/warden --config /etc/warden/config.toml >"$LOG" 2>&1 &
WARDEN=$!
echo "== daemon"
check "daemon ready" "wait_until 60 'grep -q \"warden ready\" $LOG'"
sleep 2

echo "== NR: XDG user-dirs pointing Downloads at / is refused (audit: scope escalation)"
check "root resolution refused, safe default used" "grep -q 'resolved to the filesystem root' $LOG"

echo "== NR: package-manager spoofing (audit: 'cp /bin/sleep /tmp/apt')"
cp /usr/bin/sleep /tmp/apt && /tmp/apt 30 &
SPOOF=$!
sleep 0.5
printf '%s\n' "$CRON_LINE" > /etc/cron.d/nr-spoof
check "cron drop quarantined despite a decoy 'apt' running from /tmp" "wait_until 10 '[ ! -e /etc/cron.d/nr-spoof ]'"
kill $SPOOF 2>/dev/null; wait $SPOOF 2>/dev/null; rm -f /tmp/apt

echo "== NR: unprivileged real package manager kept busy (audit: is_active without uid check)"
as_tester bash -c 'end=$((SECONDS + 6)); while [ $SECONDS -lt $end ]; do apt list --installed >/dev/null 2>&1; done' &
LOOP=$!
sleep 1
printf '%s\n' "$CRON_LINE" > /etc/cron.d/nr-unpriv
check "cron drop quarantined while a non-root user runs the real apt in a loop" "wait_until 10 '[ ! -e /etc/cron.d/nr-unpriv ]'"
wait $LOOP 2>/dev/null

echo "== NR: empty-first-write (audit: IN_CREATE before content committed an empty baseline)"
: > /etc/cron.d/nr-empty; sleep 0.3; printf '%s\n' "$CRON_LINE" >> /etc/cron.d/nr-empty
check "file created empty then filled is still treated as new and quarantined" "wait_until 10 '[ ! -e /etc/cron.d/nr-empty ]'"

echo "== NR: fork-per-file spread over 6 directories (audit: per-pid and per-dir counters both evaded)"
before=$(ransom_count)
as_tester_job bash -c 'for d in Documents Desktop Downloads Pictures Videos Music; do for i in 1 2 3 4 5 6 7 8; do head -c 16384 /dev/urandom > ~/$d/nr_spread_$i.bin; done; done; sleep 20' &
SPREAD=$!
check "48 files / 6 dirs / one process each: detected" "wait_until 15 '[ \$(ransom_count) -gt $before ]'"
check "...and the driving script stopped" "wait_until 5 '! alive $SPREAD'"

echo "== NR: burst in a never-baselined directory (external audit: no-baseline bypass)"
sleep 11
before=$(ransom_count)
as_tester_job bash -c 'mkdir -p ~/Documents/fresh_dir; for i in $(seq 1 20); do head -c 16384 /dev/urandom > ~/Documents/fresh_dir/f_$i.enc; done; sleep 20' &
FRESH=$!
check "20 files in a fresh subdirectory: detected" "wait_until 15 '[ \$(ransom_count) -gt $before ]'"
kill $FRESH 2>/dev/null; wait $FRESH 2>/dev/null

echo "== NR: plaintext header prefixed to the ciphertext (audit: offset-0-only entropy sample)"
sleep 11
before=$(ransom_count)
as_tester_job perl -e 'open(my $r, "<", "/dev/urandom"); for my $i (1..25) { open(my $f, ">", "$ENV{HOME}/Documents/hdr_$i.dat") or die; print $f ("HEADER plain text " x 230); read($r, my $buf, 16384); print $f $buf; close $f; } sleep 20' &
HDR=$!
check "header + ciphertext files: detected" "wait_until 15 '[ \$(ransom_count) -gt $before ]'"
check "...process killed" "wait_until 5 '! alive $HDR'"

echo "== NR: forged container signatures (audit: ZIP magic over ciphertext exempted everything)"
sleep 11
before=$(ransom_count)
as_tester_job perl -e 'open(my $r, "<", "/dev/urandom"); for my $i (1..60) { open(my $f, ">", "$ENV{HOME}/Documents/forged_$i.docx") or die; print $f "PK\x03\x04"; read($r, my $buf, 16384); print $f $buf; close $f; } sleep 20' &
FORGE=$!
check "60 'docx' that are ZIP magic + ciphertext, one process: detected" "wait_until 15 '[ \$(ransom_count) -gt $before ]'"
check "...process killed" "wait_until 5 '! alive $FORGE'"

echo "== NR: overlong path (SAST WD-01: ENAMETOOLONG made quarantine silently fail)"
L=$(printf 'a%.0s' $(seq 1 200))
as_tester bash -c "mkdir -p ~/Downloads/$L/$L && printf '%s' '$EICAR' > ~/Downloads/$L/$L/payload.com"
check "EICAR under a >400-byte path quarantined" "wait_until 10 '[ ! -e $H/Downloads/$L/$L/payload.com ]'"

echo "== NR: Warden's own binaries are not detected by Warden (self-detection, Nov 12)"
before=$(yara_count)
as_tester cp /usr/local/bin/warden "$H/Downloads/warden-copy"
cp /usr/local/bin/warden /tmp/warden-copy
[ -e /usr/local/bin/warden-exec ] && cp /usr/local/bin/warden-exec /tmp/warden-exec-copy
sleep 3
check "copies of the warden binaries in watched dirs: no YARA hit" "[ \$(yara_count) -eq $before ]"
check "...and left in place" "[ -e $H/Downloads/warden-copy ] && [ -e /tmp/warden-copy ]"
rm -f "$H/Downloads/warden-copy" /tmp/warden-copy /tmp/warden-exec-copy

echo "== NR: file and socket permissions (review: world-readable history/quarantine)"
check "history 0600" "[ \"\$(stat -c %a $HIST)\" = 600 ]"
check "quarantine dir 0700" "[ \"\$(stat -c %a $QDIR)\" = 700 ]"
check "control socket 0600, owned by the protected user" "[ \"\$(stat -c '%a %U' /run/warden/control.sock)\" = '600 tester' ]"
HP=$(find $H/Documents -mindepth 2 -maxdepth 2 -name '*.csv' | head -1)
check "honeypot owned by the protected user, 0644 (else user-level ransomware can't even write it)" "[ -n '$HP' ] && [ \"\$(stat -c '%a %U' '$HP')\" = '644 tester' ]"

kill $WARDEN 2>/dev/null; wait $WARDEN 2>/dev/null
rm -f /etc/cron.d/nr-*
echo
echo "RESULT (non-regression): $PASS passed, $FAIL failed"
exit $FAIL
