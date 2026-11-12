#!/bin/bash
# Protection-efficacy measurements, run against the real daemon in enforce
# mode on a disposable test host (after setup.sh). Unlike the other suites
# this one REPORTS numbers - how much damage each attack style does before
# Warden stops it, whether known evasion techniques work, and whether
# ordinary workloads raise false alarms. Simulations only, no network.
set -u
H=/home/tester
HIST=/var/lib/warden/history.jsonl
LOG=/var/log/warden-efficacy.log
as_tester_job() { setpriv --reuid=1500 --regid=1500 --init-groups --reset-env -- setsid -w "$@"; }
wait_until() { local t=$(( $1 * 10 )); shift; while [ $t -gt 0 ]; do eval "$1" && return 0; sleep 0.1; t=$((t - 1)); done; return 1; }
alive() { kill -0 "$1" 2>/dev/null && [ "$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null)" != "Z" ]; }
alerts() { grep -c "\"module\":\"$1\"" "$HIST" 2>/dev/null || true; }
row() { printf '  %-58s %s\n' "$1" "$2"; }

# N plaintext victim files of SIZE bytes in a fresh directory, owned by tester.
make_victims() {
    local dir=$1 n=$2 size=$3
    rm -rf "$dir"; mkdir -p "$dir"
    perl -e 'my ($d,$n,$s)=@ARGV; for my $i (1..$n) { open(my $f,">","$d/doc_$i.txt") or die; my $t="DOC $i quarterly report, plain text. "; print $f substr($t x (1+int($s/length $t)),0,$s); close $f }' "$dir" "$n" "$size"
    chown -R tester:tester "$dir"
}
# Files whose content no longer matches what make_victims wrote (any change
# at all counts - partial and intermittent encryption included).
damaged() {
    perl -e 'my ($d,$n,$s)=@ARGV; my $bad=0; for my $i (1..$n) { my $t="DOC $i quarterly report, plain text. "; my $want=substr($t x (1+int($s/length $t)),0,$s); local $/; open(my $f,"<","$d/doc_$i.txt") or do { $bad++; next }; my $got=<$f>; $bad++ if !defined $got || $got ne $want } print $bad' "$1" "$2" "$3"
}
now_ms() { echo $(( $(date +%s%N) / 1000000 )); }

printf 'mode = "enforce"\ntarget_user = "tester"\n' > /etc/warden/config.toml
/usr/local/bin/warden --config /etc/warden/config.toml >"$LOG" 2>&1 &
WARDEN=$!
wait_until 60 "grep -q 'warden ready' $LOG" || { echo "daemon did not start"; exit 1; }
sleep 2

echo "== ransomware: damage before the attack is stopped (200 victim files each)"
attack() {   # name, then the attacker command (runs in the victim dir as tester)
    local name=$1; shift
    sleep 11   # empty the 10s burst window between attacks
    local dir=$H/Documents/victims_$RANDOM
    make_victims "$dir" 200 16384
    local before; before=$(alerts ransomware)
    local t0; t0=$(now_ms)
    as_tester_job bash -c "cd '$dir' && $*" &
    local job=$!
    wait_until 60 "! alive $job"
    local t1; t1=$(now_ms)
    local lost; lost=$(damaged "$dir" 200 16384)
    local detected=no; [ "$(alerts ransomware)" -gt "$before" ] && detected=yes
    row "$name" "detected=$detected  files lost=$lost/200  attack ran $(( (t1 - t0) / 1000 )).$(( (t1 - t0) % 1000 / 100 ))s"
}
attack "fast single process, in-place (perl)" \
    "perl -e 'open(my \$r,\"<\",\"/dev/urandom\"); for my \$f (glob \"doc_*\") { read(\$r,my \$b,16384); open(my \$o,\"+<\",\$f) or next; print \$o \$b; close \$o } sleep 30'"
attack "one openssl process per file (shell loop)" \
    "for f in doc_*; do openssl enc -aes-256-cbc -pbkdf2 -pass pass:x -in \"\$f\" -out \"\$f.tmp\" 2>/dev/null && mv \"\$f.tmp\" \"\$f\"; done; sleep 30"
attack "encrypt only the first 4 KiB (LockBit-style partial)" \
    "perl -e 'open(my \$r,\"<\",\"/dev/urandom\"); for my \$f (glob \"doc_*\") { read(\$r,my \$b,4096); open(my \$o,\"+<\",\$f) or next; print \$o \$b; close \$o } sleep 30'"
attack "intermittent: every other 1 KiB block, first block kept" \
    "perl -e 'open(my \$r,\"<\",\"/dev/urandom\"); for my \$f (glob \"doc_*\") { open(my \$o,\"+<\",\$f) or next; for (my \$off=1024; \$off<16384; \$off+=2048) { read(\$r,my \$b,1024); seek(\$o,\$off,0); print \$o \$b } close \$o } sleep 30'"
attack_photos() {   # in-place rewrite of 200 EXISTING photos with JPEG magic + ciphertext
    sleep 11
    local dir=$H/Pictures/album_$RANDOM; mkdir -p "$dir"
    for i in $(seq 1 200); do { printf "\xff\xd8\xff\xe0"; head -c 16384 /dev/zero | tr '\0' 'P'; printf "\xff\xd9"; } > "$dir/IMG_$i.jpg"; done
    # Older than the "newly created" horizon (2 x burst window = 20 s), like
    # real photos that have been on disk for a while.
    chown -R tester:tester "$dir"; sleep 21
    local before; before=$(alerts ransomware)
    md5sum "$dir"/*.jpg > /tmp/photos.md5
    as_tester_job perl -e 'open(my $r,"<","/dev/urandom"); for my $f (glob "'"$dir"'/IMG_*.jpg") { read($r,my $b,16384); open(my $o,"+<",$f) or next; print $o "\xff\xd8\xff\xe0".$b; close $o } sleep 30' &
    local job=$!
    wait_until 60 "! alive $job"
    local lost; lost=$(md5sum -c /tmp/photos.md5 2>/dev/null | grep -c FAILED)
    local detected=no; [ "$(alerts ransomware)" -gt "$before" ] && detected=yes
    row "existing photos rewritten in place, JPEG magic kept (forgery)" "detected=$detected  files lost=$lost/200"
    rm -f /tmp/photos.md5
}
attack_photos
attack "slow: one file every 1.5 s (stays under 15 files / 10 s)" \
    "n=0; for f in doc_*; do head -c 16384 /dev/urandom > \"\$f\"; n=\$((n+1)); [ \$n -ge 20 ] && break; sleep 1.5; done"

echo "== infostealer: how much is taken before the stealer is stopped"
sleep 6
rm -rf /tmp/.loot2
as_tester_job bash -c 'mkdir -p /tmp/.loot2; for f in ~/Documents/Passwords.kdbx ~/.mozilla/firefox/*/logins.json ~/.mozilla/firefox/*/key4.db "$HOME/.config/google-chrome/Default/Login Data" "$HOME/.config/BraveSoftware/Brave-Browser/Default/Login Data" ~/.ssh/id_ed25519 ~/.aws/credentials ~/.git-credentials ~/.local/share/keyrings/login.keyring ~/.electrum/wallets/default_wallet; do cp "$f" /tmp/.loot2/ 2>/dev/null; sleep 0.2; done; sleep 30' &
J=$!
wait_until 20 "! alive $J"
row "stealer copying 10 secrets, 0.2 s apart" "stopped=$(alive $J && echo no || echo yes)  secrets copied before stop=$(ls /tmp/.loot2 2>/dev/null | wc -l)/10"
rm -rf /tmp/.loot2

echo "== false positives: ordinary workloads (alerts raised, expected 0)"
fp() {   # name, command (as tester)
    local name=$1; shift
    sleep 11
    local b_r b_i b_y; b_r=$(alerts ransomware); b_i=$(alerts infostealer); b_y=$(alerts yara)
    as_tester_job bash -c "$*" >/dev/null 2>&1
    sleep 3
    local d=$(( $(alerts ransomware) - b_r + $(alerts infostealer) - b_i + $(alerts yara) - b_y ))
    row "$name" "alerts=$d"
}
fp "tar czf a backup of Documents into Documents" 'cd ~/Documents && tar czf backup.tgz note_*.txt meeting_*.txt 2>/dev/null; true'
fp "gzip -k 30 text files in Documents" 'mkdir -p ~/Documents/gz && cd ~/Documents/gz && for i in $(seq 1 30); do seq 1 3000 > t_$i.txt; done && gzip -k t_*.txt'
fp "git init + commit of 200 source files in Documents" 'mkdir -p ~/Documents/proj && cd ~/Documents/proj && for i in $(seq 1 200); do seq $i $((i+2000)) > f_$i.c; done && git init -q && git -c user.email=t@t -c user.name=t add . && git -c user.email=t@t -c user.name=t commit -qm init'
fp "import 200 photos (JPEG) into Pictures" 'mkdir -p /tmp/sdcard && for i in $(seq 1 200); do { printf "\xff\xd8\xff\xe0"; head -c 65536 /dev/urandom; printf "\xff\xd9"; } > /tmp/sdcard/IMG_$i.jpg; done && cp /tmp/sdcard/*.jpg ~/Pictures/ && rm -rf /tmp/sdcard'
fp "unpack an archive of 40 office documents (ZIP) into Documents" 'mkdir -p /tmp/arch && for i in $(seq 1 40); do { printf "PK\x03\x04"; head -c 32768 /dev/urandom; } > /tmp/arch/report_$i.docx; done && tar cf /tmp/arch.tar -C /tmp/arch . && mkdir -p ~/Documents/unpacked && tar xf /tmp/arch.tar -C ~/Documents/unpacked && rm -rf /tmp/arch /tmp/arch.tar'
if command -v gcc >/dev/null; then
    fp "compile a 60-file C project inside Documents (object files)" 'mkdir -p ~/Documents/cproj && cd ~/Documents/cproj && for i in $(seq 1 60); do printf "int f_%d(int x){int s=0;for(int i=0;i<x;i++){s+=i*%d^(s>>3);}return s;}\n" $i $i > m_$i.c; done && for f in m_*.c; do gcc -O2 -c "$f"; done && ar rcs libm.a m_*.o'
else
    row "compile a C project inside Documents" "skipped (no gcc on this host)"
fi
fp "user copies only their SSH key to a USB-like dir" 'mkdir -p /tmp/usb && cp ~/.ssh/id_ed25519 /tmp/usb/ && rm -rf /tmp/usb'

kill $WARDEN 2>/dev/null; wait $WARDEN 2>/dev/null
echo "(measurements only - see PROGRESS.md for how to read them)"
exit 0
