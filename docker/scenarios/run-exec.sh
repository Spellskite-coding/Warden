#!/bin/bash
# eBPF exec-module scenarios (S9). Needs its own kernel: run ONLY on an
# isolated test VM, never in a container sharing a host kernel (the
# sched_process_exec tracepoint is global to the kernel, so a probe loaded
# from a container would see - and in enforce mode kill - host processes).
# Run as root after setup.sh. Nothing here touches the network.
set -u
HIST=/var/lib/warden/history.jsonl
LOG=/var/log/warden-exec.log
PASS=0; FAIL=0
as_tester() { setpriv --reuid=1500 --regid=1500 --init-groups --reset-env -- "$@"; }
pass() { PASS=$((PASS + 1)); echo "  PASS  $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL  $1"; }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }
wait_until() { local t=$(( $1 * 10 )); shift; while [ $t -gt 0 ]; do eval "$1" && return 0; sleep 0.1; t=$((t - 1)); done; return 1; }
alive() { kill -0 "$1" 2>/dev/null && [ "$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null)" != "Z" ]; }
killed_by_sigkill() { wait "$1" 2>/dev/null; [ $? -eq 137 ]; }

echo "== exec module startup"
/usr/local/bin/warden-exec --config /etc/warden/config.toml >"$LOG" 2>&1 &
EXECD=$!
check "warden-exec attaches its tracepoint and reports ready" "wait_until 30 'grep -q \"exec module ready\" $LOG'"

echo "== S9: relative exec from /tmp (filename './payload')"
cp /usr/bin/sleep /tmp/payload && chown tester:tester /tmp/payload
as_tester bash -c 'cd /tmp && exec ./payload 30' &
P1=$!
check "process run as ./payload from /tmp killed (SIGKILL)" "wait_until 5 '! alive $P1' && killed_by_sigkill $P1"
check "/tmp/payload quarantined" "wait_until 5 '[ ! -e /tmp/payload ]'"

echo "== S9: fileless execution from a memfd"
as_tester perl -e '
    my $name = "x";                          # syscall() needs a writable buffer
    my $fd = syscall(319, $name, 0);         # SYS_memfd_create on x86_64
    die "memfd_create: $!" if $fd < 0;
    open(my $s, "<", "/usr/bin/sleep") or die "open: $!";
    binmode $s;
    my $data = do { local $/; <$s> };
    close $s;
    open(my $m, ">&=", $fd) or die "fdopen: $!";
    my $off = 0;                             # unbuffered: exec never flushes perl buffers
    while ($off < length $data) { my $n = syswrite($m, $data, length($data) - $off, $off); die "write: $!" unless defined $n; $off += $n; }
    exec { "/proc/self/fd/$fd" } "sleep", "30" or die "exec: $!";' &
P2=$!
check "memfd-executed process killed (SIGKILL, not a perl failure)" "wait_until 5 '! alive $P2' && killed_by_sigkill $P2"
check "recorded as fileless execution" "wait_until 5 'grep -q \"fileless execution from an anonymous memory file\" $HIST'"

echo "== legitimate executions stay untouched"
as_tester /usr/bin/sleep 3 &
P3=$!
mkdir -p /home/tester/project/tmp/bin && cp /usr/bin/sleep /home/tester/project/tmp/bin/tool && chown -R tester:tester /home/tester/project
as_tester /home/tester/project/tmp/bin/tool 3 &
P4=$!
sleep 1.5
check "/usr/bin/sleep left running" "alive $P3"
check "binary under ~/project/tmp/bin (a 'tmp' path component, not scratch space) left running" "alive $P4"
wait $P3 $P4 2>/dev/null

kill $EXECD 2>/dev/null; wait $EXECD 2>/dev/null
echo
echo "RESULT (exec): $PASS passed, $FAIL failed"
exit $FAIL
