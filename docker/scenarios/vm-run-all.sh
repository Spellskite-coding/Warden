#!/bin/bash
# Full test campaign on an ISOLATED test VM, as root, from files already
# copied to /root/warden-test (binaries and unit-test executables are built
# elsewhere, offline). No network use of any kind. Runs, in order:
#   1. unit tests (every test executable of both workspaces), including the
#      self-scan of the shipped binaries against Warden's own YARA rules
#   2. end-to-end scenarios           (run.sh)
#   3. non-regression of past audits  (run-regression.sh)
#   4. protection-efficacy measures   (run-efficacy.sh)
#   5. eBPF exec scenarios            (run-exec.sh)
#   6. infostealer prevention, keyring sensor, ptrace (run-infostealer.sh)
#   7. systemd service + uninstall    (run-systemd.sh)
# then cleans the VM up. Anything Warden quarantined outside the test set
# is kept aside (never deleted) and listed.
set -u
T=/root/warden-test
cd "$T" || exit 1
# Enforce-mode runs raise kernel.yama.ptrace_scope (infostealer
# harden_ptrace): put the VM's own value back at the very end.
ORIGINAL_PTRACE_SCOPE=$(cat /proc/sys/kernel/yama/ptrace_scope)

reset_test_state() {
    pkill -x warden 2>/dev/null; pkill -x warden-exec 2>/dev/null
    pkill -f warden-notify-helper 2>/dev/null
    pkill -KILL -u 1500 2>/dev/null; sleep 1
    rm -rf /run/user/1500 /tmp/warden-is /usr/libexec/warden-test /var/log/warden-infostealer.log
    systemctl stop warden 2>/dev/null; rm -f /etc/systemd/system/warden.service; rm -rf /etc/systemd/system/warden.service.d; systemctl daemon-reload
    userdel -r tester 2>/dev/null
    rm -rf /home/tester /var/lib/warden /etc/warden /usr/libexec/warden-test /etc/systemd/system/foo.service /etc/systemd/system/foo.service.d \
           /usr/local/bin/warden /usr/local/bin/warden-notify-helper /usr/local/bin/warden-exec /usr/local/bin/warden-network /usr/local/bin/helper-tool \
           /root/secret.txt /tmp/stealer_kit.sh /tmp/.loot /tmp/.loot2 /tmp/rootonly /tmp/public /tmp/flood.out /tmp/kit_renamed.bin /tmp/kit.bin \
           /tmp/payload /tmp/apt /tmp/nr-rootbash /tmp/warden-copy /tmp/warden-exec-copy /tmp/uninstall.out /tmp/sdcard /tmp/arch /tmp/arch.tar \
           /tmp/warden-*-test-* /tmp/warden-scan-test-* /tmp/warden-quarantine-test-* /tmp/warden-history-test-* \
           /var/log/warden.log /var/log/warden-exec.log /var/log/warden-regression.log /var/log/warden-efficacy.log
    rm -f /etc/cron.d/nr-* /etc/cron.hourly/warden-test*.disabled /etc/cron.d/warden-test.disabled
    if id tester >/dev/null 2>&1 || [ -e /home/tester ]; then echo "  ERROR: could not reset the test state"; return 1; fi
}
reset_test_state || exit 1

# Anything quarantined that is not one of the scenarios' own files is kept
# aside before any reset can delete the quarantine directory.
keep_unexpected_quarantine() {
    local unexpected
    unexpected=$(grep -ho '"original_path":"[^"]*"' /var/lib/warden/quarantine/manifest.jsonl 2>/dev/null | cut -d'"' -f4 \
        | grep -vE '^(/home/tester/|/tmp/|/usr/local/bin/helper-tool$|/etc/cron\.d/nr-|/etc/cron\.d/warden-test|/etc/cron\.hourly/warden-test|/etc/ld\.so\.conf\.d/warden-test|/etc/udev/rules\.d/99-warden-test|/etc/apt/apt\.conf\.d/99warden-test|/etc/systemd/system/foo\.service\.d/)' || true)
    if [ -n "$unexpected" ]; then
        mkdir -p /root/warden-test-unexpected-quarantine && cp -a /var/lib/warden/quarantine/. /root/warden-test-unexpected-quarantine/
        echo "  WARNING: Warden quarantined files outside the test set - kept in /root/warden-test-unexpected-quarantine:"
        echo "$unexpected" | sed 's/^/    /'
    fi
}
export -f keep_unexpected_quarantine


install -m 755 "$T"/bin/warden "$T"/bin/warden-notify-helper "$T"/bin/warden-exec "$T"/bin/warden-network /usr/local/bin/
bash "$T/setup.sh"
install -m 644 "$T/test-config.toml" /etc/warden/config.toml

echo "######## 1. unit tests (built offline elsewhere, executed here)"
U_FAIL=0
export WARDEN_SELF_SCAN=/usr/local/bin/warden:/usr/local/bin/warden-notify-helper:/usr/local/bin/warden-exec:/usr/local/bin/warden-network:$T/bin/warden-gui
for exe in "$T"/tests/*; do
    out=$("$exe" --test-threads=2 2>&1); rc=$?
    summary=$(echo "$out" | grep -E '^test result' | tail -1)
    printf '  %-38s %s\n' "$(basename "$exe" | sed 's/-[0-9a-f]\{16\}$//')" "${summary:-no tests}"
    if [ $rc -ne 0 ]; then U_FAIL=$((U_FAIL + 1)); echo "$out" | grep -E 'FAILED|panicked' | head -5 | sed 's/^/      /'; fi
done
echo "  self-scan of the shipped binaries:"
"$T"/tests/warden_yara-* shipped_binaries_do_not_match_builtin_rules --nocapture 2>&1 | grep -E 'test result|matches|skipping' | sed 's/^/    /'
rm -rf /tmp/warden-*-test-* 2>/dev/null

echo "######## 2. end-to-end scenarios"
bash "$T/run.sh"; R2=$?
pkill -x warden 2>/dev/null; sleep 1
echo "######## 3. non-regression"
bash "$T/run-regression.sh"; R3=$?
pkill -x warden 2>/dev/null; sleep 1
echo "######## 4. protection efficacy (measurements)"
bash "$T/run-efficacy.sh"
pkill -x warden 2>/dev/null; sleep 1
echo "######## 5. eBPF exec scenarios"
bash "$T/run-exec.sh"; R5=$?
echo "######## 6. infostealer prevention, keyring sensor, ptrace hardening"
bash "$T/run-infostealer.sh"; R6=$?
pkill -x warden 2>/dev/null; pkill -f warden-notify-helper 2>/dev/null; sleep 1
keep_unexpected_quarantine
echo "######## 7. systemd service, set-mode, sandbox, uninstall"
bash "$T/run-systemd.sh"; R7=$?

echo "######## cleanup"
keep_unexpected_quarantine
reset_test_state && echo "  cleanup done"
echo "$ORIGINAL_PTRACE_SCOPE" > /proc/sys/kernel/yama/ptrace_scope
echo "  kernel.yama.ptrace_scope restored to $(cat /proc/sys/kernel/yama/ptrace_scope) (was $ORIGINAL_PTRACE_SCOPE before the campaign)"
echo "######## overall: unit=$U_FAIL e2e=$R2 regression=$R3 exec=$R5 infostealer=$R6 systemd=$R7 (failures per suite)"
