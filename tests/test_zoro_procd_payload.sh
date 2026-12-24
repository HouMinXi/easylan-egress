#!/usr/bin/env bash
# Validate the service through upstream rc.common/procd.sh, not shell stubs
# that mistake function names for procd's actual JSON publication.
set -u
cd "$(dirname "$0")/.." || exit 1
FIXTURE=tests/fixtures/openwrt-procd
SUT=${SUT:-router/services/procd/zoro-xray}
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/root/etc/init.d" "$T/root/lib/functions" "$T/root/usr/share/libubox" "$T/root/bin" "$T/root/var/lock"
cp "$SUT" "$T/root/etc/init.d/zoro-xray"
base64 -d "$FIXTURE/upstream.tar.base64" >"$T/upstream.tar" || exit 1
tar -xf "$T/upstream.tar" -C "$T/root"
for cmd in ifstatus jsonfilter logger ubus jshn flock tr; do
	cp "$FIXTURE/$cmd" "$T/root/bin/$cmd"
	chmod 755 "$T/root/bin/$cmd"
done
# The reload hook must publish whether or not an instance is currently running.
# This reports "not running" so a reintroduced preflight fails the reload cases
# instead of passing because nothing asked.
cat >"$T/root/bin/service_running" <<'RUNNING'
#!/bin/sh
printf '%s %s\n' "$@" >>"$RUNNING_LOG"
exit 1
RUNNING
chmod 755 "$T/root/bin/service_running"
if command -v busybox >/dev/null 2>&1; then
	PROCD_SHELL=("$(command -v busybox)" sh)
elif command -v bash >/dev/null 2>&1; then
	PROCD_SHELL=("$(command -v bash)")
else
	printf 'FAIL: need busybox ash or bash to run the procd fixture\n' >&2
	exit 1
fi
pass=0
fail=0
run() {
	local label=$1 action=$2 up=$3 requested=$4 expected_calls=${5:-1} wan=${6:-wan} running=${7:-true}
	local work="$T/$label"
	mkdir -p "$work"
	printf '%s\n' "$up" >"$work/up"
	printf '%s' "$requested" >"$work/requested"
	sed "s|/etc/zoro-exit.requested|$work/requested|g; s|/var/lock/zoro-exit.lock|$work/reload.lock|g; s|WAN_INTERFACE=wan|WAN_INTERFACE=$wan|g" "$SUT" >"$T/root/etc/init.d/zoro-xray"
	: >"$work/ubus.log"
	: >"$work/ifstatus.log"
	: >"$work/jsonfilter.log"
	IPKG_INSTROOT="$T/root" PATH="$T/root/bin:/usr/bin:/bin" \
		UP_QUEUE="$work/up" \
		UBUS_LOG="$work/ubus.log" IFSTATUS_LOG="$work/ifstatus.log" \
		JSONFILTER_LOG="$work/jsonfilter.log" RUNNING_LOG="$work/running.log" \
		RUNNING_STATE="$running" LOGGER_LOG=/dev/null \
		timeout -k 2 20 "${PROCD_SHELL[@]}" "$T/root/etc/rc.common" "$T/root/etc/init.d/zoro-xray" "$action" \
		>"$work/out" 2>&1
	local rc=$?
	python3 - "$label" "$action" "$up" "$requested" "$expected_calls" "$wan" "$rc" "$work" <<'PY'
import json
import os
import pathlib
import sys
label, action, up, requested, expected_calls, wan, rc, work = sys.argv[1:]
lines = pathlib.Path(work, 'ubus.log').read_text().splitlines()
errors = []
admitted = requested == 'on'
if rc != '0':
    errors.append(f'rc={rc}')
payloads = []
for line in lines:
    record = json.loads(line)
    if record['args'][:2] != ['call', 'service'] or record['args'][2] not in ('set', 'list'):
        errors.append('unexpected ubus request')
    if record['args'][2] == 'set':
        payloads.append(record['payload'])
if len(payloads) != int(expected_calls):
    errors.append(f'ubus calls {len(payloads)} != {expected_calls}')
for payload in payloads:
    instances = payload.get('instances', {})
    admitted = requested == 'on'
    if admitted and list(instances) != ['instance1']:
        errors.append(f'expected instance1 registration, got {list(instances)}')
    if not admitted and instances:
        errors.append('off or unset request registered an instance')
    for instance in instances.values():
        if instance.get('command') != ['/usr/local/bin/xray', 'run', '-config', '/etc/zoro-n100-primary.json']:
            errors.append('wrong Xray command')
        if instance.get('respawn') != ['3600', '5', '5']:
            errors.append('respawn policy differs from the restart contract')
        if instance.get('stdout') is not True:
            errors.append('stdout is not forwarded to procd logging')
        if instance.get('stderr') is not True:
            errors.append('stderr is not forwarded to procd logging')
    expected_trigger = [
        'interface.*',
        ['if', ['eq', 'interface', wan], ['run_script', '/etc/init.d/zoro-xray', 'reload']],
        1000,
    ]
    if payload.get('triggers', []) != [expected_trigger]:
        errors.append('trigger array differs from the exact WAN interface trigger')
readiness_counts = {
    tool: len(pathlib.Path(work, f'{tool}.log').read_text().splitlines())
    for tool in ('ifstatus', 'jsonfilter')
}
if action == 'start' and sum(readiness_counts.values()):
    errors.append(f'WAN readiness queried during start: {readiness_counts}')
if errors:
    print(f'FAIL: {label}: ' + '; '.join(errors))
    sys.exit(1)
print(f'PASS: {label} publishes the expected procd payload')
PY
	rc=$?
	if [ "$rc" -eq 0 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); fi
}
run start-up start true on
run start-down start false on
run start-off start true off
run start-unset start true ''
# start/reload do not query WAN ifstatus here; WAN transitions on reload are
# tested in test_zoro_boot_readiness.sh. Keep these two without fake transitions.
run start-window start false on 1
run start-window-down start false on 1
run start-wan6 start true on 1 wan6
run reload-up reload true on
run reload-down reload false on
run reload-off reload true off 0 0
run reload-unset reload true '' 0 0
run reload-stopped reload true on 1 wan false
run reload-window reload "$(printf 'false\\ntrue')" on 1

# The reload hook must survive a lock path it cannot use. Each case must return
# 0, publish nothing, and say why: the alternative is a hook that hangs inside
# procd's service lock or dies on a redirection error.
run_lock_case() {
	local label=$1 kind=$2 work rc sets
	work="$T/$label"
	mkdir -p "$work"
	printf '%s' on >"$work/requested"
	sed "s|/etc/zoro-exit.requested|$work/requested|g; s|/var/lock/zoro-exit.lock|$work/lock|g" \
		"$SUT" >"$T/root/etc/init.d/zoro-xray"
	case $kind in
	fifo) mkfifo "$work/lock" ;;
	directory) mkdir -p "$work/lock" ;;
	missing) sed -i "s|$work/lock|$work/absent/lock|" "$T/root/etc/init.d/zoro-xray" ;;
	esac
	: >"$work/ubus.log"
	: >"$work/logger.log"
	IPKG_INSTROOT="$T/root" PATH="$T/root/bin:/usr/bin:/bin" \
		UBUS_LOG="$work/ubus.log" JSONFILTER_LOG=/dev/null LOGGER_LOG="$work/logger.log" \
		timeout -k 2 10 "${PROCD_SHELL[@]}" "$T/root/etc/rc.common" \
		"$T/root/etc/init.d/zoro-xray" reload >"$work/out" 2>&1
	rc=$?
	sets=$(grep -c '"args": \["call", "service", "set"\]' "$work/ubus.log" 2>/dev/null || true)
	if [ "$rc" -eq 0 ] && [ "$sets" -eq 0 ] && grep -q 'zoro-xray' "$work/logger.log"; then
		printf 'PASS: reload leaves the instance alone on a %s lock path\n' "$kind"
		pass=$((pass + 1))
	else
		printf 'FAIL: reload with a %s lock path rc=%s sets=%s log=%s\n' \
			"$kind" "$rc" "$sets" "$(cat "$work/logger.log")"
		fail=$((fail + 1))
	fi
}
run_lock_case lock-fifo fifo
run_lock_case lock-directory directory
run_lock_case lock-missing-dir missing

run_fifo_state() {
	local work="$T/fifo-state" rc
	mkdir -p "$work"
	mkfifo "$work/requested"
	sed "s|/etc/zoro-exit.requested|$work/requested|g; s|/var/lock/zoro-exit.lock|$work/reload.lock|g" "$SUT" >"$T/root/etc/init.d/zoro-xray"
	: >"$work/ubus.log"
	IPKG_INSTROOT="$T/root" PATH="$T/root/bin:/usr/bin:/bin" \
		UBUS_LOG="$work/ubus.log" IFSTATUS_LOG="$work/ifstatus.log" \
		JSONFILTER_LOG="$work/jsonfilter.log" LOGGER_LOG=/dev/null \
		timeout -k 1 3 "${PROCD_SHELL[@]}" "$T/root/etc/rc.common" "$T/root/etc/init.d/zoro-xray" start \
		>"$work/out" 2>&1
	rc=$?
	if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
		printf 'FAIL: non-regular FIFO request blocked start_service (rc=%s)\n' "$rc"
		fail=$((fail + 1))
		return
	fi
	if [ "$rc" -ne 0 ]; then
		printf 'FAIL: non-regular FIFO request returned rc=%s\n' "$rc"
		fail=$((fail + 1))
		return
	fi
	if python3 - "$work/ubus.log" <<'PY'; then
import json
import pathlib
import sys
records = [json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()]
if len(records) != 1 or records[0]['payload'].get('instances') != {}:
    raise SystemExit('FIFO request did not publish one empty instance set')
PY
		printf 'PASS: non-regular FIFO request returns without blocking and publishes no instance\n'
		pass=$((pass + 1))
	else
		printf 'FAIL: non-regular FIFO request published an unexpected payload\n'
		fail=$((fail + 1))
	fi
}
run_fifo_state
printf 'RESULT: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] && [ "$pass" -eq 17 ]
