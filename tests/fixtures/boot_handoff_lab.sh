#!/bin/sh
# Private filesystem and network namespace supplied by boot_handoff_timer.py.
# The service runs in ash. Only the watchdog worker is invoked with bash.
set -e
ns=$(readlink /proc/self/ns/net)
[ -n "${HOST_NET:-}" ] && [ "$ns" != "$HOST_NET" ] && [ -r /cold/bootlock ] || exit 80
cd /tmp

if [ "$1" = watchdog ]; then
	cut=$2
	set -- --source-only
	# Do not impose the fixture's errexit setting on the watchdog.
	set +e
	# shellcheck disable=SC1091
	. /cold/watchdog || exit 81
	# Called by _install_killswitch in the sourced watchdog.
	# shellcheck disable=SC2329
	nft() {
		if [ "$*" != 'destroy table inet surflare_boot_lock' ]; then
			command nft "$@"
			return $?
		fi
		if [ ! -f "$SURFLARE_NFT_LOCK" ]; then
			lock=missing
		elif flock -n "$SURFLARE_NFT_LOCK" true; then
			lock=free
		elif [ "$?" = 1 ]; then
			lock=busy
		else
			exit 82
		fi
		printf 'WATCHDOG release-lock %s\n' "$lock" >>watchdog.events
		if [ "$cut" = pre-remove ]; then
			echo 'WATCHDOG stopped-before-remove' >>watchdog.events
			exit 73
		fi
		command nft "$@" || exit 83
		if [ "$cut" = pre-publish ]; then
			echo 'WATCHDOG stopped-after-remove' >>watchdog.events
			exit 74
		fi
	}
	if [ "$cut" = retry ]; then
		# Call the actual routine again after the check, not a modeled handoff.
		# This routine returning is not proof of a timestamped completion.
		unset -f nft
	fi
	_install_killswitch
	exit $?
fi

arm=$1
mode=retired
[ "$arm" != vendor ] || mode=surflare
mkdir -p /etc/surflare /run/surflare /var/lock
printf 'root:x:0:0:root:/:/bin/sh\n' >/etc/passwd
printf 'root:x:0:\n' >/etc/group
export BOOTLOCK_TIMEOUT=1 SURFLARE_MODE_CONF=/etc/surflare/mode.conf
export SURFLARE_NFT_LOCK=/var/lock/zoro-exit.lock
printf 'MODE="rule"\nSESSION_MODE="%s"\n' "$mode" >"$SURFLARE_MODE_CONF"
: >service.events
: >watchdog.events
mkfifo timer.go
sample() {
	tables=$(command nft -j list tables) || exit 84
	printf 'SAMPLE %s %s\n' "$1" "$tables"
}
logger() { printf 'LOG %s\n' "$*" >>service.events; }
nft() {
	printf 'SERVICE_NFT %s\n' "$*" >>service.events
	command nft "$@"
}
clock_cs() {
	awk '{split($1, t, /[.]/); printf "%.0f\n", 100*t[1]+t[2]}' /proc/uptime
}
sleep() {
	printf 'SCHEDULE %s %s\n' "$*" "$(clock_cs)" >>service.events
	command sleep "$@" || exit 85
	printf 'SLEPT %s\n' "$(clock_cs)" >>service.events
	# Delay dispatch only AFTER the service's own real sleep has completed.
	IFS= read -r go <timer.go && [ "$go" = go ] || exit 85
	echo WAKE >>service.events
}
# shellcheck disable=SC1091
. /cold/bootlock
printf 'NET %s\n' "$ns"
sample fresh
mkdir -p /etc/rc.d /etc/init.d
ln -s /cold/bootlock /etc/init.d/surflare-bootlock
ln -s ../init.d/surflare-bootlock /etc/rc.d/S18surflare-bootlock
# shellcheck disable=SC2034  # Read by the sourced bootlock's first-arm check.
initscript=/etc/rc.d/S18surflare-bootlock
boot || exit 86
timer=$!
[ -n "$timer" ] || {
	echo 'No timer scheduled' >&2
	exit 86
}
read -r boot_id armed deadline </run/surflare-bootlock/arm || exit 86
[ "$boot_id" = "$(cat /proc/sys/kernel/random/boot_id)" ] || exit 86
printf 'ARM %s %s\n' "$armed" "$deadline"
sample armed
if [ "$arm" != vendor ]; then
	rc=0
	bash /cold/lab watchdog "$arm" || rc=$?
	case "$arm:$rc" in
	pre-remove:73 | pre-publish:74) ;;
	*)
		echo "Watchdog did not reach $arm: status=$rc" >&2
		exit 87
		;;
	esac
fi
sample before
# No watchdog runs inside the two sentinels. Kernel notifications also catch
# a write undone by a second write, or a command using an absolute nft path.
stdbuf -oL nft monitor >kernel.events 2>monitor.err &
mon=$!
i=0
while ! grep -q 'cold_probe_' kernel.events; do
	i=$((i + 1))
	if [ "$i" -gt 100 ] || ! kill -0 "$mon"; then
		cat monitor.err >&2
		exit 88
	fi
	command nft add table inet "cold_probe_$i"
	command sleep 0.03
done
command nft add table inet cold_begin
printf 'go\n' >timer.go
wait "$timer" || exit 89
command nft add table inet cold_end
i=0
while ! grep -q 'cold_end' kernel.events; do
	i=$((i + 1))
	if [ "$i" -gt 100 ] || ! kill -0 "$mon"; then
		cat monitor.err >&2
		exit 88
	fi
	command sleep 0.03
done
kill "$mon"
wait "$mon" || :
[ ! -s monitor.err ] || {
	cat monitor.err >&2
	exit 88
}
sample after
if [ "$arm" != vendor ]; then
	rc=0
	bash /cold/lab watchdog retry || rc=$?
	printf 'REAPPLY %s\n' "$rc"
	for hook in forward output; do
		listing=$(command nft -j list chain inet killswitch "$hook") || exit 90
		printf 'RULES %s %s\n' "$hook" "$listing"
	done
fi
cat service.events watchdog.events
printf 'EVENTS\n'
cat kernel.events
printf 'END-EVENTS\n'
