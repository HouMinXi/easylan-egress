#!/bin/sh
# Record what the WAN NIC looked like at the instant it lost carrier.
#
# Why: on 2026-12-05 the household lost foreign access for ten minutes.  The
# watchdog reported "Zoro uplink down", which is true but one layer too high:
# the real event was seven eth0 link drops in twenty minutes (igc 0000:01:00.0
# NIC Link is Down, 3.4-6.8 s each), each one forcing PPPoE to re-dial and both
# proxy paths to re-establish.  The alert named the tunnel because that is what
# it probes.  Nothing on the box recorded the counter state at the moment the
# link went, so the next question -- cable and connector, or driver and
# firmware -- could not be answered after the fact.  This collector answers it
# before the numbers are lost.
#
# It only observes: it reads sysfs and runs ethtool in query mode.  It never
# resets, renegotiates or bounces the interface, because a link bounce during an
# unrelated download is a worse fault than the one being measured.  Nothing
# here is on the forwarding path; if it dies the router is unaffected.
#
# Counters are cumulative per driver load and some reset on link change, so the
# useful comparison is the state shortly BEFORE the drop against the state after
# recovery.  The pre-drop sample is therefore taken on a rolling basis into
# tmpfs while the link is healthy and only moved into the episode directory when
# a flap actually happens; flash is written on events, not on a timer.
#
# Bounds, so a flapping port cannot fill the overlay:
#   MAX_EPISODES    full snapshots kept (oldest pruned, count-only lines remain)
#   RETENTION_DAYS  snapshots older than this are deleted
#   BURST_LIMIT     episodes per hour that still get a full snapshot; beyond it
#                   only the index line is written, so a storm stays countable
#
# Usage: surflare_flap_forensics.sh [--foreground] [--selftest]
#   --foreground  poll until killed (what procd runs)
#   --selftest    take one snapshot now, report what was captured, exit
# Exit: 0 on success or a clean stop, 1 when it could not start.
set -u

IFACE=${IFACE:-eth0}
SYSFS=${SYSFS:-/sys/class/net}
STATE_DIR=${STATE_DIR:-/etc/surflare/flaps}
STAGE_PARENT=${STAGE_PARENT:-/tmp}
STAGE_DIR=
MAX_EPISODES=${MAX_EPISODES:-40}
RETENTION_DAYS=${RETENTION_DAYS:-7}
MAX_INDEX_ROWS=${MAX_INDEX_ROWS:-10000}
BURST_LIMIT=${BURST_LIMIT:-20}
UP_SNAPSHOT_SECS=${UP_SNAPSHOT_SECS:-60}
RUN_SECONDS=${RUN_SECONDS:-0}

MODE=foreground
case "${1:-}" in
--foreground) MODE=foreground ;;
--selftest) MODE=selftest ;;
"") MODE=foreground ;;
*)
	echo "usage: $0 [--foreground|--selftest]" >&2
	exit 1
	;;
esac

INDEX="$STATE_DIR/index.tsv"
BEFORE=

fail() {
	printf 'flap-forensics: %s\n' "$*" >&2
	return 1
}

# Normalize decimal limits before arithmetic or pruning can alter evidence.
valid_limit() {
	_setting=$1
	_value=$2
	_max=$3
	case "$_value" in
	'' | *[!0-9]*)
		fail "invalid $_setting=$_value (expected nonnegative integer)"
		return 1
		;;
	esac
	while [ "${_value#0}" != "$_value" ]; do
		_value=${_value#0}
	done
	_value=${_value:-0}
	if [ "${#_value}" -gt "${#_max}" ] ||
		! [ "$_value" -le "$_max" ] 2>/dev/null; then
		fail "invalid $_setting=$_value (maximum $_max)"
		return 1
	fi
	printf '%s\n' "$_value"
}

validate_limits() {
	MAX_EPISODES=$(valid_limit MAX_EPISODES "$MAX_EPISODES" 2147483647) || return 1
	RETENTION_DAYS=$(valid_limit RETENTION_DAYS "$RETENTION_DAYS" 24855) || return 1
	MAX_INDEX_ROWS=$(valid_limit MAX_INDEX_ROWS "$MAX_INDEX_ROWS" 2147483647) || return 1
	BURST_LIMIT=$(valid_limit BURST_LIMIT "$BURST_LIMIT" 2147483647) || return 1
	UP_SNAPSHOT_SECS=$(valid_limit UP_SNAPSHOT_SECS "$UP_SNAPSHOT_SECS" 2147483647) || return 1
	RUN_SECONDS=$(valid_limit RUN_SECONDS "$RUN_SECONDS" 2147483647) || return 1
}

# Keep the command output separate from shell redirection failures. A fixed
# pathname in /tmp is not a private scratch directory.
prepare_stage() {
	_umask=$(umask)
	umask 077
	STAGE_DIR=$(mktemp -d "$STAGE_PARENT/flap-forensics.XXXXXX") || {
		umask "$_umask"
		fail "cannot create a private scratch directory"
		return 1
	}
	umask "$_umask"
	BEFORE="$STAGE_DIR/before.txt"
	trap 'rm -f -- "$STAGE_DIR/before.txt" "$STAGE_DIR/down.txt" "$STAGE_DIR/after.txt"; rmdir -- "$STAGE_DIR"' 0
	trap 'exit 0' INT TERM HUP
}

now() { date +%s; }

iso() { date -d "@$1" '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || printf '@%s' "$1"; }

# Only a clean 0 or 1 establishes link state. Failed reads are unknown.
carrier() {
	case "$(cat "$SYSFS/$IFACE/carrier" 2>/dev/null)" in
	0) echo 0 ;;
	1) echo 1 ;;
	*) echo unknown ;;
	esac
}

# Statistics are read as a set because the interesting ones differ: rx_missed
# and rx_no_buffer_count show the NIC dropping frames it had no room for, while
# rx_crc_errors points at the cable.  Both sides of a flap are recorded so the
# deltas survive the counters that reset on link change.
# Snapshot commands keep their diagnostics. Only the final write status decides
# whether the sample exists.
snapshot() {
	_out=$1
	{
		printf 'captured_at	%s\n' "$(iso "$(now)")"
		printf 'iface	%s\n' "$IFACE"
		printf 'uptime	%s\n' "$(cut -d. -f1 /proc/uptime 2>/dev/null)"
		printf 'carrier	%s\n' "$(carrier)"
		printf 'speed	%s\n' "$(cat "$SYSFS/$IFACE/speed" 2>/dev/null || echo '?')"
		echo '-- ethtool --'
		ethtool "$IFACE" 2>&1
		echo '-- ethtool -i --'
		ethtool -i "$IFACE" 2>&1
		echo '-- ethtool -S --'
		ethtool -S "$IFACE" 2>&1
		echo '-- ip -s link --'
		ip -s link show "$IFACE" 2>&1
		echo '-- sysfs stat names --'
		for _f in "$SYSFS/$IFACE/statistics/"*; do
			[ -r "$_f" ] || continue
			printf '%s ' "${_f##*/}"
		done
		printf '\n'
		echo '-- sysfs stat values --'
		for _f in "$SYSFS/$IFACE/statistics/"*; do
			[ -r "$_f" ] || continue
			printf '%s	%s\n' "${_f##*/}" "$(cat "$_f" 2>/dev/null)"
		done
		echo '-- pppoe --'
		ip -4 addr show dev pppoe-wan 2>&1 | sed -n '1,6p'
		echo '-- thermal --'
		for _z in /sys/class/thermal/thermal_zone*/temp; do
			[ -r "$_z" ] || continue
			printf '%s	%s\n' "$_z" "$(cat "$_z" 2>/dev/null)"
		done
		for _h in /sys/class/hwmon/hwmon*/temp*_input; do
			[ -r "$_h" ] || continue
			printf '%s	%s\n' "$_h" "$(cat "$_h" 2>/dev/null)"
		done
		echo '-- dmesg tail --'
		dmesg 2>/dev/null | tail -12
	} 2>&1 | cat >"$_out"
}

# Expire both the compact index and full snapshots. Count-only episodes have
# no directory, so their only bound is the index itself.
prune() {
	_cutoff=$(($(now) - RETENTION_DAYS * 86400))
	if [ -f "$INDEX" ]; then
		_tmp="$INDEX.tmp.$$"
		if awk -F'	' -v cutoff="$_cutoff" -v limit="$MAX_INDEX_ROWS" '
			$1 >= cutoff { kept[++n] = $0 }
			END { first = n - limit + 1; if (first < 1) first = 1; for (i = first; i <= n; i++) print kept[i] }
		' "$INDEX" >"$_tmp" && mv "$_tmp" "$INDEX"; then
			:
		else
			rm -f "$_tmp"
			fail "cannot prune $INDEX"
			return 1
		fi
	fi
	for _d in "$STATE_DIR"/ep-*; do
		[ -L "$_d" ] && continue
		[ -d "$_d" ] || continue
		_e=${_d##*/ep-}
		case "$_e" in '' | *[!0-9]*) continue ;; esac
		if [ "$_e" -lt "$_cutoff" ]; then
			rm -rf -- "$_d" || return 1
		fi
	done
	_kept=0
	# Sort only validated numeric names; the parent path may contain spaces.
	for _e in $(
		for _d in "$STATE_DIR"/ep-*; do
			[ -L "$_d" ] && continue
			[ -d "$_d" ] || continue
			_name=${_d##*/ep-}
			case "$_name" in '' | *[!0-9]*) continue ;; esac
			printf '%s\n' "$_name"
		done | sort -rn
	); do
		_d="$STATE_DIR/ep-$_e"
		[ -d "$_d" ] || continue
		_kept=$((_kept + 1))
		if [ "$_kept" -gt "$MAX_EPISODES" ]; then
			rm -rf -- "$_d" || return 1
		fi
	done
}

episodes_last_hour() {
	[ -f "$INDEX" ] || {
		echo 0
		return 0
	}
	_since=$(($(now) - 3600))
	awk -F'	' -v s="$_since" '$1 >= s { n++ } END { print n + 0 }' "$INDEX" 2>/dev/null
}

append_index() {
	printf '%s	%s	%s	%s	%s\n' "$1" "$(iso "$1")" "$2" "$3" "$4" >>"$INDEX"
}

# This is called on the observed down edge, not after the link comes back.
# The index distinguishes an unfinished outage from a recovered episode.
begin_episode() {
	_start=$1
	_speed=$(cat "$SYSFS/$IFACE/speed" 2>/dev/null || echo '?')
	_recent=$(episodes_last_hour) || {
		fail "cannot count recent episodes in $INDEX"
		return 1
	}
	_recent=$(valid_limit episode_count "$_recent" 2147483647) || {
		fail "cannot count recent episodes in $INDEX"
		return 1
	}
	_full=full
	# Preserve a previous snapshot when two observed drops share a second.
	if [ -e "$STATE_DIR/ep-$_start" ] || [ -L "$STATE_DIR/ep-$_start" ] ||
		[ "$_recent" -ge "$BURST_LIMIT" ]; then
		_full=count-only
	fi
	mkdir -p "$STATE_DIR" || {
		fail "cannot create $STATE_DIR"
		return 1
	}
	if [ "$_full" = count-only ]; then
		append_index "$_start" 0 "$_speed" count-only || {
			fail "cannot append $INDEX"
			return 1
		}
		prune
		return $?
	fi
	_dir="$STATE_DIR/ep-$_start"
	mkdir "$_dir" || {
		fail "cannot create $_dir without overwriting an older episode"
		return 1
	}
	if [ -s "$BEFORE" ]; then
		mv "$BEFORE" "$_dir/before.txt" || return 1
	fi
	if [ -s "$STAGE_DIR/down.txt" ]; then
		mv "$STAGE_DIR/down.txt" "$_dir/down.txt" || return 1
	fi
	printf 'duration_s	0\nspeed	%s\nstate	down\n' "$_speed" >"$_dir/meta.tsv" || return 1
	append_index "$_start" 0 "$_speed" down || {
		fail "cannot append $INDEX"
		return 1
	}
	prune
}

finish_episode() {
	[ "$_full" = full ] || return 0
	_start=$1
	_up=$2
	_dur=$((_up - _start))
	_dir="$STATE_DIR/ep-$_start"
	snapshot "$STAGE_DIR/after.txt" || return 1
	if ! grep -qx 'carrier	1' "$STAGE_DIR/after.txt"; then
		return 2
	fi
	# Retention may already have removed the archive, not the next baseline.
	cp "$STAGE_DIR/after.txt" "$BEFORE" || return 1
	if [ -d "$_dir" ]; then
		mv "$STAGE_DIR/after.txt" "$_dir/after.txt" || {
			fail "cannot save the after sample"
			return 1
		}
		printf 'duration_s	%s\nspeed	%s\nstate	recovered\n' "$_dur" "$(cat "$SYSFS/$IFACE/speed" 2>/dev/null || echo '?')" >"$_dir/meta.tsv" || return 1
	fi
	_tmp="$INDEX.tmp.$$"
	# begin_episode appends this outage last; pruning keeps only a suffix.
	# Earlier rows may share its timestamp after their snapshots were pruned.
	if ! { awk -F'	' -v OFS='	' -v start="$_start" -v dur="$_dur" '
		NR > 1 { print previous }
		{ previous = $0 }
		END {
			if (NR) {
				if ($1 == start && $5 == "down") { $3 = dur; $5 = "full" }
				print
			}
		}
	' "$INDEX" >"$_tmp" &&
		mv "$_tmp" "$INDEX"; }; then
		rm -f "$_tmp"
		fail "cannot complete $INDEX"
		return 1
	fi
	prune
}

if [ "$MODE" = selftest ]; then
	validate_limits || exit 1
	prepare_stage || exit 1
	mkdir -p "$STATE_DIR" || {
		fail "cannot create $STATE_DIR"
		exit 1
	}
	snapshot "$STATE_DIR/selftest.txt" || {
		fail "cannot write $STATE_DIR/selftest.txt"
		exit 1
	}
	printf 'OK: wrote %s (%s bytes)\n' "$STATE_DIR/selftest.txt" "$(wc -c <"$STATE_DIR/selftest.txt")"
	exit 0
fi

# Fractional sleep is not guaranteed on every busybox, and a failed sleep would
# turn the poll into a tight loop that loads the CPU it is meant to observe.
validate_limits || exit 1
SLEEP_DOWN=1
if sleep 0.2 2>/dev/null; then
	SLEEP_DOWN=0.2
fi

_deadline=0
[ "$RUN_SECONDS" -gt 0 ] && _deadline=$(($(now) + RUN_SECONDS))

prepare_stage || exit 1
prune || exit 1

_state=$(carrier)
_last_snap=0
while :; do
	if [ "$_deadline" -gt 0 ] && [ "$(now)" -ge "$_deadline" ]; then
		exit 0
	fi
	_prev=$_state
	_state=$(carrier)
	if [ "$_state" = 0 ] && [ "$_prev" = 1 ]; then
		_start=$(now)
		# Save this transition immediately. Nothing below may turn a still-down
		# carrier into a recovered sample just because a timer or signal fired.
		snapshot "$STAGE_DIR/down.txt" || exit 1
		begin_episode "$_start" || exit 1
		while :; do
			if [ "$(carrier)" = 1 ]; then
				_finish_rc=0
				finish_episode "$_start" "$(now)" || _finish_rc=$?
				if [ "$_finish_rc" -eq 0 ]; then
					_state=1
					break
				fi
				[ "$_finish_rc" -eq 2 ] || exit 1
			fi
			sleep "$SLEEP_DOWN"
			if [ "$_deadline" -gt 0 ] && [ "$(now)" -ge "$_deadline" ]; then
				exit 0
			fi
		done
		_last_snap=0
		continue
	fi
	if [ "$_state" = 1 ]; then
		_t=$(now)
		if [ $((_t - _last_snap)) -ge "$UP_SNAPSHOT_SECS" ]; then
			snapshot "$BEFORE" || exit 1
			_last_snap=$_t
		fi
	fi
	sleep "$SLEEP_DOWN"
done
