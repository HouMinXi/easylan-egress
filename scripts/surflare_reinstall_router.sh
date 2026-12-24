#!/bin/sh
# shellcheck disable=SC2016  # command strings are expanded on the remote host
# Rebuild the router from this tree.
#
# A reboot keeps the box. A minor sysupgrade keeps what /etc/sysupgrade.conf
# names. A major version jump is usually flashed clean, and then the files
# listed in scripts/installed-files.list need restoring with their declared
# modes, cron entries and enabled init scripts.
#
# The drift check, upgrade audit and installers share that file inventory.
#
# Usage: surflare_reinstall_router.sh [--remote HOST] [--mode rule|global] [--dry-run] [--no-restart]
# Exit: 0 every file landed, 1 something failed, 2 bad arguments or missing list.
set -u

REMOTE="${REMOTE:-root@192.168.100.1}"
MODE="${MODE:-rule}"
SCP_CMD="${SCP_CMD:-scp}"
SSH_CMD="${SSH_CMD:-ssh}"
DRY_RUN=""
RESTART=1

while [ $# -gt 0 ]; do
	case "$1" in
	--remote)
		REMOTE="$2"
		shift 2
		;;
	--mode)
		MODE="$2"
		shift 2
		;;
	--dry-run)
		DRY_RUN=1
		shift
		;;
	--no-restart)
		RESTART=""
		shift
		;;
	*)
		echo "usage: $0 [--remote HOST] [--mode rule|global] [--dry-run] [--no-restart]" >&2
		exit 2
		;;
	esac
done

case "$MODE" in
rule | global) ;;
*)
	echo "FATAL: invalid mode: $MODE (expected rule or global)" >&2
	exit 2
	;;
esac

REPO=$(cd "$(dirname "$0")/.." && pwd)
LIST="$REPO/scripts/installed-files.list"
[ -f "$LIST" ] || {
	echo "FATAL: $LIST missing" >&2
	exit 2
}
# The Zoro boot contract is preserved from this inventory. A box that loses
# these paths loses the boot registration this change exists to keep, so check
# it before anything is copied rather than shrinking the set silently.
ZORO_KEEP_LIST="$REPO/scripts/zoro-keep-paths.list"
[ -f "$ZORO_KEEP_LIST" ] || {
	echo "FATAL: $ZORO_KEEP_LIST missing" >&2
	exit 2
}
zoro_keep_paths=$(sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' "$ZORO_KEEP_LIST") || {
	echo "FATAL: cannot read $ZORO_KEEP_LIST" >&2
	exit 2
}
[ -n "$zoro_keep_paths" ] || {
	echo "FATAL: $ZORO_KEEP_LIST holds no paths" >&2
	exit 2
}
# Each entry is interpolated into a remote sh command below, so validate the
# entries themselves rather than the words a shell would split them into: a glob
# would otherwise keep a different path, and a line with a space would be
# reported under the wrong name.
_validated_keep=""
while IFS= read -r _keep; do
	[ -n "$_keep" ] || continue
	case $_keep in
	/*) ;;
	*)
		echo "FATAL: $ZORO_KEEP_LIST holds a path that is not absolute: $_keep" >&2
		exit 2
		;;
	esac
	case $_keep in
	*[!A-Za-z0-9._/-]*)
		echo "FATAL: $ZORO_KEEP_LIST holds a path with unsafe characters: $_keep" >&2
		exit 2
		;;
	esac
	_validated_keep="$_validated_keep$_keep
"
done <<EOF
$zoro_keep_paths
EOF
zoro_keep_paths=$_validated_keep

cd "$REPO" || exit 2

pairs=$(grep -v '^#' "$LIST" | grep -v '^$' | sed "s|@MODE@|$MODE|")

PAIRFILE=$(mktemp) || exit 2
trap 'rm -f "$PAIRFILE"' EXIT INT TERM
failed=0
count=0
# The list goes through a file, not a pipe: a loop on the right of a pipe runs
# in a subshell and every count it increments is discarded.
printf '%s\n' "$pairs" >"$PAIRFILE"
# Validate every row before the first remote command: both fields are
# interpolated into remote root commands, and refusing halfway through the
# copy loop would leave a half-updated router without enrolment or restart.
while IFS= read -r p || [ -n "$p" ]; do
	[ -n "$p" ] || continue
	remote_path=${p#*:}
	mode=${remote_path#*:}
	remote_path=${remote_path%%:*}
	case $mode in
	[0-7][0-7][0-7] | [0-7][0-7][0-7][0-7]) ;;
	*)
		echo "FATAL: manifest mode is not octal: $mode ($remote_path)" >&2
		exit 2
		;;
	esac
	case $remote_path in
	/*) ;;
	*)
		echo "FATAL: manifest path is not absolute: $remote_path" >&2
		exit 2
		;;
	esac
	case $remote_path in
	*[!A-Za-z0-9._/-]*)
		echo "FATAL: manifest path has unsafe characters: $remote_path" >&2
		exit 2
		;;
	esac
done <"$PAIRFILE"
while IFS= read -r p; do
	local_path=${p%%:*}
	remote_path=${p#*:}
	mode=${remote_path#*:}
	remote_path=${remote_path%%:*}
	count=$((count + 1))
	if [ ! -f "$local_path" ]; then
		echo "MISSING IN TREE: $local_path" >&2
		failed=$((failed + 1))
		continue
	fi
	if [ -n "$DRY_RUN" ]; then
		echo "would install $local_path -> $remote_path ($mode)"
		continue
	fi
	if ! $SSH_CMD -n "$REMOTE" "umask 022; mkdir -p '${remote_path%/*}'" >/dev/null 2>&1; then
		echo "FAILED: create parent for $remote_path" >&2
		failed=$((failed + 1))
		continue
	fi
	if ! $SCP_CMD -q "$local_path" "$REMOTE:$remote_path" >/dev/null 2>&1; then
		echo "FAILED: $local_path -> $remote_path" >&2
		failed=$((failed + 1))
		continue
	fi
	$SSH_CMD -n "$REMOTE" "chmod $mode '$remote_path'" >/dev/null 2>&1 || {
		echo "FAILED: chmod $remote_path" >&2
		failed=$((failed + 1))
	}
done <"$PAIRFILE"

# Do not enrol or restart services after an incomplete file transfer.
if [ "$failed" -ne 0 ]; then
	echo "RESULT: $failed steps failed out of $count files; nothing was started" >&2
	exit 1
fi

# The services and cron lines are part of the install: a file in place but not
# enabled is the state this box was in for months with a stale updater.
enrol() {
	if [ -n "$DRY_RUN" ]; then
		echo "would $1"
		return 0
	fi
	$SSH_CMD -n "$REMOTE" "$2" >/dev/null 2>&1 || {
		echo "FAILED: $1" >&2
		failed=$((failed + 1))
	}
}

enrol "enable surflare-watchdog at boot" \
	'/etc/init.d/surflare-watchdog enable'
enrol "enable the receive-spread assert at boot" \
	'/etc/init.d/surflare-rps-assert enable'
enrol "enable the boot lock at boot" \
	'/etc/init.d/surflare-bootlock enable'
enrol "enable Zoro at boot" \
	'/etc/init.d/zoro-xray enable && rm -f /etc/rc.d/S95zoro-xray && { test "$(readlink /etc/rc.d/S96zoro-xray 2>/dev/null)" = /etc/init.d/zoro-xray || test "$(readlink /etc/rc.d/S96zoro-xray 2>/dev/null)" = ../init.d/zoro-xray || ln -sf ../init.d/zoro-xray /etc/rc.d/S96zoro-xray; } && test -e /etc/rc.d/S96zoro-xray'
# Preserve the Zoro boot contract explicitly; these paths are not all in the
# file manifest (the requested state and boot link are generated on the box).
# Keep this list in one tracked inventory shared with the upgrade audit.
# /usr/local/sbin and /etc/config are kept wholesale by the base image, so only
# the rest needs a line.
keep_paths=$(printf '%s\n' "$pairs" | cut -d: -f2 | grep -vE '^/usr/local/sbin/|^/etc/config/')
keep_paths="$zoro_keep_paths $keep_paths"
for f in $keep_paths; do
	case $f in
	/*) ;;
	*)
		echo "FATAL: keep path is not absolute: $f" >&2
		exit 2
		;;
	esac
	case $f in
	*[!A-Za-z0-9._/-]*)
		echo "FATAL: keep path has unsafe characters: $f" >&2
		exit 2
		;;
	esac
	if [ -n "$DRY_RUN" ]; then
		echo "would keep $f across a sysupgrade"
		continue
	fi
	$SSH_CMD -n "$REMOTE" "grep -qxF '$f' /etc/sysupgrade.conf || echo '$f' >> /etc/sysupgrade.conf" >/dev/null 2>&1 || {
		echo "FAILED: keep $f across a sysupgrade" >&2
		failed=$((failed + 1))
	}
done
enrol "record receive drops every five minutes" \
	'crontab -l 2>/dev/null | grep -q surflare_rx_watch || (crontab -l 2>/dev/null; echo "*/5 * * * * /usr/local/sbin/surflare_rx_watch.sh >> /dev/null 2>&1") | crontab -'
enrol "keep the rps assert in cron every five minutes" \
	'crontab -l 2>/dev/null | grep -q surflare_rps_assert || (crontab -l 2>/dev/null; echo "*/5 * * * * /usr/local/sbin/surflare_rps_assert.sh >> /dev/null 2>&1") | crontab -'
enrol "warn when the site MAC list is missing" \
	'test -e /etc/surflare/bypass-macs.conf || echo "WARN: /etc/surflare/bypass-macs.conf is not on this box; restore it from your backup before using AnyConnect"'
enrol "apply the backlog setting now" \
	'sysctl -p /etc/sysctl.d/13-netdev-backlog.conf'
enrol "assert the receive spread now" \
	'/usr/local/sbin/surflare_rps_assert.sh || true'

if [ "$failed" -eq 0 ] && [ -n "$RESTART" ]; then
	enrol "restart the watchdog (it adopts a running proxy)" \
		'/etc/init.d/surflare-watchdog restart'
fi

if [ -n "$DRY_RUN" ]; then
	echo "RESULT: dry run, $count files would be installed"
	exit 0
fi
# Propagate enrolment or restart failures without claiming a clean rebuild.
if [ "$failed" -ne 0 ]; then
	echo "RESULT: $failed steps failed out of $count files; installation incomplete" >&2
	exit 1
fi
echo "RESULT: $count files installed and the services enrolled"
