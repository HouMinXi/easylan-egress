#!/bin/sh
# Would a firmware upgrade keep the files this repository depends on?
#
# A reboot keeps everything. A sysupgrade keeps only what /etc/sysupgrade.conf
# and /lib/upgrade/keep.d/* name, and on 2026-10-25 three things this tree had
# just deployed were on neither list -- the init script, the hotplug hook and
# the sysctl drop-in. They had been verified to survive a reboot, which is not
# the same question. An upgrade would have taken them quietly.
#
# Reads the same scripts/installed-files.list the drift check reads and the
# separate Zoro preservation inventory used by reinstall, so a newly installed
# or boot-critical file cannot be forgotten by one tool while another checks it.
#
# Usage: surflare_upgrade_audit.sh [--remote HOST] [--mode rule|global]
# Exit: 0 all paths covered, 1 missing paths, 2 incomplete check.
set -u

REMOTE="${REMOTE:-root@192.168.100.1}"
MODE="${MODE:-rule}"
SSH_CMD="${SSH_CMD:-ssh}"
# Missing optional sources are normal. Never hide an error reading a source
# that exists. Separate adjacent files even if one lacks a final newline.
if [ -z "${KEEP_CMD:-}" ]; then
	case "${REMOTE_ROOT:-}" in
	*[\'\"[:space:]]*)
		echo 'FATAL: invalid REMOTE_ROOT' >&2
		exit 2
		;;
	esac
	KEEP_CMD=$(
		cat <<'REMOTE_READ'
read_rules() {
    [ -f "$1" ] && cat "$1" && echo || exit 1
}
conf="$root/etc/sysupgrade.conf"
dir="$root/lib/upgrade/keep.d"
if [ -e "$conf" ] || [ -L "$conf" ]; then
    read_rules "$conf"
fi
if [ -e "$dir" ] || [ -L "$dir" ]; then
    [ -d "$dir" ] && [ -r "$dir" ] && [ -x "$dir" ] || exit 1
    for file in "$dir"/*; do
        if [ "$file" = "$dir/*" ] && [ ! -e "$file" ] && [ ! -L "$file" ]; then
            continue
        fi
        read_rules "$file"
    done
fi
REMOTE_READ
	) || exit 2
	# Read the selected filesystem's rules, whose entries are root-relative.
	KEEP_CMD="root='${REMOTE_ROOT:-}'; $KEEP_CMD"
fi

while [ $# -gt 0 ]; do
	if [ -z "${2:-}" ]; then
		echo "FATAL: $1 requires an argument" >&2
		exit 2
	fi
	case "$1" in
	--remote) REMOTE="$2"; shift 2 ;;
	--mode) MODE="$2"; shift 2 ;;
	*) echo "usage: $0 [--remote HOST] [--mode rule|global]" >&2; exit 2 ;;
	esac
done
case "$MODE" in
rule | global) ;;
*)
	echo "FATAL: invalid mode: $MODE" >&2
	exit 2
	;;
esac

REPO=${DEPLOY_REPO:-$(cd "$(dirname "$0")/.." && pwd)} || exit 2
LIST="$REPO/scripts/installed-files.list"
[ -f "$LIST" ] || { echo "FATAL: $LIST missing" >&2; exit 2; }

TMP=$(mktemp -d) || exit 2
TMPLIST="$TMP/pairs"
trap 'rm -rf "$TMP"' EXIT

# SSH can emit a plausible keep list before reporting a failed read.
# Deployment passes one executable. Standalone callers may also specify
# a command with options. Do not expand globs in that command line.
if [ -x "$SSH_CMD" ]; then
	set -- "$SSH_CMD"
else
	set -f
	# shellcheck disable=SC2086
	set -- $SSH_CMD
fi
if ! "$@" -n "$REMOTE" "$KEEP_CMD" >"$TMP/keep" 2>/dev/null ||
	[ ! -s "$TMP/keep" ]; then
	echo "FATAL: could not read the keep rules from $REMOTE" >&2
	exit 2
fi
if ! sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d; s/[[:space:]]*$//' \
	"$TMP/keep" >"$TMP/keep.clean" || [ ! -s "$TMP/keep.clean" ]; then
	echo "FATAL: no readable keep rules from $REMOTE" >&2
	exit 2
fi

covered() {
	_p=$1
	while IFS= read -r _e || [ -n "$_e" ]; do
		case "$_e" in
		*/)
			case "$_p" in "$_e"*) return 0 ;; esac
			;;
		*)
			[ "$_p" = "$_e" ] && return 0
			case "$_p" in "$_e"/*) return 0 ;; esac
			;;
		esac
	done < "$TMP/keep.clean"
	return 1
}

lost=0
kept=0
if ! sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' -e "s|@MODE@|$MODE|" \
	"$LIST" >"$TMPLIST" || [ ! -s "$TMPLIST" ]; then
	echo "FATAL: cannot read a nonempty manifest from $LIST" >&2
	exit 2
fi
ZORO_KEEP_LIST="$REPO/scripts/zoro-keep-paths.list"
if [ ! -f "$ZORO_KEEP_LIST" ] ||
	! sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' "$ZORO_KEEP_LIST" >"$TMP/zoro-keep" ||
	[ ! -s "$TMP/zoro-keep" ]; then
	echo "FATAL: cannot read a nonempty Zoro preservation inventory from $ZORO_KEEP_LIST" >&2
	exit 2
fi
while IFS= read -r p || [ -n "$p" ]; do
	remote_path=${p#*:}
	remote_path=${remote_path%%:*}
	if covered "$remote_path"; then
		printf '%-46s %s\n' "$remote_path" kept
		kept=$((kept + 1))
	else
		printf '%-46s %s\n' "$remote_path" "WOULD-BE-LOST"
		lost=$((lost + 1))
	fi
done < "$TMPLIST"
while IFS= read -r remote_path || [ -n "$remote_path" ]; do
	# Same entry rules install and reinstall enforce, so a typo cannot read
	# as "kept" here and then fail installation.
	case $remote_path in
	/*) ;;
	*)
		echo "FATAL: Zoro inventory entry is not absolute: $remote_path" >&2
		exit 2
		;;
	esac
	case $remote_path in
	*[!A-Za-z0-9._/-]*)
		echo "FATAL: Zoro inventory entry has unsafe characters: $remote_path" >&2
		exit 2
		;;
	esac
	if covered "$remote_path"; then
		printf '%-46s %s\n' "$remote_path" kept
		kept=$((kept + 1))
	else
		printf '%-46s %s\n' "$remote_path" "WOULD-BE-LOST"
		lost=$((lost + 1))
	fi
done <"$TMP/zoro-keep"

# A kept directory can still contain a dangling bundle symlink. If S96 is
# present, require it and the installed unit to resolve; an unregistered unit
# is not silently promoted to a clean-boot claim by this retention audit.
if grep -qF 'router/services/procd/zoro-xray:/etc/init.d/zoro-xray:755' "$LIST"; then
	if "$@" -n "$REMOTE" 'test -L /etc/rc.d/S96zoro-xray' >/dev/null 2>&1; then
		if ! "$@" -n "$REMOTE" 'test -e /etc/rc.d/S96zoro-xray && test -e /etc/init.d/zoro-xray' >/dev/null 2>&1; then
			printf '%-46s %s\n' /etc/rc.d/S96zoro-xray MISSING
			lost=$((lost + 1))
		fi
	fi
fi

if [ "$lost" -eq 0 ]; then
	echo "RESULT: an upgrade would keep all $kept files"
	exit 0
fi
echo "RESULT: $lost of $((lost + kept)) files would be lost; add them to /etc/sysupgrade.conf"
exit 1
