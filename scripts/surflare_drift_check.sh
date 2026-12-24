#!/bin/sh
# Report whether the files installed on the router still match this tree.
#
# Why this exists: scripts/surflare_deploy.sh deploys the watchdog and nothing
# else, while install.sh installs nine files.  A routine deploy therefore
# leaves the init script, the updater, the route updater and the nft template
# at whatever version was there before, and nothing notices.  On 2026-10-25 the
# router was found running an updater from June while the tree had a rewrite
# from October -- four months of fixes that had never reached the box, with
# every deploy reporting success.
#
# Usage: surflare_drift_check.sh [--remote root@192.168.100.1] [--mode rule|global]
# Exit: 0 all match, 1 drift or missing file, 2 could not ask.
set -u

REMOTE="${REMOTE:-root@192.168.100.1}"
MODE="${MODE:-rule}"
SSH_CMD="${SSH_CMD:-ssh}"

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

REPO=${DEPLOY_REPO:-$(cd "$(dirname "$0")/.." && pwd)} || exit 2
LIST="$REPO/scripts/installed-files.list"
[ -f "$LIST" ] || { echo "FATAL: $LIST missing" >&2; exit 2; }
# Validate MODE before sed interpolates it into s|@MODE@|$MODE|: sed's `e` flag
# would otherwise execute a shell command during substitution.
case "${MODE:-}" in
rule | global) ;;
*)
	echo "FATAL: --mode must be rule or global" >&2
	exit 2
	;;
esac
pairs=$(grep -v "^#" "$LIST" | grep -v "^$" | sed "s|@MODE@|$MODE|")
remotes=""
while IFS= read -r p; do
	remote_path=${p#*:}
	case ${remote_path%%:*} in
	/*) ;;
	*)
		echo "FATAL: manifest path is not absolute: ${remote_path%%:*}" >&2
		exit 2
		;;
	esac
	case ${remote_path%%:*} in
	*[!A-Za-z0-9._/-]*)
		echo "FATAL: manifest path has unsafe characters: ${remote_path%%:*}" >&2
		exit 2
		;;
	esac
	remotes="$remotes ${remote_path%%:*}"
done <<EOF
$pairs
EOF

# Prefer a single executable (including paths with spaces). Preserve the
# standalone interface for callers passing ssh with options.
if [ -x "$SSH_CMD" ]; then
	set -- "$SSH_CMD"
else
	set -f
	# shellcheck disable=SC2086
	set -- $SSH_CMD
fi
# The exit status is not the answer: busybox and GNU md5sum both print the
# checksums they could read and exit 1 when one path is absent.  Keeping the
# output is what lets a missing file become MISSING-ON-BOX instead of a tool
# failure, which is the case a half-finished scp actually produces.
remote_raw=$("$@" -n "$REMOTE" "md5sum $remotes" 2>/dev/null)
if [ -z "$remote_raw" ]; then
	echo "FATAL: could not read checksums from $REMOTE" >&2
	exit 2
fi

drift=0
missing=0
while IFS= read -r p; do
	local_path=${p%%:*}
	remote_path=${p#*:}
	remote_path=${remote_path%%:*}
	if [ ! -f "$REPO/$local_path" ]; then
		printf '%-46s %s\n' "$local_path" "ABSENT-IN-TREE"
		drift=$((drift + 1))
		continue
	fi
	local_md5=$(md5sum -- "$REPO/$local_path" | cut -d' ' -f1)
	remote_md5=$(printf '%s\n' "$remote_raw" | awk -v f="$remote_path" '$NF == f { print $1; exit }')
	if [ -z "$remote_md5" ]; then
		printf '%-46s %s\n' "$remote_path" "MISSING-ON-BOX"
		missing=$((missing + 1))
	elif [ "$local_md5" = "$remote_md5" ]; then
		printf '%-46s %s\n' "$remote_path" "match"
	else
		printf '%-46s %s\n' "$remote_path" "DRIFT ${remote_md5} -> ${local_md5}"
		drift=$((drift + 1))
	fi
done <<EOF
$pairs
EOF

if [ "$drift" -eq 0 ] && [ "$missing" -eq 0 ]; then
	echo "RESULT: box matches this tree"
	exit 0
fi
echo "RESULT: $drift drifted, $missing missing"
exit 1
