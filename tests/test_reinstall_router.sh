#!/bin/bash
# After a clean flash, "did every file land, with the right mode, and did the
# services get enrolled" is the whole question. A file that is present but not
# enabled is exactly the state this box sat in for months.
set -u
cd "$(dirname "$0")/.." || exit 1
SUT=${SUT:-scripts/surflare_reinstall_router.sh}
pass=0
fail=0
ok() { echo "PASS: $*"; pass=$((pass + 1)); }
bad() { echo "FAIL: $*"; fail=$((fail + 1)); }

TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"
cat > "$TMP/bin/scp" <<'EOS'
#!/bin/bash
set -eu
printf 'scp %s\n' "$*" >>"$CALLS"
[ -n "${REMOTE_FS:-}" ] || exit 0
[ "$1" != -q ] || shift
src=$1 dst=${2#*:}
if [ "${FAIL_STEP:-}" = copy ] &&
	[ "$dst" = /usr/local/lib/surflare/dns_transition.py ]; then
	exit 1
fi
cp -- "$src" "$REMOTE_FS$dst"
EOS
cat > "$TMP/bin/ssh" <<'EOS'
#!/bin/bash
set -eu
printf 'ssh %s\n' "$*" >>"$CALLS"
[ -n "${REMOTE_FS:-}" ] || exit 0
[ "$1" != -n ] || shift
shift
cmd=$1
umask "${REMOTE_UMASK:-022}"
if [ "${FAIL_STEP:-}" = enrol ] &&
	[ "$cmd" = '/etc/init.d/surflare-watchdog enable' ]; then
	exit 1
fi
if [ "${FAIL_STEP:-}" = restart ] &&
	[ "$cmd" = '/etc/init.d/surflare-watchdog restart' ]; then
	exit 1
fi
# Honour a remote umask prefix only when the product actually sends it.
case "$cmd" in
'umask '*'; mkdir -p '*)
	mask=${cmd%%;*}
	umask "${mask#umask }"
	cmd=${cmd#*; }
	;;
esac
case "$cmd" in
'mkdir -p '*)
	path=${cmd#mkdir -p }
	path=${path#\'} path=${path%\'}
	if [ "${FAIL_STEP:-}" = mkdir ] &&
		[ "$path" = /usr/local/lib/surflare ]; then
		exit 1
	fi
	mkdir -p -- "$REMOTE_FS$path"
	;;
'chmod '*)
	read -r _ mode path <<<"$cmd"
	path=${path#\'} path=${path%\'}
	if [ "${FAIL_STEP:-}" = chmod ] &&
		[ "$path" = /usr/local/lib/surflare/dns_transition.py ]; then
		exit 1
	fi
	chmod "$mode" -- "$REMOTE_FS$path"
	;;
esac
EOS
chmod +x "$TMP/bin/scp" "$TMP/bin/ssh"

drive() { # extra args
	CALLS="$TMP/calls" PATH="$TMP/bin:$PATH" SCP_CMD=scp SSH_CMD=ssh \
		bash "$SUT" "$@" > "$TMP/out" 2>&1
	echo $?
}

: > "$TMP/calls"
rc=$(drive --dry-run)
n_list=$(grep -vc '^#\|^$' scripts/installed-files.list)
n_out=$(grep -c '^would install' "$TMP/out")
if [ "$rc" -eq 0 ] && [ "$n_out" -eq "$n_list" ]; then
	ok "the dry run covers every file in the shared list ($n_out)"
else
	bad "dry run planned $n_out of $n_list files (rc=$rc)"
fi

# The per-file lines above are printed inside the loop.  The summary is counted
# inside it too, and a loop on the right of a pipe keeps that count to itself.
n_sum=$(sed -n 's/.*dry run, \([0-9]*\) files would be installed.*/\1/p' "$TMP/out")
if [ "$n_sum" = "$n_list" ]; then
	ok "the summary counts what the loop actually did ($n_sum)"
else
	bad "the summary reported $n_sum of $n_list files"
fi
if [ ! -s "$TMP/calls" ]; then
	ok "a dry run touches nothing"
else
	bad "a dry run still ran remote commands"
fi

: > "$TMP/calls"
rc=$(drive)
if [ "$rc" -eq 0 ]; then
	ok "a clean install reports success"
else
	bad "a clean install returned rc=$rc"
fi

n_scp=$(grep -c '^scp ' "$TMP/calls")
if [ "$n_scp" -eq "$n_list" ]; then
	ok "every file is copied exactly once ($n_scp)"
else
	bad "copied $n_scp files for a $n_list file list"
fi

if grep 'chmod 644' "$TMP/calls" | grep -q '13-netdev-backlog.conf'; then
	ok "the sysctl drop-in is installed as data, not as a program"
else
	bad "the sysctl drop-in got the executable mode"
fi

for want in 'surflare-watchdog enable' 'surflare-rps-assert enable' \
	'surflare_rps_assert' 'sysupgrade.conf' 'surflare-watchdog restart'; do
	if grep -q "$want" "$TMP/calls"; then
		ok "the install enrols: $want"
	else
		bad "the install never enrols: $want"
	fi
done

: > "$TMP/calls"
rc=$(drive --no-restart)
if [ "$rc" -eq 0 ] && ! grep -q 'restart' "$TMP/calls"; then
	ok "--no-restart leaves a running proxy alone"
else
	bad "--no-restart still restarted something"
fi

# Transport doubles use real copies and chmods, never creating parents for scp.
for route_mode in rule global; do
	remote_fs="$TMP/root-$route_mode"
	mkdir -p "$remote_fs"
	: >"$TMP/calls"
	rc=$(REMOTE_FS="$remote_fs" drive --mode "$route_mode" --no-restart)
	landed=1
	while IFS=: read -r local_path remote_path mode; do
		[ -n "$local_path" ] || continue
		case "$local_path" in \#*) continue ;; esac
		local_path=${local_path//@MODE@/$route_mode}
		if ! cmp -s "$local_path" "$remote_fs$remote_path" ||
			[ "$(stat -c %a "$remote_fs$remote_path" 2>/dev/null)" != "$mode" ]; then
			landed=0
		fi
	done <scripts/installed-files.list
	if [ "$rc" -eq 0 ] && [ "$landed" -eq 1 ]; then
		ok "$route_mode rebuild creates parents and lands all files with declared modes"
	else
		bad "$route_mode rebuild left missing or wrong-mode files (rc=$rc)"
		cat "$TMP/out"
	fi
done

for mask in 000 022 077; do
	remote_fs="$TMP/mask-$mask"
	mkdir -p "$remote_fs/etc/init.d"
	chmod 700 "$remote_fs/etc/init.d"
	: >"$TMP/calls"
	rc=$(REMOTE_FS="$remote_fs" REMOTE_UMASK="$mask" drive --no-restart)
	parents_ok=1
	for path in usr usr/local usr/local/lib usr/local/lib/surflare; do
		if [ "$(stat -c %a "$remote_fs/$path" 2>/dev/null)" != 755 ]; then
			parents_ok=0
		fi
	done
	if [ "$rc" -eq 0 ] && [ "$parents_ok" -eq 1 ] &&
		[ "$(stat -c %a "$remote_fs/etc/init.d")" = 700 ]; then
		ok "remote umask $mask creates safe parents without widening existing directories"
	else
		bad "remote umask $mask rebuild check failed (rc=$rc)"
		for path in usr usr/local usr/local/lib usr/local/lib/surflare etc/init.d; do
			observed=$(stat -c %a "$remote_fs/$path" 2>/dev/null) || observed=unreadable
			printf '  %s mode=%s\n' "$path" "$observed"
		done
		cat "$TMP/out"
	fi
done

for fault in mkdir copy chmod; do
	remote_fs="$TMP/failed-$fault"
	mkdir -p "$remote_fs"
	: >"$TMP/calls"
	rc=$(REMOTE_FS="$remote_fs" FAIL_STEP="$fault" drive)
	if [ "$rc" -ne 0 ] && grep -q '^FAILED:' "$TMP/out"; then
		ok "$fault failure is reported"
	else
		bad "$fault failure was accepted"
	fi
	if ! grep '^ssh ' "$TMP/calls" | grep -Ev ' (mkdir -p|chmod) ' >/dev/null; then
		ok "$fault failure prevents enrolment and restart"
	else
		bad "$fault failure still ran service or enrolment commands"
	fi
	if [ "$fault" = mkdir ]; then
		if grep '^scp ' "$TMP/calls" | grep -q '/usr/local/lib/surflare/dns_transition.py'; then
			bad "copy was attempted after parent creation failed"
		else
			ok "parent creation failure prevents copying the helper"
		fi
	fi
done

for fault in enrol restart; do
	remote_fs="$TMP/failed-$fault"
	mkdir -p "$remote_fs"
	: >"$TMP/calls"
	rc=$(REMOTE_FS="$remote_fs" FAIL_STEP="$fault" drive)
	if [ "$rc" -ne 0 ] && grep -q 'installation incomplete' "$TMP/out" &&
		! grep -q 'nothing was started' "$TMP/out"; then
		ok "$fault failure reports incomplete installation without a false no-start claim"
	else
		bad "$fault failure produced a misleading result"
	fi
	if [ "$fault" = enrol ]; then
		if grep -q 'surflare-watchdog restart' "$TMP/calls"; then
			bad "enrolment failure still restarted the watchdog"
		else
			ok "enrolment failure prevents restart"
		fi
	fi
done

# Missing input is tested in a private minimal tree, never in the checkout.
mkdir -p "$TMP/missing/scripts"
cp "$SUT" "$TMP/missing/scripts/surflare_reinstall_router.sh"
printf '%s\n' 'missing-payload:/usr/local/sbin/missing-payload:755' \
	>"$TMP/missing/scripts/installed-files.list"
for option in --dry-run --no-restart; do
	: >"$TMP/calls"
	rc=$(SUT="$TMP/missing/scripts/surflare_reinstall_router.sh" drive "$option")
	if [ "$rc" -eq 1 ] && grep -q '^MISSING IN TREE: missing-payload$' "$TMP/out" &&
		[ ! -s "$TMP/calls" ]; then
		ok "$option refuses missing input before remote actions"
	else
		bad "$option accepted missing input or ran remote actions"
	fi
done

echo "RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ] && [ "$pass" -eq 29 ]