#!/bin/bash
# Every file the tree installs has to survive the next sysupgrade. Before this
# existed, three of them did not, and a reboot test could never have shown it:
# reboots keep everything, upgrades keep a list.
set -u
cd "$(dirname "$0")/.." || exit 1
SUT=${SUT:-scripts/surflare_upgrade_audit.sh}
pass=0
fail=0
ok() { echo "PASS: $*"; pass=$((pass + 1)); }
bad() { echo "FAIL: $*"; fail=$((fail + 1)); }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"
cat > "$TMP/bin/ssh" <<'EOS'
#!/bin/bash
printf 'argv=%s\n' "$*" >>"${SSH_TRACE:?}"
case "$*" in
*'test -L /etc/rc.d/S96zoro-xray'*)
	case " ${FAKE_LINK_PATHS:-} " in
	*' /etc/rc.d/S96zoro-xray '*) exit 0 ;;
	esac
	exit 1
	;;
*'test -e /etc/rc.d/S96zoro-xray'*)
	case " ${FAKE_MISSING_PATHS:-} " in
	*' /etc/rc.d/S96zoro-xray '*) exit 1 ;;
	esac
	exit 0
	;;
esac
cat "$FAKE_KEEP" || exit 1
exit "${FAKE_SSH_EXIT:-0}"
EOS
chmod +x "$TMP/bin/ssh"
printf '#!/bin/bash\nexit 255\n' > "$TMP/bin/ssh_fail"
chmod +x "$TMP/bin/ssh_fail"

drive() { # $1 = keep file, $2 = ssh command, $3 = repo override
	PATH="$TMP/bin:$PATH" FAKE_KEEP="$1" SSH_TRACE="$TMP/ssh.trace" SSH_CMD="${2:-ssh}" \
		DEPLOY_REPO="${3:-${DEPLOY_REPO:-$PWD}}" bash "$SUT" > "$TMP/out" 2>&1
	echo $?
}

# A box that keeps the whole of /usr/local/sbin and every path in both
# preservation inventories. The audit must check Zoro paths separately from
# installed-files.list because boot state is generated on the box.
{
	echo "# comment"
	echo "/usr/local/sbin/"
	grep -v '^#' scripts/installed-files.list | grep -v '^$' |
		cut -d: -f2 | grep -vE '^/usr/local/sbin/'
	sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' scripts/zoro-keep-paths.list
} > "$TMP/keep-all"
rc=$(drive "$TMP/keep-all")
if [ "$rc" -eq 0 ] && grep -q 'would keep all' "$TMP/out"; then
	ok "a box that keeps everything is reported as safe"
else
	bad "a fully covered box returned rc=$rc: $(tail -1 "$TMP/out")"
fi

# Coverage alone must not certify a missing target, especially a dangling
# bundle link under a directory that sysupgrade preserves wholesale.
rc=$(FAKE_LINK_PATHS=/etc/rc.d/S96zoro-xray FAKE_MISSING_PATHS=/etc/rc.d/S96zoro-xray drive "$TMP/keep-all")
if [ "$rc" -eq 1 ] && grep -Eq '^/etc/rc.d/S96zoro-xray +MISSING$' "$TMP/out" &&
	! grep -q 'would keep all' "$TMP/out"; then
	ok "a preserved but missing Zoro service does not receive a kept verdict"
else
	bad "a missing Zoro service was reported safe (rc=$rc argv=$(tail -1 "$TMP/ssh.trace"))"
fi

# A keep list without the Zoro inventory must fail closed rather than report
# all manifest paths as safe. The private repo keeps this run from deleting a
# tracked file: an interrupt here must not cost the tree its inventory.
mkdir -p "$TMP/repo/scripts"
cp scripts/installed-files.list "$TMP/repo/scripts/installed-files.list"
cp scripts/zoro-keep-paths.list "$TMP/repo/scripts/zoro-keep-paths.list"
rm "$TMP/repo/scripts/zoro-keep-paths.list"
rc=$(drive "$TMP/keep-all" ssh "$TMP/repo")
if [ "$rc" -eq 2 ] && grep -q 'Zoro preservation inventory' "$TMP/out" &&
	! grep -q '^RESULT:' "$TMP/out"; then
	ok "a missing Zoro preservation inventory gives no verdict"
else
	bad "a missing Zoro preservation inventory returned rc=$rc"
fi

# Each boot-critical path is independently required by the audit.
for required in $(sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' scripts/zoro-keep-paths.list); do
	grep -Fxv "$required" "$TMP/keep-all" >"$TMP/keep-without"
	rc=$(drive "$TMP/keep-without")
	if [ "$rc" -eq 1 ] &&
		awk -v want="$required" '$1 == want && $2 == "WOULD-BE-LOST"' "$TMP/out" >/dev/null; then
		ok "missing Zoro keep path is reported: $required"
	else
		bad "missing Zoro keep path was not reported: $required (rc=$rc)"
	fi
done

# The exact state found on 2026-10-25: the init script and the two tuning files
# were on no list at all. The ring hook joined them later, and the nftables
# reload hook after that; a keep list from before either existed loses both, so
# the assertion names the files instead of counting them.
grep -v -e '/etc/init.d/surflare-rps-assert' -e 'hotplug' -e 'sysctl.d' \
	"$TMP/keep-all" > "$TMP/keep-old"
rc=$(drive "$TMP/keep-old")
lost=$(grep 'WOULD-BE-LOST' "$TMP/out" | awk '{print $1}' | sort)
want=$(printf '%s\n' \
	/etc/init.d/surflare-rps-assert \
	/etc/hotplug.d/net/30-rps-wan-eth0 \
	/etc/hotplug.d/iface/99-nic-rings \
	/etc/hotplug.d/nftables/20-surflare-lan-tproxy \
	/etc/sysctl.d/13-netdev-backlog.conf | sort)
if [ "$rc" -eq 1 ] && [ "$lost" = "$want" ]; then
	ok "the files missing from the old keep list are named, including both hooks"
else
	bad "expected the five lost, got rc=$rc and: $lost"
fi

# A successful transfer without any rules cannot establish coverage.
printf '# no entries\n  \n' >"$TMP/blank"
rc=$(drive "$TMP/blank")
if [ "$rc" -eq 2 ] && ! grep -q '^RESULT:' "$TMP/out"; then
	ok "comments and whitespace alone give no verdict"
else
	bad "a keep list without rules returned rc=$rc"
fi

mkdir -p "$TMP/alt/scripts"
cp scripts/zoro-keep-paths.list "$TMP/alt/scripts/zoro-keep-paths.list"
: >"$TMP/alt/scripts/installed-files.list"
rc=$(DEPLOY_REPO="$TMP/alt" drive "$TMP/keep-all")
if [ "$rc" -eq 2 ] && ! grep -q '^RESULT:' "$TMP/out"; then
	ok "an empty deployment manifest gives no verdict"
else
	bad "an empty deployment manifest returned rc=$rc"
fi

# A last entry without a line terminator still participates in the check.
printf 'first:/etc/first:644\nlast:/opt/last:644' >"$TMP/alt/scripts/installed-files.list"
printf '/etc/\n' >"$TMP/short"
rc=$(DEPLOY_REPO="$TMP/alt" drive "$TMP/short")
if [ "$rc" -eq 1 ] && grep -Eq '^/opt/last +WOULD-BE-LOST$' "$TMP/out"; then
	ok "missing final manifest entry is reported without a trailing newline"
else
	bad "missed the last manifest entry (rc=$rc)"
fi
printf '/opt/last' >>"$TMP/short"
rc=$(DEPLOY_REPO="$TMP/alt" drive "$TMP/short")
if [ "$rc" -eq 1 ] && grep -Eq '^/opt/last +kept$' "$TMP/out"; then
	ok "last keep rule applies without a trailing newline"
else
	bad "missed the last keep rule (rc=$rc)"
fi

: > "$TMP/keep-dir"
rc=$(drive "$TMP/keep-dir" 2>/dev/null)
if [ "$rc" -eq 2 ]; then
	ok "a keep list that reads back empty exits 2 instead of calling everything lost"
else
	bad "an empty keep list returned rc=$rc"
fi

rc=$(drive "$TMP/keep-all" "$TMP/bin/ssh_fail")
if [ "$rc" -eq 2 ]; then
	ok "an unreachable box cannot report itself as upgrade-safe"
else
	bad "an unreachable box returned rc=$rc"
fi

# A failing read proves neither coverage nor loss, even with plausible output.
for rules in keep-all keep-old; do
	rc=$(FAKE_SSH_EXIT=255 drive "$TMP/$rules")
	if [ "$rc" -eq 2 ] && grep -q '^FATAL: could not read' "$TMP/out" &&
		! grep -Eq '^RESULT:|WOULD-BE-LOST| kept$' "$TMP/out"; then
		ok "failed transfer of $rules gives no verdict (rc=$rc)"
	else
		bad "failed transfer of $rules returned rc=$rc: $(tail -1 "$TMP/out")"
	fi
done

# Run the remote reader unchanged. The transport must receive the selected
# root in the command, not inherit it from the local test process.
cat >"$TMP/bin/router" <<'EOS'
#!/bin/sh
unset REMOTE_ROOT
case "$3" in
*'test -e /etc/rc.d/S96zoro-xray'*) exit 0 ;;
esac
exec /bin/sh -c "$3"
EOS
chmod +x "$TMP/bin/router"
root=$TMP/box
rules=$root/lib/upgrade/keep.d
mkdir -p "$root/etc" "$rules"
check_default() {
	local rc=0
	REMOTE_ROOT="$root" SSH_CMD="$TMP/bin/router" KEEP_CMD='' bash "$SUT" --remote fixture >"$TMP/out" 2>&1 || rc=$?
	if [ "$rc" -eq "$1" ] && { [ "$1" -ne 2 ] || ! grep -Eq '^RESULT:|WOULD-BE-LOST| kept$' "$TMP/out"; } &&
		{ [ "$1" -eq 2 ] || grep -q '^RESULT:' "$TMP/out"; }; then
		ok "$2 (rc=$rc)"
	else
		bad "$2: expected $1, got $rc: $(tail -1 "$TMP/out")"
	fi
}
check_default 2 'no sources with rules'
cp "$TMP/keep-all" "$root/etc/sysupgrade.conf"
check_default 0 'sysupgrade.conf with an empty keep.d'
rmdir "$rules"
check_default 0 'sysupgrade.conf without keep.d'
mkdir "$rules"
mv "$root/etc/sysupgrade.conf" "$rules/base"
check_default 0 'package rules without sysupgrade.conf'
printf '/usr/' >"$root/etc/sysupgrade.conf"
printf '/etc/' >"$rules/base"
check_default 0 'separate rule files without final newlines'
ln -s missing "$rules/broken"
check_default 2 'a failed source invalidates earlier complete rules'

rc=0
REMOTE_ROOT="${root}'" SSH_CMD="$TMP/bin/ssh_fail" KEEP_CMD='' bash "$SUT" >"$TMP/out" 2>&1 || rc=$?
if [ "$rc" -eq 2 ] && grep -qx 'FATAL: invalid REMOTE_ROOT' "$TMP/out"; then
	ok "a quote cannot break the remote root assignment"
else
	bad "invalid root was not rejected locally (rc=$rc)"
fi

for opt in --mode --remote; do
	rc=0
	SSH_CMD="$TMP/bin/ssh_fail" bash "$SUT" "$opt" >"$TMP/out" 2>&1 || rc=$?
	if [ "$rc" -eq 2 ] && grep -q 'requires an argument' "$TMP/out"; then
		ok "$opt needs a value, not a missing-file verdict"
	else
		bad "$opt without a value: rc=$rc"
	fi
done

# Support the same single executable path as the deploy caller.
cp "$TMP/bin/ssh" "$TMP/bin/with space"
rc=$(drive "$TMP/keep-all" "$TMP/bin/with space")
if [ "$rc" -eq 0 ] && grep -q 'would keep all' "$TMP/out"; then
	ok "SSH wrapper path containing whitespace"
else
	bad "SSH wrapper path was split (rc=$rc)"
fi

# Keep-list entries must obey the same rules install and reinstall enforce.
cp "$TMP/alt/scripts/zoro-keep-paths.list" "$TMP/alt/zoro-keep.orig"
printf '/etc/ok\netc/relative\n' >"$TMP/alt/scripts/zoro-keep-paths.list"
rc=$(DEPLOY_REPO="$TMP/alt" drive "$TMP/keep-all")
if [ "$rc" -eq 2 ] && grep -q 'not absolute: etc/relative' "$TMP/out"; then
	ok "audit refuses a relative Zoro inventory entry instead of calling it kept"
else
	bad "audit accepted a relative Zoro inventory entry (rc=$rc: $(tail -1 "$TMP/out"))"
fi
printf '/etc/ok\n/etc/hosts*\n' >"$TMP/alt/scripts/zoro-keep-paths.list"
rc=$(DEPLOY_REPO="$TMP/alt" drive "$TMP/keep-all")
if [ "$rc" -eq 2 ] && grep -q 'unsafe characters: /etc/hosts\*' "$TMP/out"; then
	ok "audit refuses a glob-bearing Zoro inventory entry"
else
	bad "audit accepted a glob-bearing Zoro inventory entry (rc=$rc)"
fi
mv "$TMP/alt/zoro-keep.orig" "$TMP/alt/scripts/zoro-keep-paths.list"

echo "RESULT: $pass passed, $fail failed"
# Pin the total so retiring a case cannot pass silently.
[ "$fail" -eq 0 ] && [ "$pass" -eq 31 ]
