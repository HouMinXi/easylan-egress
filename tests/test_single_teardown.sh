#!/bin/bash
# The watchdog owns teardown. Verify the command's status and the resources
# it leaves behind, including when the live daemon still holds its lock.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for tool in bwrap unshare nft ip jq flock; do
	if ! command -v "$tool" >/dev/null; then
		printf 'SKIP: teardown lab requires %s\n' "$tool"
		exit 2
	fi
done
if ! unshare -Urn true 2>/dev/null; then
	echo 'SKIP: private user and network namespaces are unavailable'
	exit 2
fi

exec bwrap --die-with-parent --unshare-user --uid 0 --gid 0 \
	--unshare-net --unshare-pid --unshare-ipc --cap-add CAP_NET_ADMIN \
	--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
	--symlink usr/lib64 /lib64 --symlink usr/sbin /sbin \
	--proc /proc --dev /dev --tmpfs /etc --tmpfs /var --tmpfs /run \
	--tmpfs /tmp --tmpfs /usr/local --ro-bind "$ROOT" /repo \
	--chdir /tmp --clearenv --setenv PATH /usr/bin:/bin:/usr/sbin \
	--setenv HOST_NET "$(readlink /proc/self/ns/net)" -- /bin/bash -s <<'LAB'
set -euo pipefail
[[ -n $HOST_NET && $(readlink /proc/self/ns/net) != "$HOST_NET" ]]
[[ $(ip -j link show | jq -er '.[].ifname') == lo ]]
initial=$(nft -j list tables | jq -ce '[.nftables[] | .table // empty]')
[[ $initial == '[]' ]]

lab=$(mktemp -d)
mkdir -p "$lab/bin" "$lab/teardown-bin" /etc/surflare /var/lock
export REAL_NFT
REAL_NFT=$(command -v nft)
# Provide the teardown tools without inheriting installed vendor binaries.
for tool in awk cat flock grep ip jq nft readlink rm sed timeout tr; do
	ln -s "$(command -v "$tool")" "$lab/teardown-bin/$tool"
done
if PATH="$lab/teardown-bin" command -v surflare-proxy >/dev/null; then
	echo 'FAIL: teardown lab unexpectedly includes the vendor runtime' >&2
	exit 1
fi
printf 'DISTRIB_ID=OpenWrt\n' >/etc/openwrt_release
printf '%s\n' "$$" >/run/surflare_watchdog.pid
printf 'site state\n' >/run/site-keep
files=(surflare_watchdog.killswitch_ready surflare_watchdog.storm_cool_until
	surflare_503_state surflare_503_state.tmp)

# Use the real snapshot tools even when a particular watchdog invocation
# sees a failing nft command. Paths outside this list are not under test.
snapshot() {
	local scope=${1:-all} family f
	"$REAL_NFT" -j -s -a list ruleset | jq -cS --arg scope "$scope" '
		.nftables |= map(select($scope != "cleaned" or
			((.table.name? // .chain.table? // .set.table? //
			  .rule.table? // "") as $name |
			 ["killswitch", "cn_dns_direct", "sw_lan_tproxy",
			  "surflare", "surflare_moat"] | index($name) | not)))' || return 1
	for family in -4 -6; do
		ip "$family" -j rule show | jq -cS --arg scope "$scope" '
			map(select($scope != "cleaned" or .fwmark != "0x1" or
			           (.table | tostring) != "100"))' || return 1
	done
	local -a selected=()
	[[ $scope != all ]] || selected=("${files[@]}")
	for f in "${selected[@]}" surflare_watchdog.pid site-keep; do
		if [[ -e /run/$f || -L /run/$f ]]; then
			stat -c '%n %f %u %g %i %y %z' "/run/$f" || return 1
			sha256sum "/run/$f" || return 1
		fi
	done
	sha256sum /etc/surflare/mode.conf
}

mode() { printf 'MODE=rule\nSESSION_MODE=%s\n' "$1" >/etc/surflare/mode.conf; }

seed() {
	local session=$1 f family
	mode "$session"
	bash -c '. /repo/surflare_watchdog.sh --source-only && _ensure_dns_enforce'
	for f in killswitch cn_dns_direct sw_lan_tproxy surflare surflare_moat; do
		nft add table inet "$f"
	done
	for f in "${files[@]}"; do
		printf '%s seed\n' "$f" >"/run/$f"
	done
	for family in -4 -6; do
		ip "$family" rule add pref 22441 fwmark 1 lookup 100
		ip "$family" rule add pref 22442 fwmark 1 lookup 100
	done
}

# Rebuild this lab's reference policy between cases.
reset_fixture() {
	nft flush ruleset
	nft -f - <<'NFT'
add table inet site_keep
add chain inet site_keep sentinel
add rule inet site_keep sentinel counter accept
NFT
	local family f
	for family in -4 -6; do
		ip "$family" rule del pref 22441 fwmark 1 lookup 100 2>/dev/null || :
		ip "$family" rule del pref 22442 fwmark 1 lookup 100 2>/dev/null || :
	done
	for f in "${files[@]}"; do
		rm -f "/run/$f"
	done
	mode surflare
	site=$(snapshot)
}

ip -4 rule add pref 22444 fwmark 7 lookup 101
ip -6 rule add pref 22444 fwmark 7 lookup 101

# Only intervene at the requested nft operation. A trace marks a reached
# fault; every other operation, including reads made by the fixture, is real.
cat >"$lab/bin/nft" <<'STUB'
#!/bin/bash
case "$FAULT:$*" in
surviving-table:'delete table inet killswitch') ;;
failed-readback:'list tables') ;;
*) exec "$REAL_NFT" "$@" ;;
esac
printf '%s\n' "$*" >>"$WITNESS"
[[ $FAULT == surviving-table ]]
STUB
chmod +x "$lab/bin/nft"

pass=0 fail=0
check() {
	local label=$1
	shift
	if "$@"; then
		printf 'PASS: %s\n' "$label"
		pass=$((pass + 1))
	else
		printf 'FAIL: %s (rc=%s)\n' "$label" "$status"
		printf '%s\n' "$after"
		cat /dev/kmsg >&2
		fail=$((fail + 1))
	fi
}

run() {
	: >/dev/kmsg
	status=0
	PATH="${TEARDOWN_PATH:-$PATH}" /bin/bash /repo/surflare_watchdog.sh "$1" ||
		status=$?
	# Keep actual state unfiltered: cleanup leftovers must fail the comparison
	# with the pre-run expectation that omits those objects.
	after=$(snapshot all)
}

# Work even with both daemon locks held and no vendor runtime. The pidfile
# is in the site-only reference state and must not get overwritten.
reset_fixture
seed surflare
nft list table ip dns_enforce >/dev/null
{
	flock -n 9
	flock -n 7
	TEARDOWN_PATH="$lab/teardown-bin" run --teardown 7>&- 9>&-
} 9>/run/surflare_watchdog.singleton.lock 7>/run/surflare_watchdog.instance.lock
check 'ordinary teardown works with daemon locks held and no vendor runtime' \
	test "$status" = 0
check 'ordinary teardown leaves only site policy and the live pidfile' \
	test "$after" = "$site"

# Refuse the DNS step under contention, but finish independent cleanup.
reset_fixture
seed surflare
expected=$(snapshot cleaned)
{
	flock -n 9
	run --teardown 9>&-
} 9>/var/lock/zoro-exit.lock
check 'ordinary teardown reports a busy policy lock' test "$status" = 1
check 'ordinary teardown identifies the busy policy lock' \
	grep -Fq 'DNS policy lock busy' /dev/kmsg
check 'busy DNS lock preserves DNS and site state while independent cleanup completes' \
	test "$after" = "$expected"

for entry in --teardown --teardown-all; do
	reset_fixture
	seed retired
	nft list table inet dns_enforce >/dev/null
	mode surflare
	expected=$(snapshot cleaned)
	run "$entry"
	check "$entry reports the DNS family conflict" test "$status" = 1
	check "$entry identifies the family conflict in its log" \
		grep -Fq 'conflicting DNS enforcement table; teardown refused' /dev/kmsg
	check "$entry preserves conflicting DNS and site state while independent cleanup completes" \
		test "$after" = "$expected"
done

reset_fixture
seed surflare
# Replace the owned table with a site table of the same family and name.
nft delete table ip dns_enforce
nft -f - <<'NFT'
add table ip dns_enforce
add chain ip dns_enforce site_dns
add rule ip dns_enforce site_dns counter accept
NFT
expected=$(snapshot cleaned)
run --teardown
check 'ordinary teardown refuses an unowned DNS table' test "$status" = 1
check 'ordinary teardown identifies the ownership refusal' \
	grep -Fq 'DNS enforcement ownership unverified; teardown refused' /dev/kmsg
check 'ownership conflict preserves DNS and site state while independent cleanup completes' \
	test "$after" = "$expected"

for fault in surviving-table failed-readback; do
	reset_fixture
	seed surflare
	witness="$lab/witness"
	: >"$witness"
	FAULT="$fault" WITNESS="$witness" TEARDOWN_PATH="$lab/bin:$PATH" run --teardown
	if [[ $fault == surviving-table ]]; then
		check 'the simulated delete really leaves a killswitch in the kernel' \
			nft list table inet killswitch
		check 'the watchdog attempted the delete' \
			grep -Fxq 'delete table inet killswitch' "$witness"
	else
		check 'the watchdog reached the final table query' \
			grep -Fxq 'list tables' "$witness"
		check 'the readback fault occurs after cleanup' test "$after" = "$site"
	fi
	check "$fault is reported as a failure by the command" test "$status" = 1
done

printf 'RESULT: %s passed, %s failed\n' "$pass" "$fail"
[[ $fail == 0 && $pass == 20 ]]
LAB
