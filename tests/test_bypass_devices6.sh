#!/bin/bash
# Drive the real refill with both iproute2 neighbor row layouts. Check the
# kernel sets rather than the spelling of the parser.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for tool in bwrap unshare nft ip jq; do
	if ! command -v "$tool" >/dev/null; then
		printf 'SKIP: IPv6 neighbor lab requires %s\n' "$tool"
		exit 2
	fi
done
if ! unshare -Urn true 2>/dev/null; then
	echo 'SKIP: private user and network namespaces are unavailable'
	exit 2
fi

run_mode() {
	bwrap --die-with-parent --unshare-user --uid 0 --gid 0 \
		--unshare-net --unshare-pid --unshare-ipc --cap-add CAP_NET_ADMIN \
		--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
		--symlink usr/lib64 /lib64 --symlink usr/sbin /sbin \
		--proc /proc --dev /dev --tmpfs /etc --tmpfs /var --tmpfs /run \
		--tmpfs /tmp --tmpfs /usr/local --ro-bind "$ROOT" /repo \
		--chdir /tmp --clearenv --setenv PATH /usr/bin:/bin:/usr/sbin \
		--setenv HOST_NET "$(readlink /proc/self/ns/net)" \
		--setenv TEST_MODE "$1" -- /bin/bash -s <<'LAB'
set -euo pipefail
[[ -n $HOST_NET && $(readlink /proc/self/ns/net) != "$HOST_NET" ]]
[[ $(ip -j link show | jq -er '.[].ifname') == lo ]]
initial=$(nft -j list tables | jq -ce '[.nftables[] | .table // empty]')
[[ $initial == '[]' ]]

lab=$(mktemp -d)
rt=/tmp
mkdir -p /etc/surflare /var/lock
printf 'DISTRIB_ID=OpenWrt\n' >/etc/openwrt_release
printf 'MODE=%s\nSESSION_MODE=retired\n' "$TEST_MODE" >/etc/surflare/mode.conf
printf '02:00:00:00:ab:31\n' >/etc/surflare/bypass-macs.conf
printf '0 02:00:00:00:ab:31 192.0.2.31 fixture *\n' >"$rt/dhcp.leases"
touch -d '10 seconds ago' "$rt/dhcp.leases"
nft -f "/repo/router/$TEST_MODE/surflare-lan-tproxy.nft"
nft -f - <<'NFT'
add table inet killswitch
add set inet killswitch bypass_src { type ipv4_addr; }
add set inet killswitch bypass_src6 { type ipv6_addr; }
NFT
bash -c '. /repo/surflare_watchdog.sh --source-only && _ensure_dns_enforce'

refresh() (
	set +eu +o pipefail
	# shellcheck disable=SC1091
	. /repo/surflare_watchdog.sh --source-only || exit 1
	ip() {
		if [[ $* == '-6 neigh show dev br-lan' ]]; then
			cat "$lab/neighbors"
		else
			command ip "$@"
		fi
	}
	_update_bypass_devices
)

sets=('sw_lan_tproxy bypass_devices6' 'killswitch bypass_src6'
	'dns_enforce vpn_bypass6')
pass=0 fail=0
for dev_field in '' ' dev br-lan'; do
	label='without dev'
	[[ -z $dev_field ]] || label='with dev'
	printf '%s%s lladdr %s %s\n' \
		2001:db8:77::31 "$dev_field" 02:00:00:00:ab:31 REACHABLE \
		fd77::31 "$dev_field" 02:00:00:00:ab:31 STALE \
		fe80::31 "$dev_field" 02:00:00:00:ab:31 STALE \
		2001:db8:77::32 "$dev_field" 02:00:00:00:ab:32 REACHABLE \
		fd77::32 "$dev_field" 02:00:00:00:ab:31 FAILED >"$lab/neighbors"
	# Each layout must populate the sets itself.
	for dest in "${sets[@]}"; do
		read -r table set <<<"$dest"
		nft flush set inet "$table" "$set"
	done
	refresh
	for dest in "${sets[@]}"; do
		read -r table set <<<"$dest"
		got=$(nft -j list set inet "$table" "$set" |
			jq -er '.nftables[] | .set? | select(.) | (.elem // []) | sort | join(",")')
		if [[ $got == '2001:db8:77::31,fd77::31' ]]; then
			printf 'PASS: %s %s: %s\n' "$TEST_MODE" "$label" "$dest"
			pass=$((pass + 1))
		else
			printf 'FAIL: %s %s: %s (got [%s])\n' "$TEST_MODE" "$label" "$dest" "$got"
			fail=$((fail + 1))
		fi
	done
done
printf 'RESULT: %s: %s passed, %s failed\n' "$TEST_MODE" "$pass" "$fail"
[[ $fail == 0 && $pass == 6 ]]
LAB
}

rc=0
for mode in rule global; do
	run_mode "$mode" || rc=1
done
exit "$rc"
