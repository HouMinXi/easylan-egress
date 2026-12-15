#!/bin/bash
# End-to-end netns lifecycle verification for SESSION_MODE=retired.
set -u
cd "$(dirname "$0")/.." || exit 1
ROOT=$(pwd)

if [ "${1:-}" != "--inner" ]; then
	if ! command -v bwrap >/dev/null 2>&1 ||
		! bwrap --unshare-user --uid 0 --gid 0 --unshare-net --unshare-pid \
			--cap-add CAP_NET_ADMIN --cap-add CAP_NET_RAW --cap-add CAP_SYS_ADMIN \
			--cap-add CAP_NET_BIND_SERVICE \
			--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
			--symlink usr/lib64 /lib64 --symlink usr/sbin /sbin \
			--proc /proc --dev /dev --tmpfs /etc --tmpfs /tmp --tmpfs /run --tmpfs /var \
			/bin/true 2>/dev/null; then
		echo "SKIP: bwrap with user+net namespaces and CAP_NET_ADMIN is required"
		exit 2
	fi
	_host_net=$(readlink /proc/self/ns/net) || exit 1
	exec bwrap --die-with-parent --unshare-user --uid 0 --gid 0 \
		--unshare-net --unshare-pid --unshare-ipc --unshare-uts \
		--cap-add CAP_NET_ADMIN --cap-add CAP_NET_RAW --cap-add CAP_SYS_ADMIN \
		--cap-add CAP_NET_BIND_SERVICE \
		--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
		--symlink usr/lib64 /lib64 --symlink usr/sbin /sbin \
		--proc /proc --dev /dev --tmpfs /etc --tmpfs /tmp --tmpfs /run --tmpfs /var \
		--tmpfs /usr/local --ro-bind "$ROOT" /repo \
		--clearenv --setenv HOST_NET_NS "$_host_net" \
		--setenv PATH /work/bin:/usr/sbin:/usr/bin:/sbin:/bin \
		/bin/bash /repo/tests/test_sessionless_lifecycle.sh --inner
fi

if [[ -z ${HOST_NET_NS:-} || $(readlink /proc/self/ns/net) == "$HOST_NET_NS" ||
$ROOT != /repo ]]; then
	echo 'FAIL: not in the private lifecycle network namespace'
	exit 1
fi
for _mount in /etc /run /tmp /var /usr/local; do
	if [[ $(stat -f -c %T "$_mount") != tmpfs ]]; then
		printf 'FAIL: %s is not on the private tmpfs\n' "$_mount"
		exit 1
	fi
done

PASS=0
FAIL=0
ok() {
	PASS=$((PASS + 1))
	printf 'PASS: %s\n' "$1"
}
bad() {
	FAIL=$((FAIL + 1))
	printf 'FAIL: %s\n' "$1"
}

# Prints the state the tproxy assertions are about, so a red run says which term
# failed and why: the rules as nft actually reports them (interface, protocol,
# action, comment), how many elements each CN set holds, and whether the fixture
# files the hotplug reads were there at all.
_dump_tproxy() {
	printf '  NET: cause=%s\n' "$1"
	nft list table inet sw_lan_tproxy 2>&1 | sed -n '1,40p' | sed 's/^/    /'
	for _s in cn_direct cn6_direct; do
		_n=unknown
		if command -v python3 >/dev/null 2>&1; then
			_n=$(nft -j list set inet sw_lan_tproxy "$_s" 2>/dev/null | python3 -c '
import json, sys
try:
    doc = json.load(sys.stdin)
except Exception:
    print("unparsable")
    raise SystemExit
sets = [o["set"] for o in doc.get("nftables", []) if "set" in o]
print(len(sets[0].get("elem", [])) if sets else "no-set")
' 2>/dev/null || echo "python3-failed")
		fi
		printf '  NET: %s elements=%s\n' "$_s" "$_n"
	done
	ls -l /etc/surflare/ 2>&1 | sed -n '1,12p' | sed 's/^/    /'
	for _f in cn_ipv4.txt cn_ipv6.txt cn_ipv4_extra.txt; do
		if [ -f "/etc/surflare/$_f" ]; then
			printf '  NET: %s=%s line(s) [%s]\n' "$_f" "$(wc -l </etc/surflare/$_f)" \
				"$(head -c 120 "/etc/surflare/$_f" | tr '\n' ' ')"
		fi
	done
}

SC=$(mktemp -d) || exit 1
mkdir -p /etc/surflare /etc/init.d /var/lock /run/surflare /work/bin "$SC/output"
: >/dev/kmsg
printf 'DISTRIB_ID=OpenWrt\n' >/etc/openwrt_release
printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n' >/etc/passwd
printf 'root:x:0:\nnogroup:x:65534:\n' >/etc/group
printf 'tcp 6 TCP\nudp 17 UDP\nicmp 1 ICMP\n' >/etc/protocols
printf 'hosts: files dns\n' >/etc/nsswitch.conf
cp /repo/router/rule/surflare-lan-tproxy.nft /etc/surflare-lan-tproxy.nft
printf '{}' >/etc/zoro-n100-primary.json
printf 'on\n' >/etc/zoro-exit.requested
printf 'MODE="rule"\nSESSION_MODE="retired"\n' >/etc/surflare/mode.conf
printf '203.0.113.128/25\n' >/etc/surflare/cn_ipv4.txt
: >/etc/surflare/cn_ipv4_extra.txt
: >/etc/surflare/bypass-macs.conf

for svc in smartdns dnsmasq zoro-xray firewall; do
	cat >"/etc/init.d/$svc" <<'EOF'
#!/bin/sh
exit 0
EOF
	chmod 755 "/etc/init.d/$svc"
done

export ZORO_TEST_MODE=1
export ZORO_EXIT_BIN=/repo/router/zoro-exit
export ZORO_NFT=nft
export ZORO_IP=ip
export ZORO_SS=ss
export ZORO_CURL=curl
export ZORO_LOGGER=/work/bin/logger
export ZORO_SERVICE=/etc/init.d/zoro-xray
export ZORO_PROBE_URL=http://127.0.0.1:7890/probe
export ZORO_PROBE_TIMEOUT=2
export ZORO_SOCKS_PORT=7890
export ZORO_DNSPY=python3
export ZORO_STATE_FILE=/etc/zoro-exit.requested
export ZORO_LOCK_FILE=/var/lock/zoro-exit.lock
export ZORO_CONFIG=/etc/zoro-n100-primary.json
export ZORO_MODE_CONF=/etc/surflare/mode.conf

cat >/work/bin/logger <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 /work/bin/logger

# Establish router + LAN client + WAN peer netns topology.
ip link set lo up
ip link add br-lan type bridge
ip addr add 10.77.0.1/24 dev br-lan
ip link set br-lan up
echo 1 >/proc/sys/net/ipv4/ip_forward
for iface in all br-lan; do
	echo 0 >"/proc/sys/net/ipv4/conf/$iface/rp_filter" 2>/dev/null || true
	echo 0 >"/proc/sys/net/ipv4/conf/$iface/src_valid_mark" 2>/dev/null || true
done

unshare --net sleep 300 >/dev/null 2>&1 &
PEER_PID=$!
unshare --net sleep 300 >/dev/null 2>&1 &
CLIENT_PID=$!
sleep 0.3

ip link add wan0 type veth peer name p_wan
ip link set p_wan netns "$PEER_PID"
ip addr add 10.78.0.2/24 dev wan0
ip link set wan0 up
ip route add default via 10.78.0.1 dev wan0

nsenter -t "$PEER_PID" -n -- ip link set lo up
nsenter -t "$PEER_PID" -n -- ip addr add 10.78.0.1/24 dev p_wan
nsenter -t "$PEER_PID" -n -- ip link set p_wan up
nsenter -t "$PEER_PID" -n -- ip addr add 203.0.113.10/32 dev lo
nsenter -t "$PEER_PID" -n -- ip addr add 203.0.113.130/32 dev lo
nsenter -t "$PEER_PID" -n -- ip addr add 198.51.100.130/32 dev lo
nsenter -t "$PEER_PID" -n -- ip addr add 198.51.100.5/32 dev lo
nsenter -t "$PEER_PID" -n -- ip route add 10.77.0.0/24 via 10.78.0.2 dev p_wan

ip link add lan0 type veth peer name eth_c
ip link set lan0 master br-lan
ip link set lan0 up
ip link set eth_c netns "$CLIENT_PID"
nsenter -t "$CLIENT_PID" -n -- ip link set lo up
nsenter -t "$CLIENT_PID" -n -- ip addr add 10.77.0.31/24 dev eth_c
nsenter -t "$CLIENT_PID" -n -- ip link set eth_c up
nsenter -t "$CLIENT_PID" -n -- ip route add default via 10.77.0.1 dev eth_c

# Start tproxy TCP+UDP listener on :7895 + SOCKS5 responder on :7890 in router ns.
cat >"$SC/tproxy_srv.py" <<PYEOF
import json, socket, struct, threading
from pathlib import Path

LOG = Path("$SC/srv_7895.jsonl")
READY = Path("$SC/srv_7895.ready")
IP_TRANSPARENT = 19
IP_RECVORIGDSTADDR = 20

def record(row):
    with LOG.open('a') as f:
        f.write(json.dumps(row) + '\n')

def tcp_7895():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
    s.bind(('0.0.0.0', 7895))
    s.listen(32)
    READY.write_text('1')
    while True:
        c, addr = s.accept()
        orig = c.getsockname()
        record({'proto': 'tcp', 'src': addr[0], 'dst': orig[0], 'dport': orig[1]})
        c.sendall(b'VIA_7895')
        c.close()

def udp_7895():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
    s.setsockopt(socket.SOL_IP, IP_RECVORIGDSTADDR, 1)
    s.bind(('0.0.0.0', 7895))
    while True:
        data, ancdata, _, addr = s.recvmsg(2048, 256)
        dst = None
        for level, typ, val in ancdata:
            if level == socket.SOL_IP and typ == IP_RECVORIGDSTADDR and len(val) >= 8:
                port = struct.unpack('!H', val[2:4])[0]
                ip = socket.inet_ntoa(val[4:8])
                dst = (ip, port)
        record({'proto': 'udp', 'src': addr[0], 'dst': dst[0] if dst else '', 'dport': dst[1] if dst else 0})
        if dst and len(data) >= 2:
            rsp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rsp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rsp.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
            rsp.bind(dst)
            txid = data[:2]
            pkt = txid + b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00' + data[12:]
            rsp.sendto(pkt, addr)
            rsp.close()

def socks_7890():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 7890))
    s.listen(16)
    while True:
        c, _ = s.accept()
        try:
            hdr = c.recv(256)
            if hdr.startswith(b'\x05'):
                c.sendall(b'\x05\x00')
                c.recv(256)
                c.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x1e\xd2')
                c.recv(1024)
                c.sendall(b'HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n')
        finally:
            c.close()

threading.Thread(target=tcp_7895, daemon=True).start()
threading.Thread(target=udp_7895, daemon=True).start()
threading.Thread(target=socks_7890, daemon=True).start()
threading.Event().wait()
PYEOF
python3 "$SC/tproxy_srv.py" &
TPROXY_PID=$!

# Direct TCP receiver in wanpeer netns on static + dynamically-added CN IPs
cat >"$SC/direct_srv.py" <<PYEOF
import json, socket, threading
from pathlib import Path

LOG = Path("$SC/srv_direct.jsonl")
READY = Path("$SC/srv_direct.ready")

def serve(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, 8443))
    s.listen(32)
    while True:
        c, addr = s.accept()
        with LOG.open('a') as f:
            f.write(json.dumps({'dst': ip, 'src': addr[0]}) + '\n')
        c.sendall(b'DIRECT_203')
        c.close()

for addr in ('203.0.113.10', '203.0.113.130', '198.51.100.130', '198.51.100.5'):
    threading.Thread(target=serve, args=(addr,), daemon=True).start()
READY.write_text('1')
threading.Event().wait()
PYEOF
nsenter -t "$PEER_PID" -n -- python3 "$SC/direct_srv.py" &
DIRECT_PID=$!

cleanup_pids() {
	for p in "${WD_PID:-}" "${SP_PID:-}" "$TPROXY_PID" "$DIRECT_PID" "$PEER_PID" "$CLIENT_PID"; do
		[ -n "$p" ] && kill "$p" 2>/dev/null || true
	done
	rm -rf "$SC" 2>/dev/null || true
}
trap cleanup_pids EXIT

for _ in $(seq 1 50); do
	[ -f "$SC/srv_7895.ready" ] && [ -f "$SC/srv_direct.ready" ] && break
	sleep 0.1
done

tcp_fetch() {
	python3 - "$1" "$2" <<'PYEOF'
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.5)
    data = s.recv(64).decode()
    s.close()
    print(data)
except Exception as e:
    print(f'ERR:{e}')
    sys.exit(1)
PYEOF
}

udp_dns_probe() {
	python3 - "$1" <<'PYEOF'
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.5)
pkt = struct.pack('>HHHHHH', 0x5152, 0x0100, 1, 0, 0, 0) + b'\x04test\x03com\x00\x00\x01\x00\x01'
s.sendto(pkt, (sys.argv[1], 53))
data, _ = s.recvfrom(512)
s.close()
sys.exit(0 if data[:2] == b'\x51\x52' else 1)
PYEOF
}

# --- Case 1: Cold boot + bootlock handoff + stamp clearing ----------------
nft -f - <<'NFTEOF'
table inet surflare_boot_lock {
	chain forward { type filter hook forward priority filter; policy drop; }
	chain output { type filter hook output priority filter; policy drop; }
}
NFTEOF

# Pre-seed a fresh <300s restore stamp and stale storm_cool_until; startup must clear both.
date +%s >/run/surflare/zoro_mode_restore.stamp
echo "$(($(date +%s) + 600))" >/run/surflare_watchdog.storm_cool_until

sed "s/^CHECK_INTERVAL=.*/CHECK_INTERVAL=1/; s/^HEARTBEAT_INTERVAL=.*/HEARTBEAT_INTERVAL=1/; s|>/dev/kmsg|>>$SC/wd_kmsg.log|g" \
	/repo/surflare_watchdog.sh >"$SC/wd_test.sh"
chmod 755 "$SC/wd_test.sh"
: >"$SC/wd_kmsg.log"

/bin/bash "$SC/wd_test.sh" >"$SC/wd.out" 2>"$SC/wd.err" &
WD_PID=$!

ready=0
for _ in $(seq 1 80); do
	if ! nft list table inet surflare_boot_lock >/dev/null 2>&1 &&
		nft list table inet sw_lan_tproxy >/dev/null 2>&1 &&
		nft list table inet killswitch >/dev/null 2>&1 &&
		nft list chain inet surflare output 2>/dev/null | grep -q 'dport 53' &&
		nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"' &&
		[ ! -e /run/surflare_watchdog.storm_cool_until ]; then
		ready=1
		break
	fi
	sleep 0.2
done
[ "$ready" -eq 1 ] &&
	ok "cold boot removed bootlock, cleared fresh restore stamp and storm_cool_until, and converged Zoro" ||
	bad "cold boot failed to converge or clear stamps/storm_cool_until (err=$(tail -n 10 "$SC/wd.err"))"

if ! nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -qE 'iifname "br-lan".*meta l4proto tcp reject.*comment "surflare-retired"'; then
	ok "cold boot replaced :10800 catch with retired IPv4 TCP reject anchor"
else
	bad "sw_lan_tproxy prerouting missing retired anchor or still contains :10800"
fi

if nft list chain inet surflare output 2>/dev/null | grep -q 'type route hook output priority mangle'; then
	ok "retired inet surflare output uses type route hook"
else
	bad "retired inet surflare output does not use type route hook"
fi

r_ext=$(tcp_fetch 203.0.113.10 8443 || true)
r_cn=$(tcp_fetch 203.0.113.130 8443 || true)
l_ext=$(nsenter -t "$CLIENT_PID" -n -- bash -c "$(declare -f tcp_fetch); tcp_fetch 203.0.113.10 8443" || true)
l_cn=$(nsenter -t "$CLIENT_PID" -n -- bash -c "$(declare -f tcp_fetch); tcp_fetch 203.0.113.130 8443" || true)
r_dns=0
udp_dns_probe 203.0.113.10 || r_dns=1

if [ "$r_ext" = "VIA_7895" ] && [ "$r_dns" -eq 0 ] && [ "$r_cn" = "DIRECT_203" ] &&
	[ "$l_ext" = "VIA_7895" ] && [ "$l_cn" = "DIRECT_203" ]; then
	ok "router non-CN TCP/DNS reroutes via type-route to :7895 while CN goes direct"
else
	bad "traffic path mismatch r_ext=$r_ext r_dns=$r_dns r_cn=$r_cn l_ext=$l_ext l_cn=$l_cn"
fi

hb_ready=0
for _ in $(seq 1 100); do
	if [ "$(grep -c 'Sessionless egress active (SESSION_MODE=retired)' "$SC/wd_kmsg.log" 2>/dev/null || true)" -ge 2 ]; then
		hb_ready=1
		break
	fi
	sleep 0.25
done
if [ "$hb_ready" -eq 1 ] &&
	[ "$(grep -c 'Retired substrate installed (inet surflare type route)' "$SC/wd_kmsg.log" 2>/dev/null || true)" -eq 1 ] &&
	! grep -qE 'Local VPN state lost|VPN healthy|Storm protection|Tombstone|Diagnosis|diag state export|failed to acquire reconnect lock' "$SC/wd_kmsg.log" 2>/dev/null &&
	[ ! -f /var/log/surflare/diag_state.json ] &&
	nft list chain inet surflare output 2>/dev/null | grep -q 'dport 53' &&
	nft list chain inet surflare output 2>/dev/null | grep -q 'ip daddr @cn_output accept' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"'; then
	ok "retired main loop skips active health/reconnect paths across multiple ticks"
else
	bad "retired main loop fell into active health path (hb=$hb_ready kmsg=$(tail -n 15 "$SC/wd_kmsg.log"))"
fi

# --- Case 1b: Live CN CIDR mtime reload updates all 3 tables -------------
sleep 1.1
printf '203.0.113.128/25\n198.51.100.128/25\n' >/etc/surflare/cn_ipv4.txt
printf '198.51.100.0/25\n' >/etc/surflare/cn_ipv4_extra.txt
cn_synced=0
for _ in $(seq 1 60); do
	if nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q '198\.51\.100\.128/25' &&
		nft list set inet surflare cn_output 2>/dev/null | grep -q '198\.51\.100\.0/25' &&
		nft list set inet killswitch bypass_ipv4 2>/dev/null | grep -q '198\.51\.100\.128/25'; then
		cn_synced=1
		break
	fi
	sleep 0.25
done
r_cn2=$(tcp_fetch 198.51.100.5 8443 || true)
l_cn2=$(nsenter -t "$CLIENT_PID" -n -- bash -c "$(declare -f tcp_fetch); tcp_fetch 198.51.100.130 8443" || true)
if [ "$cn_synced" -eq 1 ] && [ "$r_cn2" = "DIRECT_203" ] && [ "$l_cn2" = "DIRECT_203" ]; then
	ok "live CN CIDR reload updates cn_direct, cn_output (with extra), and killswitch bypass_ipv4"
else
	bad "live CN CIDR reload failed (synced=$cn_synced r_cn2=$r_cn2 l_cn2=$l_cn2)"
fi

# Standalone cn_ipv4_extra.txt with empty cn_ipv4.txt must also load cleanly.
sleep 1.1
: >/etc/surflare/cn_ipv4.txt
printf '198.51.100.0/25\n' >/etc/surflare/cn_ipv4_extra.txt
extra_only=0
for _ in $(seq 1 50); do
	if nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q '198\.51\.100\.0/25' &&
		! nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q '198\.51\.100\.128/25' &&
		nft list set inet killswitch bypass_ipv4 2>/dev/null | grep -q '198\.51\.100\.0/25' &&
		! nft list set inet killswitch bypass_ipv4 2>/dev/null | grep -q '198\.51\.100\.128/25' &&
		nft list set inet surflare cn_output 2>/dev/null | grep -q '198\.51\.100\.0/25' &&
		! nft list set inet surflare cn_output 2>/dev/null | grep -q '198\.51\.100\.128/25'; then
		extra_only=1
		break
	fi
	sleep 0.25
done
if [ "$extra_only" -eq 1 ] && [ "$(tcp_fetch 198.51.100.5 8443 || true)" = "DIRECT_203" ]; then
	ok "standalone cn_ipv4_extra.txt reloads cn_direct, cn_output, and killswitch bypass_ipv4 without cn_ipv4.txt"
else
	bad "standalone cn_ipv4_extra.txt reload failed (extra_only=$extra_only)"
fi
sleep 1.1
printf '203.0.113.128/25\n198.51.100.128/25\n' >/etc/surflare/cn_ipv4.txt

# --- Case 1c: Wiped sw_lan_tproxy@cn_direct refills without rebuilding table ----
_pre_zoro_h=$(nft -a list chain inet sw_lan_tproxy prerouting 2>/dev/null |
	awk '/comment "zoro-exit"/ { print $NF; exit }')
_pre_zoro_dns_h=$(nft -a list chain inet surflare output 2>/dev/null |
	awk '/dport 53/ && /comment "zoro-exit"/ { print $NF }' | paste -sd, -)
date +%s >/run/surflare/zoro_mode_restore.stamp
nft flush set inet sw_lan_tproxy cn_direct
refilled=0
for _ in $(seq 1 50); do
	if nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q 'elements' &&
		nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"'; then
		refilled=1
		break
	fi
	sleep 0.2
done
_post_zoro_h=$(nft -a list chain inet sw_lan_tproxy prerouting 2>/dev/null |
	awk '/comment "zoro-exit"/ { print $NF; exit }')
_post_zoro_dns_h=$(nft -a list chain inet surflare output 2>/dev/null |
	awk '/dport 53/ && /comment "zoro-exit"/ { print $NF }' | paste -sd, -)
_stamp_kept=0
[ -f /run/surflare/zoro_mode_restore.stamp ] && _stamp_kept=1
rm -f /run/surflare/zoro_mode_restore.stamp
if [ "$refilled" -eq 1 ] && [ -n "$_pre_zoro_h" ] &&
	[ "$_post_zoro_h" = "$_pre_zoro_h" ] && [ -n "$_pre_zoro_dns_h" ] &&
	[ "$_post_zoro_dns_h" = "$_pre_zoro_dns_h" ] && [ "$_stamp_kept" -eq 1 ]; then
	ok "retired loop refills wiped cn_direct directly without destroying sw_lan_tproxy or Zoro rules"
else
	bad "retired loop failed non-destructive cn_direct refill (refilled=$refilled zoro=$_pre_zoro_h/$_post_zoro_h dns=$_pre_zoro_dns_h/$_post_zoro_dns_h stamp=$_stamp_kept)"
fi

# --- Case 1c2: Overlapping CN CIDR failure enters backoff and recovers on mtime change ---
_f0=$(grep -c 'WARN: tproxy cn_direct load failed:' "$SC/wd_kmsg.log" 2>/dev/null || true)
sleep 1.1
printf '203.0.113.128/26\n' >/etc/surflare/cn_ipv4_extra.txt
_bo_seen=0
for _ in $(seq 1 30); do
	if [ "$(grep -c 'WARN: tproxy cn_direct load failed:' "$SC/wd_kmsg.log" 2>/dev/null || true)" -gt "$_f0" ]; then
		_bo_seen=1
		break
	fi
	sleep 0.2
done
nft flush set inet sw_lan_tproxy cn_direct
sleep 2.5
_f1=$(grep -c 'WARN: tproxy cn_direct load failed:' "$SC/wd_kmsg.log" 2>/dev/null || true)
sleep 1.1
printf '198.51.100.0/25\n' >/etc/surflare/cn_ipv4_extra.txt
_bo_rec=0
for _ in $(seq 1 40); do
	if nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q '198\.51\.100\.128/25' &&
		nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q '203\.0\.113\.128/25'; then
		_bo_rec=1
		break
	fi
	sleep 0.2
done
if [ "$_bo_seen" -eq 1 ] && [ "$_f1" -eq "$((_f0 + 1))" ] && [ "$_bo_rec" -eq 1 ]; then
	ok "retired loop throttles failed cn_direct reloads across ticks and recovers on CIDR mtime update"
else
	bad "retired loop backoff failed (seen=$_bo_seen f0=$_f0 f1=$_f1 rec=$_bo_rec)"
fi

# --- Case 1c3: Killswitch repair resets restore stamp and converges Zoro DNS immediately ---
date +%s >/run/surflare/zoro_mode_restore.stamp
nft delete table inet sw_lan_tproxy
nft flush chain inet killswitch forward
_ks_tp_ok=0
for _ in $(seq 1 40); do
	if nft list chain inet killswitch forward 2>/dev/null | grep -q 'reject' &&
		nft list chain inet killswitch output 2>/dev/null | grep -q 'comment "zoro-exit"' &&
		nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"'; then
		_ks_tp_ok=1
		break
	fi
	sleep 0.2
done
date +%s >/run/surflare/zoro_mode_restore.stamp
nft flush chain inet killswitch forward
_ks_only_ok=0
for _ in $(seq 1 40); do
	if nft list chain inet killswitch forward 2>/dev/null | grep -q 'reject' &&
		nft list chain inet killswitch output 2>/dev/null | grep -q 'comment "zoro-exit"'; then
		_ks_only_ok=1
		break
	fi
	sleep 0.2
done
date +%s >/run/surflare/zoro_mode_restore.stamp
nft delete table inet sw_lan_tproxy
_tp_only_ok=0
for _ in $(seq 1 40); do
	if nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"'; then
		_tp_only_ok=1
		break
	fi
	sleep 0.2
done
_ks_dns=0
udp_dns_probe 203.0.113.10 || _ks_dns=1
rm -f /run/surflare/zoro_mode_restore.stamp
if [ "$_ks_tp_ok" -eq 1 ] && [ "$_ks_only_ok" -eq 1 ] && [ "$_tp_only_ok" -eq 1 ] && [ "$_ks_dns" -eq 0 ]; then
	ok "retired loop repairs killswitch and standalone tproxy while clearing restore stamp so Zoro stays active"
else
	bad "retired loop killswitch/Zoro DNS convergence failed (tp=$_ks_tp_ok ks=$_ks_only_ok tp_only=$_tp_only_ok dns=$_ks_dns)"
fi

# --- Case 1c4: Corrupted inet surflare substrate (stale mark 0x1) repairs and clears restore stamp ---
date +%s >/run/surflare/zoro_mode_restore.stamp
_sub_cnt0=$(grep -c 'Retired substrate installed (inet surflare type route)' "$SC/wd_kmsg.log" 2>/dev/null || true)
nft add rule inet surflare output meta l4proto tcp meta mark set 0x00000001 accept
_sub_rep_ok=0
for _ in $(seq 1 40); do
	if [ "$(grep -c 'Retired substrate installed (inet surflare type route)' "$SC/wd_kmsg.log" 2>/dev/null || true)" -eq "$((_sub_cnt0 + 1))" ] &&
		! nft list chain inet surflare output 2>/dev/null | grep -qE 'mark set 0x0*1([^0-9a-fA-F]|$)|10800' &&
		nft list chain inet surflare output 2>/dev/null | grep -q 'dport 53'; then
		_sub_rep_ok=1
		break
	fi
	sleep 0.2
done
_sub_dns=0
udp_dns_probe 203.0.113.10 || _sub_dns=1
rm -f /run/surflare/zoro_mode_restore.stamp
if [ "$_sub_rep_ok" -eq 1 ] && [ "$_sub_dns" -eq 0 ]; then
	ok "retired loop repairs corrupted inet surflare substrate and clears restore stamp for Zoro DNS"
else
	bad "retired loop substrate repair failed (rep=$_sub_rep_ok dns=$_sub_dns)"
fi

# --- Case 1d: Retired main loop reconciles IPv4 and IPv6 bypass devices -----
# --tmpfs /tmp is private to this bwrap session; keep variable-prefixed paths
# for test_suite_isolation.sh while matching production's /tmp/dhcp.leases.
_BWRAP_TMP=/tmp
echo 0 >/proc/sys/net/ipv6/conf/br-lan/disable_ipv6 2>/dev/null || true
ip -6 addr add 2001:db8:77::1/64 dev br-lan nodad 2>/dev/null || true
ip -6 neigh replace 2001:db8:77::55 lladdr 02:00:00:00:ab:31 dev br-lan nud stale
printf '02:00:00:00:ab:31\n' >/etc/surflare/bypass-macs.conf
printf '%s 02:00:00:00:ab:31 10.77.0.55 bypasshost *\n' "$(($(date +%s) + 600))" >"$_BWRAP_TMP/dhcp.leases"
touch -d "@$(($(date +%s) - 5))" "$_BWRAP_TMP/dhcp.leases" /etc/surflare/bypass-macs.conf
bypass_ok=0
for _ in $(seq 1 40); do
	if nft list set inet sw_lan_tproxy bypass_devices 2>/dev/null | grep -q '10\.77\.0\.55' &&
		nft list set inet killswitch bypass_src 2>/dev/null | grep -q '10\.77\.0\.55' &&
		nft list set inet sw_lan_tproxy bypass_devices6 2>/dev/null | grep -q '2001:db8:77::55' &&
		nft list set inet killswitch bypass_src6 2>/dev/null | grep -q '2001:db8:77::55'; then
		bypass_ok=1
		break
	fi
	sleep 0.2
done
if [ "$bypass_ok" -eq 1 ]; then
	ok "retired loop reconciles IPv4 and IPv6 LAN bypass devices across sw_lan_tproxy and killswitch"
else
	bad "retired loop failed IPv4/IPv6 bypass reconciliation (v4=$(nft list set inet sw_lan_tproxy bypass_devices 2>/dev/null) v6=$(nft list set inet sw_lan_tproxy bypass_devices6 2>/dev/null))"
fi

# --- Case 3a: daemon cleanup() on SIGTERM preserves household tables ------
kill -TERM "$WD_PID" 2>/dev/null || true
wait "$WD_PID" 2>/dev/null || true
WD_PID=""
: >/etc/surflare/bypass-macs.conf
rm -f "$_BWRAP_TMP/dhcp.leases"
ip -6 neigh del 2001:db8:77::55 dev br-lan 2>/dev/null || true
for _bset in "inet sw_lan_tproxy bypass_devices" "inet sw_lan_tproxy bypass_devices6" "inet killswitch bypass_src" "inet killswitch bypass_src6"; do
	# shellcheck disable=SC2086
	nft flush set $_bset 2>/dev/null || true
done
if nft list table inet killswitch >/dev/null 2>&1 &&
	nft list table inet sw_lan_tproxy >/dev/null 2>&1 &&
	nft list table inet surflare >/dev/null 2>&1 &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"'; then
	ok "watchdog cleanup on SIGTERM preserves household tables and Zoro in retired mode"
else
	bad "watchdog cleanup tore down tables in retired mode"
fi

# --- Case 2: hotplug whitespace-padded retired, v6, global, surflare & errors
printf 'MODE="rule"\nSESSION_MODE=" retired "\n' >/etc/surflare/mode.conf
printf '2001:db8:cc::/48\n' >/etc/surflare/cn_ipv6.txt
nft delete table inet sw_lan_tproxy 2>/dev/null || true
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy
if ! nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -qE 'iifname "br-lan".*meta l4proto tcp reject.*comment "surflare-retired"' &&
	nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q 'elements' &&
	nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q 'elements' &&
	/bin/sh /repo/router/zoro-exit status | grep -q 'order=ok'; then
	ok "hotplug handles whitespace-padded retired mode, refills cn_direct/cn6_direct, and keeps Zoro order=ok"
else
	bad "hotplug reload failed whitespace-padded retired check or cn_direct/cn6_direct refill"
	_dump_tproxy "whitespace-padded retired reload"
fi

# Verify non-python3 awk/grep fallbacks keep /100-/119 IPv6 prefixes (e.g. /112), split multi-token lines, and reject /129 + malformed colon forms.
mkdir -p "$SC/nopy_bin"
for _u in sh bash awk sed grep paste tr cut head tail wc sort uniq mktemp rm mv cp cat chmod mkdir ln readlink dirname basename stat date sleep seq true false test '[' printf nft ip ss flock logger curl timeout kill killall pgrep ps id md5sum sha256sum busybox; do
	_up=$(command -v "$_u" 2>/dev/null || true)
	[ -n "$_up" ] && ln -sf "$_up" "$SC/nopy_bin/$_u"
done
printf '2001:db8:cc::/48 2001:db8:dd::/112 # \344\270\255\346\226\207 \377 inline\n2001:db8::1 2001:db8::2\n:::\n1:2:3:4:5:6:7:8:9\n::1::\nabcd:\n2001:db8:ee::/129\n' >/etc/surflare/cn_ipv6.txt
nft delete table inet sw_lan_tproxy 2>/dev/null || true
_py_hp_rc=0
PYTHONCOERCECLOCALE=0 PYTHONUTF8=0 LC_ALL=C ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy || _py_hp_rc=$?
_py_cn4_ok=0
nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q 'elements' && _py_cn4_ok=1
_py_cn6_ok=0
nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q '2001:db8:dd::/112' &&
	nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q '2001:db8::2' &&
	! nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q '2001:db8:ee::' && _py_cn6_ok=1
nft delete table inet sw_lan_tproxy 2>/dev/null || true
_nopy_rc=0
if PATH="/work/bin:$SC/nopy_bin" command -v python3 >/dev/null 2>&1; then
	_nopy_rc=99
else
	LC_ALL=C ZORO_DNSPY=/usr/bin/python3 PATH="/work/bin:$SC/nopy_bin" ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy || _nopy_rc=$?
fi
printf '2001:db8:cc::/48\n2001:db8:dd::/112\n:::\n1:2:3:4:5:6:7:8:9\n::1::\nabcd:\n2001:db8:ee::/129\n' >"$SC/v6_fp.txt"
awk '/^_filter_prefixes\(\) \{/,/^}$/' /repo/surflare_watchdog.sh >"$SC/wd_fp.sh"
_wd_nopy=$(PATH="/work/bin:$SC/nopy_bin" /bin/bash -c '. "$1/wd_fp.sh"; log() { :; }; _filter_prefixes "$1/v6_fp.txt" 6' _ "$SC")
if [ "$_py_hp_rc" -eq 0 ] && [ "$_py_cn4_ok" -eq 1 ] && [ "$_py_cn6_ok" -eq 1 ] && [ "$_nopy_rc" -eq 0 ] &&
	nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q 'elements' &&
	nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q '2001:db8:cc::/48' &&
	nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q '2001:db8:dd::/112' &&
	nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q '2001:db8::1' &&
	nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q '2001:db8::2' &&
	! nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q '2001:db8:ee::' &&
	[ "$_wd_nopy" = "2001:db8:cc::/48,2001:db8:dd::/112" ]; then
	ok "python3 and non-python3 awk fallbacks in hotplug and watchdog split multi-token IPv6 lines, keep /112, and reject malformed tokens without aborting cn_direct"
else
	bad "IPv6 prefix fallback failed (py=$_py_hp_rc/$_py_cn4_ok/$_py_cn6_ok rc=$_nopy_rc wd=$_wd_nopy)"
	_dump_tproxy "ipv6 prefix fallback"
fi
printf '2001:db8:cc::/48\n' >/etc/surflare/cn_ipv6.txt

# Drive real hotplug against global template (SURFLARE_LAN_TPROXY_NFT) and bad template.
nft delete table inet sw_lan_tproxy 2>/dev/null || true
_hp_gl_rc=0
ACTION=load SURFLARE_LAN_TPROXY_NFT=/repo/router/global/surflare-lan-tproxy.nft /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy || _hp_gl_rc=$?
if [ "$_hp_gl_rc" -eq 0 ] &&
	! nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -qE 'iifname "br-lan".*meta l4proto tcp reject.*comment "surflare-retired"' &&
	nft list set inet sw_lan_tproxy cn_direct 2>/dev/null | grep -q 'elements' &&
	nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q 'elements'; then
	ok "hotplug transforms global template directly via SURFLARE_LAN_TPROXY_NFT without :10800"
else
	bad "hotplug global template execution failed (rc=$_hp_gl_rc)"
	_dump_tproxy "global template hotplug"
fi

: >"$SC/empty.nft"
_hp_empty_rc=0
ACTION=load SURFLARE_LAN_TPROXY_NFT="$SC/empty.nft" /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _hp_empty_rc=$?
if [ "$_hp_empty_rc" -ne 0 ] && nft list table inet sw_lan_tproxy >/dev/null 2>&1; then
	ok "hotplug refuses empty template without destroying existing sw_lan_tproxy"
else
	bad "hotplug failed open on empty template (rc=$_hp_empty_rc)"
fi

printf 'MODE="rule"\nSESSION_MODE="bogus"\n' >/etc/surflare/mode.conf
_hp_rc=0
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy || _hp_rc=$?
printf 'MODE="rule"\nSESSION_MODE="surflare"\n' >/etc/surflare/mode.conf
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy
_hp_surf_has=0
nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' && _hp_surf_has=1
printf 'MODE="rule"\nSESSION_MODE="retired"\n' >/etc/surflare/mode.conf
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy
if [ "$_hp_rc" -ne 0 ] && [ "$_hp_surf_has" -eq 1 ] &&
	! nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800'; then
	ok "hotplug refuses unknown SESSION_MODE, loads :10800 in surflare mode, and restores retired anchor"
else
	bad "hotplug unknown/surflare/retired transition failed (hp_rc=$_hp_rc surf=$_hp_surf_has)"
fi
: >/etc/surflare/cn_ipv6.txt

# --- Case 2b: hotplug lock contention, base nft error propagation, optional CN tolerance ---
_real_nft=$(command -v nft)
mkdir -p "$SC/mock_flock" "$SC/mock_bin"
cat >"$SC/mock_flock/flock" <<'EOF'
#!/bin/sh
for _a in "$@"; do _last="$_a"; done
exec /usr/bin/flock -n "$_last"
EOF
cat >"$SC/mock_bin/nft" <<EOF
#!/bin/sh
for _a in "\$@"; do
	case "\$_a" in
	*hotplug_tproxy_cn*) exit 1 ;;
	esac
done
exec "$_real_nft" "\$@"
EOF
cat >"$SC/zoro_spy.sh" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >>"$SC/zoro_spy.log"
EOF
chmod +x "$SC/mock_flock/flock" "$SC/mock_bin/nft" "$SC/zoro_spy.sh"

: >"$SC/zoro_spy.log"
_hp_lock_rc=0
(
	flock -x 8 || exit 99
	PATH="$SC/mock_flock:$PATH" ZORO_LOCK_FILE="$SC/hp.lock" ZORO_EXIT_BIN="$SC/zoro_spy.sh" \
		ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null
) 8>"$SC/hp.lock" || _hp_lock_rc=$?
_hp_lock_spy=0
[ -s "$SC/zoro_spy.log" ] && _hp_lock_spy=1

printf 'MODE="rule"\nSESSION_MODE="surflare"\n' >/etc/surflare/mode.conf
_hp_surf_lock_rc=0
(
	flock -x 8 || exit 99
	PATH="$SC/mock_flock:$PATH" ZORO_LOCK_FILE="$SC/hp.lock" \
		ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null
) 8>"$SC/hp.lock" || _hp_surf_lock_rc=$?
_hp_surf_preserved=0
nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "surflare-retired"' && _hp_surf_preserved=1
printf 'MODE="rule"\nSESSION_MODE="retired"\n' >/etc/surflare/mode.conf

_hp_bb_ok=1
if command -v busybox >/dev/null 2>&1; then
	mkdir -p "$SC/bb_bin"
	cat >"$SC/bb_bin/flock" <<'EOF'
#!/bin/sh
exec /usr/bin/busybox flock "$@"
EOF
	chmod +x "$SC/bb_bin/flock"
	printf 'MODE="rule"\nSESSION_MODE="surflare"\n' >/etc/surflare/mode.conf
	PATH="$SC/bb_bin:$PATH" ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _hp_bb_ok=0
	printf 'MODE="rule"\nSESSION_MODE="retired"\n' >/etc/surflare/mode.conf
	PATH="$SC/bb_bin:$PATH" ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _hp_bb_ok=0
fi

: >"$SC/zoro_spy.log"
printf 'table inet sw_lan_tproxy {\n\tchain prerouting {\n\t\tiifname "br-lan" tproxy ip to :10800 accept\n\t\tbad_nft_keyword\n\t}\n}\n' >"$SC/bad_base.nft"
_hp_base_rc=0
ACTION=load SURFLARE_LAN_TPROXY_NFT="$SC/bad_base.nft" ZORO_EXIT_BIN="$SC/zoro_spy.sh" \
	/bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _hp_base_rc=$?
_hp_base_spy=0
[ -s "$SC/zoro_spy.log" ] && _hp_base_spy=1
_hp_base_survived=0
nft list table inet sw_lan_tproxy >/dev/null 2>&1 && _hp_base_survived=1

: >"$SC/zoro_spy.log"
_hp_cnerr_rc=0
PATH="$SC/mock_bin:$PATH" ZORO_EXIT_BIN="$SC/zoro_spy.sh" \
	ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy || _hp_cnerr_rc=$?
if [ "$_hp_lock_rc" -eq 75 ] && [ "$_hp_lock_spy" -eq 0 ] &&
	[ "$_hp_surf_lock_rc" -eq 75 ] && [ "$_hp_surf_preserved" -eq 1 ] &&
	[ "$_hp_bb_ok" -eq 1 ] &&
	[ "$_hp_base_rc" -ne 0 ] && [ "$_hp_base_spy" -eq 0 ] &&
	[ "$_hp_base_survived" -eq 1 ] &&
	[ "$_hp_cnerr_rc" -eq 0 ] &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "surflare-retired"' &&
	grep -qx 'ensure' "$SC/zoro_spy.log"; then
	ok "hotplug propagates lock contention and base nft errors before zoro-exit while tolerating CN element errors"
else
	bad "hotplug error/isolation failed (lock=$_hp_lock_rc/$_hp_lock_spy surf=$_hp_surf_lock_rc/$_hp_surf_preserved bb=$_hp_bb_ok base=$_hp_base_rc/$_hp_base_spy/$_hp_base_survived cnerr=$_hp_cnerr_rc)"
fi
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy

# --- Case 2c: isolated _load_tproxy_cn_direct rc, _restore_tproxy template guards, malformed CN check ---
awk '
	/^_filter_prefixes\(\) \{/,/^}$/ { print }
	/^_load_tproxy_cn_direct\(\) \{/,/^}$/ { print }
	/^_restore_tproxy\(\) \{/,/^}$/ { print }
	/^_lan_tproxy_needs_restore\(\) \{/,/^}$/ { print }
	/^_tproxy_cn_direct_needs_load\(\) \{/,/^}$/ { print }
	/^_cn_direct_retry_due\(\) \{/,/^}$/ { print }
	/^_retired_substrate_needs_install\(\) \{/,/^}$/ { print }
' /repo/surflare_watchdog.sh >"$SC/wd_r3_helpers.sh"

_cn_fail_res=$(_REAL_NFT="$_real_nft" bash -c '
	. "$1/wd_r3_helpers.sh"
	log() { :; }
	nft() {
		if [ "${1:-}" = "-f" ]; then
			printf "synthetic nft -f error\n" >&2
			return 1
		fi
		"$_REAL_NFT" "$@"
	}
	_cn_mtime=0
	_fail_rc=0
	_load_tproxy_cn_direct && _cn_mtime=999 || _fail_rc=$?
	unset -f nft
	_ok_rc=0
	_load_tproxy_cn_direct && _cn_mtime2=999 || { _ok_rc=$?; _cn_mtime2=0; }
	printf "%s:%s:%s:%s\n" "$_fail_rc" "$_cn_mtime" "$_ok_rc" "$_cn_mtime2"
' _ "$SC")
if [ "${_cn_fail_res#0:}" = "$_cn_fail_res" ] && [ "${_cn_fail_res#*:}" = "0:0:999" ]; then
	ok "_load_tproxy_cn_direct failure returns non-zero and preserves _cn_direct_mtime until healthy reload"
else
	bad "_load_tproxy_cn_direct failure/mtime contract failed (res=$_cn_fail_res)"
fi

printf 'table inet sw_lan_tproxy {\n\tchain prerouting {\n\t\tiifname "br-lan" meta nfproto ipv4 meta l4proto tcp accept\n\t}\n}\n' >"$SC/corrupt_no_tproxy.nft"
printf 'table inet other {\n\tchain prerouting {\n\t\ttype filter hook prerouting priority -149; policy accept;\n\t\tiifname "br-lan" meta nfproto ipv4 meta l4proto tcp tproxy ip to :10800 accept\n\t}\n}\n' >"$SC/other_table_with_10800.nft"
_rt_guard_res=$(bash -c '
	. "$1/wd_r3_helpers.sh"
	log() { :; }
	_session_mode_is_retired() { return "${TEST_RETIRED_MODE:-0}"; }
	nft_apply_locked() { shift; "$@"; }
	_zoro_mode_loss_alert() { :; }
	TPROXY_NFT_STAMP="$1/tproxy_r3.stamp"
	ZORO_ALERT_STAMP_DIR="/run/surflare"
	_e_rc=0
	SURFLARE_LAN_TPROXY_NFT="$1/empty.nft" _restore_tproxy || _e_rc=$?
	_c_rc=0
	SURFLARE_LAN_TPROXY_NFT="$1/corrupt_no_tproxy.nft" _restore_tproxy || _c_rc=$?
	_ot_ret_rc=0
	SURFLARE_LAN_TPROXY_NFT="$1/other_table_with_10800.nft" _restore_tproxy || _ot_ret_rc=$?
	_ot_surf_rc=0
	TEST_RETIRED_MODE=1 SURFLARE_LAN_TPROXY_NFT="$1/other_table_with_10800.nft" _restore_tproxy || _ot_surf_rc=$?
	printf "%s:%s:%s:%s\n" "$_e_rc" "$_c_rc" "$_ot_ret_rc" "$_ot_surf_rc"
' _ "$SC")
_rt_e="${_rt_guard_res%%:*}"
_rt_rest="${_rt_guard_res#*:}"
_rt_c="${_rt_rest%%:*}"
_rt_rest="${_rt_rest#*:}"
_rt_ot_ret="${_rt_rest%%:*}"
_rt_ot_surf="${_rt_rest##*:}"
if [ "$_rt_e" -ne 0 ] && [ "$_rt_c" -ne 0 ] &&
	[ "$_rt_ot_ret" -ne 0 ] && [ "$_rt_ot_surf" -ne 0 ] &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "surflare-retired"' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"' &&
	! nft list table inet other >/dev/null 2>&1; then
	ok "_restore_tproxy refuses empty, missing-anchor, and wrong-table templates without destroying live sw_lan_tproxy"
else
	bad "_restore_tproxy failed corrupt/empty/wrong-table guard (rc=$_rt_guard_res)"
fi

_hp_ret_corrupt_rc=0
ACTION=load SURFLARE_LAN_TPROXY_NFT="$SC/corrupt_no_tproxy.nft" /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _hp_ret_corrupt_rc=$?
_hp_ret_other_rc=0
ACTION=load SURFLARE_LAN_TPROXY_NFT="$SC/other_table_with_10800.nft" /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _hp_ret_other_rc=$?
printf 'MODE="rule"\nSESSION_MODE="surflare"\n' >/etc/surflare/mode.conf
_hp_surf_empty_rc=0
ACTION=load SURFLARE_LAN_TPROXY_NFT="$SC/empty.nft" /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _hp_surf_empty_rc=$?
_hp_surf_other_rc=0
ACTION=load SURFLARE_LAN_TPROXY_NFT="$SC/other_table_with_10800.nft" /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _hp_surf_other_rc=$?
printf 'MODE="rule"\nSESSION_MODE="retired"\n' >/etc/surflare/mode.conf
if [ "$_hp_ret_corrupt_rc" -ne 0 ] && [ "$_hp_ret_other_rc" -ne 0 ] &&
	[ "$_hp_surf_empty_rc" -ne 0 ] && [ "$_hp_surf_other_rc" -ne 0 ] &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "surflare-retired"' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"' &&
	! nft list table inet other >/dev/null 2>&1; then
	ok "hotplug refuses corrupt, empty, and wrong-table templates in both retired and surflare modes"
else
	bad "hotplug template guard failed (ret=$_hp_ret_corrupt_rc/$_hp_ret_other_rc surf=$_hp_surf_empty_rc/$_hp_surf_other_rc)"
fi

cp /etc/surflare/cn_ipv4_extra.txt "$SC/cn_extra.bak"
md5sum /etc/surflare-lan-tproxy.nft >"$SC/tproxy_r3.stamp"
nft flush set inet sw_lan_tproxy cn_direct
printf '404 Not Found\n999.999.999.999\n1.2.3\n' >/etc/surflare/cn_ipv4.txt
: >/etc/surflare/cn_ipv4_extra.txt
_nr_bad_rc=0
bash -c '
	. "$1/wd_r3_helpers.sh"
	log() { :; }
	SESSION_MODE=retired
	TPROXY_NFT_STAMP="$1/tproxy_r3.stamp"
	_tproxy_cn_direct_needs_load
' _ "$SC" || _nr_bad_rc=$?
printf '203.0.113.128/25\n198.51.100.128/25\n' >/etc/surflare/cn_ipv4.txt
_nr_good_rc=0
bash -c '
	. "$1/wd_r3_helpers.sh"
	log() { :; }
	SESSION_MODE=retired
	TPROXY_NFT_STAMP="$1/tproxy_r3.stamp"
	_tproxy_cn_direct_needs_load
' _ "$SC" || _nr_good_rc=$?
_nr_rest_rc=0
bash -c '
	. "$1/wd_r3_helpers.sh"
	log() { :; }
	SESSION_MODE=retired
	TPROXY_NFT_STAMP="$1/tproxy_r3.stamp"
	_lan_tproxy_needs_restore
' _ "$SC" || _nr_rest_rc=$?
if [ "$_nr_bad_rc" -ne 0 ] && [ "$_nr_good_rc" -eq 0 ] && [ "$_nr_rest_rc" -ne 0 ]; then
	ok "_tproxy_cn_direct_needs_load ignores malformed CN entries and isolates empty cn_direct from _lan_tproxy_needs_restore"
else
	bad "_tproxy_cn_direct_needs_load malformed vs valid CN check failed (bad=$_nr_bad_rc good=$_nr_good_rc rest=$_nr_rest_rc)"
fi

_v6_bak="$SC/cn_v6.bak"
cp /etc/surflare/cn_ipv6.txt "$_v6_bak"
nft add element inet sw_lan_tproxy cn_direct '{ 203.0.113.128/25 }'
nft flush set inet sw_lan_tproxy cn6_direct
printf ':::\n1:2:3:4:5:6:7:8:9\n::1::\nabcd:\n2001:db8:ee::/129\n' >/etc/surflare/cn_ipv6.txt
_nr6_bad_py=0
bash -c '. "$1/wd_r3_helpers.sh"; log() { :; }; SESSION_MODE=retired; _tproxy_cn_direct_needs_load' _ "$SC" || _nr6_bad_py=$?
_nr6_bad_nopy=0
PATH="/work/bin:$SC/nopy_bin" bash -c '. "$1/wd_r3_helpers.sh"; log() { :; }; SESSION_MODE=retired; _tproxy_cn_direct_needs_load' _ "$SC" || _nr6_bad_nopy=$?
printf '2001:db8:cc::/48\n' >/etc/surflare/cn_ipv6.txt
_nr6_good_rc=0
bash -c '. "$1/wd_r3_helpers.sh"; log() { :; }; SESSION_MODE=retired; _tproxy_cn_direct_needs_load' _ "$SC" || _nr6_good_rc=$?
_nr6_loaded_rc=0
bash -c '. "$1/wd_r3_helpers.sh"; log() { :; }; SESSION_MODE=retired; _load_tproxy_cn_direct' _ "$SC" || _nr6_loaded_rc=$?
_nr6_has_elem=0
nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q '2001:db8:cc::/48' && _nr6_has_elem=1
_nr6_after_rc=0
bash -c '. "$1/wd_r3_helpers.sh"; log() { :; }; SESSION_MODE=retired; _tproxy_cn_direct_needs_load' _ "$SC" || _nr6_after_rc=$?
nft flush set inet sw_lan_tproxy cn_direct
nft flush set inet sw_lan_tproxy cn6_direct
: >/etc/surflare/cn_ipv4.txt
: >/etc/surflare/cn_ipv4_extra.txt
_nr6_only_rc=0
bash -c '. "$1/wd_r3_helpers.sh"; log() { :; }; SESSION_MODE=retired; _tproxy_cn_direct_needs_load' _ "$SC" || _nr6_only_rc=$?
cp "$_v6_bak" /etc/surflare/cn_ipv6.txt
printf '203.0.113.128/25\n198.51.100.128/25\n' >/etc/surflare/cn_ipv4.txt
bash -c '. "$1/wd_r3_helpers.sh"; log() { :; }; SESSION_MODE=retired; _load_tproxy_cn_direct' _ "$SC"
if [ "$_nr6_bad_py" -ne 0 ] && [ "$_nr6_bad_nopy" -ne 0 ] &&
	[ "$_nr6_good_rc" -eq 0 ] && [ "$_nr6_loaded_rc" -eq 0 ] &&
	[ "$_nr6_has_elem" -eq 1 ] && [ "$_nr6_after_rc" -ne 0 ] && [ "$_nr6_only_rc" -eq 0 ] &&
	! nft list set inet sw_lan_tproxy cn6_direct 2>/dev/null | grep -q 'elements'; then
	ok "_tproxy_cn_direct_needs_load checks cn6_direct and cn_ipv6.txt under populated cn_direct and v6-only CN lists"
else
	bad "_tproxy_cn_direct_needs_load IPv6 parity failed (bad=${_nr6_bad_py}/${_nr6_bad_nopy} good=$_nr6_good_rc load=$_nr6_loaded_rc elem=$_nr6_has_elem after=$_nr6_after_rc v6only=$_nr6_only_rc)"
fi

printf '203.0.113.128/25\n' >/etc/surflare/cn_ipv4.txt
printf '203.0.113.128/26\n' >/etc/surflare/cn_ipv4_extra.txt
_ov_res=$(bash -c '
	. "$1/wd_r3_helpers.sh"
	log() { :; }
	SESSION_MODE=retired
	TPROXY_NFT_STAMP="$1/tproxy_r3.stamp"
	_ov_load_rc=0
	_load_tproxy_cn_direct || _ov_load_rc=$?
	_ov_rest_rc=0
	_lan_tproxy_needs_restore || _ov_rest_rc=$?
	printf "%s:%s\n" "$_ov_load_rc" "$_ov_rest_rc"
' _ "$SC")
cp "$SC/cn_extra.bak" /etc/surflare/cn_ipv4_extra.txt
printf '203.0.113.128/25\n198.51.100.128/25\n' >/etc/surflare/cn_ipv4.txt
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy
if [ "${_ov_res%%:*}" -ne 0 ] && [ "${_ov_res#*:}" -ne 0 ] &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "surflare-retired"' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"'; then
	ok "overlapping CN CIDRs fail _load_tproxy_cn_direct without triggering destructive _lan_tproxy_needs_restore"
else
	bad "overlapping CN CIDR guard failed (ov=$_ov_res)"
fi

_rd_res=$(bash -c '
	. "$1/wd_r3_helpers.sh"
	_cn_direct_fail_mtime="1000"
	_cn_direct_fail_at="500"
	CN_DIRECT_RETRY_BACKOFF=300
	_r_sup=0; _cn_direct_retry_due 1000 510 || _r_sup=$?
	_r_neg=0; _cn_direct_retry_due 1000 450 || _r_neg=$?
	_r_exp=0; _cn_direct_retry_due 1000 800 || _r_exp=$?
	_r_chg=0; _cn_direct_retry_due 1001 510 || _r_chg=$?
	printf "%s:%s:%s:%s\n" "$_r_sup" "$_r_neg" "$_r_exp" "$_r_chg"
' _ "$SC")
if [ "$_rd_res" = "1:0:0:0" ]; then
	ok "_cn_direct_retry_due enforces backoff, resets on backwards clock step, and honors expiry/mtime change"
else
	bad "_cn_direct_retry_due contract failed (res=$_rd_res)"
fi

_s_healthy=0
bash -c '. "$1/wd_r3_helpers.sh"; _retired_substrate_needs_install' _ "$SC" || _s_healthy=$?
nft add rule inet surflare output tcp dport 10800 drop
_s_10800=0
bash -c '. "$1/wd_r3_helpers.sh"; _retired_substrate_needs_install' _ "$SC" || _s_10800=$?
nft delete chain inet surflare prerouting
_s_nopre=0
bash -c '. "$1/wd_r3_helpers.sh"; _retired_substrate_needs_install' _ "$SC" || _s_nopre=$?
nft -f - <<'NFTEOF'
destroy table inet surflare
table inet surflare {
	set cn_output {
		type ipv4_addr
		flags interval
	}
	chain output {
		type filter hook output priority mangle; policy accept;
		oifname "lo" accept
		meta mark 0x000000ff accept
		fib daddr type local accept
		ip daddr @cn_output accept
		meta nfproto ipv4 meta l4proto tcp meta mark set 0x00000002 accept
	}
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
	}
}
NFTEOF
_s_filt=0
bash -c '. "$1/wd_r3_helpers.sh"; _retired_substrate_needs_install' _ "$SC" || _s_filt=$?
bash -c '. "$1/wd_r3_helpers.sh"; _SOURCE_ONLY=1 . /repo/surflare_watchdog.sh --source-only; log() { :; }; nft_apply_locked() { shift; "$@"; }; _exempt_cn_output() { :; }; _block_unreachable_doh() { :; }; _zoro_mode_loss_alert() { :; }; _ensure_retired_substrate force' _ "$SC"
/bin/sh /repo/router/zoro-exit ensure >/dev/null 2>&1 || true
_s_rest=0
bash -c '. "$1/wd_r3_helpers.sh"; _retired_substrate_needs_install' _ "$SC" || _s_rest=$?
_sub_res="$_s_healthy:$_s_10800:$_s_nopre:$_s_filt:$_s_rest"
if [ "$_sub_res" = "1:0:0:0:1" ]; then
	ok "_retired_substrate_needs_install accepts healthy retired substrate and detects 10800, missing prerouting, and filter-hook drift"
else
	bad "_retired_substrate_needs_install predicate failed (res=$_sub_res)"
fi

date +%s >/run/surflare/zoro_mode_restore.stamp
nft delete chain inet killswitch output
_rko_rc=0
bash -c '. "$1/wd_r3_helpers.sh"; _SOURCE_ONLY=1 . /repo/surflare_watchdog.sh --source-only; log() { :; }; nft_apply_locked() { shift; "$@"; }; _install_killswitch() { return 1; }; ZORO_ALERT_STAMP_DIR="/run/surflare"; _reinstall_killswitch_output' _ "$SC" || _rko_rc=$?
_rko_stamp=0
[ -e /run/surflare/zoro_mode_restore.stamp ] && _rko_stamp=1
rm -f /run/surflare/zoro_mode_restore.stamp
_rko_chain=0
nft list chain inet killswitch output 2>/dev/null | grep -q 'reject' && _rko_chain=1
/bin/sh /repo/router/zoro-exit ensure >/dev/null 2>&1 || true
if [ "$_rko_rc" -eq 0 ] && [ "$_rko_stamp" -eq 0 ] && [ "$_rko_chain" -eq 1 ]; then
	ok "_reinstall_killswitch_output rebuilds output chain without full install and clears zoro_mode_restore.stamp"
else
	bad "_reinstall_killswitch_output stamp/chain check failed (rc=$_rko_rc stamp=$_rko_stamp chain=$_rko_chain)"
fi

awk '/^_zoro_mode_loss_alert\(\) \{/ { i = 1 } i { print } i && /^}$/ { exit }' /repo/surflare_watchdog.sh >"$SC/wd_zloss.sh"
cat >"$SC/zoro_loss_stub.sh" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "status" ]; then
	printf 'mode=lost\nnft=ok\ndns=missing\nroute=ok\norder=missing\nxray_listening=yes\n'
	exit 0
fi
exit 1
EOF
chmod +x "$SC/zoro_loss_stub.sh"
printf 'on\n' >"$SC/zloss.state"
: >"$SC/zloss_ret.out"
: >"$SC/zloss_surf.out"
rm -rf "$SC/zloss_stamps"
bash -c '
	. "$1/wd_zloss.sh"
	log() { :; }
	_deliver_alert() { printf "%s\n" "$2" >>"$ZLOSS_OUT"; }
	ZORO_STATE_FILE="$1/zloss.state"
	ZORO_EXIT_BIN="$1/zoro_loss_stub.sh"
	ZORO_ALERT_STAMP_DIR="$1/zloss_stamps"
	SESSION_MODE=retired
	ZLOSS_OUT="$1/zloss_ret.out"
	_zoro_mode_loss_alert
	sleep 0.25
	rm -rf "$ZORO_ALERT_STAMP_DIR"
	SESSION_MODE=surflare
	ZLOSS_OUT="$1/zloss_surf.out"
	_zoro_mode_loss_alert
	sleep 0.25
' _ "$SC"
if grep -q 'SESSION_MODE=retired' "$SC/zloss_ret.out" &&
	grep -q 'surflare-retired' "$SC/zloss_ret.out" &&
	! grep -q ':10800' "$SC/zloss_ret.out" &&
	grep -q ':10800' "$SC/zloss_surf.out"; then
	ok "_zoro_mode_loss_alert uses fail-closed retired wording without :10800 in retired mode"
else
	bad "_zoro_mode_loss_alert alert body mismatch (ret=$(cat "$SC/zloss_ret.out") surf=$(cat "$SC/zloss_surf.out"))"
fi

cp /etc/surflare-lan-tproxy.nft "$SC/custom_tpl.nft"
# This private fixture is edited even when the checkout template is read-only.
chmod u+w "$SC/custom_tpl.nft" || exit 1
printf '# custom-v1\n' >>"$SC/custom_tpl.nft"
md5sum "$SC/custom_tpl.nft" >"$SC/custom.stamp"
_ov_tpl_res=$(bash -c '
	. "$1/wd_r3_helpers.sh"
	log() { :; }
	SESSION_MODE=retired
	SURFLARE_LAN_TPROXY_NFT="$1/custom_tpl.nft"
	TPROXY_NFT_STAMP="$1/custom.stamp"
	_tproxy_md5_check_ts=0
	_m_rc=0; _lan_tproxy_needs_restore || _m_rc=$?
	printf "# custom-v2\n" >>"$1/custom_tpl.nft"
	_tproxy_md5_check_ts=0
	_d_rc=0; _lan_tproxy_needs_restore || _d_rc=$?
	printf "%s:%s\n" "$_m_rc" "$_d_rc"
' _ "$SC")
if [ "$_ov_tpl_res" = "1:0" ]; then
	ok "_lan_tproxy_needs_restore tracks SURFLARE_LAN_TPROXY_NFT override checksum"
else
	bad "_lan_tproxy_needs_restore SURFLARE_LAN_TPROXY_NFT drift check failed (res=$_ov_tpl_res)"
fi

# --- Case 3b: stop, orphan recovery and explicit teardown -----------------
mode_conf() {
	printf 'MODE="rule"\nSESSION_MODE="%s"\n' "$1" >/etc/surflare/mode.conf ||
		fixture_error "cannot write session mode $1"
}
policy_files=(surflare_watchdog.killswitch_ready
	surflare_watchdog.storm_cool_until)
monitor_files=(surflare_503_state surflare_503_state.tmp)
owned_files=("${policy_files[@]}" "${monitor_files[@]}")
seed_files() {
	local f
	for f; do
		printf '%s seed\n' "$f" >"/run/$f" || return 1
	done
}
seed_marks_and_files() {
	local family
	for family in -4 -6; do
		ip "$family" rule add pref 22441 fwmark 1 lookup 100 || return 1
	done
	seed_files "${owned_files[@]}"
}
state_file() {
	stat -c '%n %f %u %g %i %y %z' "$1" && sha256sum "$1"
}
# The site-only reference specifies what may remain after cleanup. Include
# handles and file contents; reads that fail must never look like empty state.
policy_snapshot() (
	set -o pipefail
	local scope=$1 family f
	local -a files=()
	case $scope in
	all) files=("${owned_files[@]}") ;;
	daemon) files=("${policy_files[@]}") ;;
	site | dns-only) ;;
	*) return 1 ;;
	esac
	if [[ $scope == site ]]; then
		nft -s -a -j list table inet site_keep | jq -cS . || return 1
	else
		nft -s -a -j list ruleset | jq -cS --arg scope "$scope" '
			.nftables |= map(select($scope != "dns-only" or
				((.table.name? // .chain.table? // .set.table? //
				  .rule.table? // "") as $name |
				 ["killswitch", "cn_dns_direct", "sw_lan_tproxy",
				  "surflare", "surflare_moat"] | index($name) | not)))' || return 1
	fi
	for family in -4 -6; do
		ip "$family" -N -j rule show | jq -ceS --arg scope "$scope" '
			map(select(($scope != "site" and $scope != "dns-only") or
			           .fwmark != "0x1" or (.table | tostring) != "100"))' || return 1
	done
	state_file /run/site-keep || return 1
	for f in "${files[@]}"; do
		if [[ -e /run/$f || -L /run/$f ]]; then
			state_file "/run/$f" || return 1
		fi
	done
)
fixture_error() {
	bad "lifecycle fixture: $*"
	exit 1
}
mode_conf retired
nft list table inet dns_enforce >/dev/null ||
	fixture_error 'missing live retired DNS table'
nft -f - <<'NFT' || fixture_error 'cannot seed the site table'
add table inet site_keep
add chain inet site_keep sentinel
add rule inet site_keep sentinel counter accept
NFT
printf 'site state\n' >/run/site-keep || fixture_error 'cannot seed site file'
for _af in -4 -6; do
	ip "$_af" rule add pref 22444 fwmark 7 lookup 101 ||
		fixture_error 'cannot seed site rule'
done
seed_marks_and_files || fixture_error 'cannot seed recovery state'
policy_snapshot all >"$SC/armed" || fixture_error 'cannot read initial state'
policy_snapshot site >"$SC/site" || fixture_error 'cannot read site reference'

policy_matches() {
	policy_snapshot all >"$SC/after" || return 1
	diff -u "$SC/$1" "$SC/after" >&2
}
for _mode in retired bogus; do
	mode_conf "$_mode"
	_td_rc=0
	: >/dev/kmsg
	/bin/bash /repo/surflare_watchdog.sh --teardown || _td_rc=$?
	if [[ $_mode == retired && $_td_rc == 0 ]] && policy_matches armed; then
		ok 'ordinary teardown preserves retired policy'
	elif [[ $_mode == bogus && $_td_rc == 1 ]] &&
		grep -Fq 'Teardown refused: unrecognized or unreadable' /dev/kmsg &&
		policy_matches armed; then
		ok 'ordinary teardown refuses unknown mode and preserves policy'
	else
		bad "ordinary teardown: mode=$_mode rc=$_td_rc or policy changed"
	fi
done

# Run the shipped init functions in ash. Observe the watchdog argument and
# its actual exit status; stop_service and deadman report through logger.
mkdir -p "$SC/p-bin" /usr/local/sbin || fixture_error 'cannot set up init lab'
export PROCD_LOG="$SC/procd.log"
if ! cat >/usr/local/sbin/surflare_watchdog.sh <<'EOF'; then
#!/bin/sh
/repo/surflare_watchdog.sh "$@"
rc=$?
printf 'watchdog %s rc=%s\n' "$*" "$rc" >>"$PROCD_LOG"
exit "$rc"
EOF
	fixture_error 'cannot record watchdog invocations'
fi
cat >"$SC/p-bin/surflare" <<'EOF' || fixture_error 'vendor disconnect stub'
#!/bin/sh
printf 'surflare %s\n' "$*" >>"$PROCD_LOG"
EOF
chmod +x /usr/local/sbin/surflare_watchdog.sh "$SC/p-bin/surflare" ||
	fixture_error 'cannot make init lab scripts executable'
run_init() {
	rm -f /run/surflare_watchdog.pid /run/surflare_watchdog.stopped || return 1
	: >"$PROCD_LOG" || return 1
	: >/dev/kmsg || return 1
	PATH="$SC/p-bin:$PATH" busybox ash -c '
		extra_command() { :; }
		logger() { printf "%s\n" "$*" >>"$PROCD_LOG"; }
		pgrep() { return 1; }
		killall() { :; }
		. /repo/router/services/procd/surflare-watchdog || exit 1
		"$1"
	' _ "$1" || return 1
	if [[ $1 == stop_service ]]; then
		[[ -f /run/surflare_watchdog.stopped ]]
	else
		[[ ! -e /run/surflare_watchdog.stopped ]]
	fi
}
for _sm in ' retired ' bogus; do
	mode_conf "$_sm"
	_expected_sm=retired
	[[ $_sm != bogus ]] || _expected_sm=unknown
	for _actor in stop_service deadman; do
		if run_init "$_actor" && grep -Fq "SESSION_MODE=$_expected_sm" "$PROCD_LOG" &&
			! grep -Eq '^(watchdog|surflare) ' "$PROCD_LOG" && policy_matches armed; then
			ok "$_actor preserves $_expected_sm policy without vendor calls"
		else
			bad "$_actor did not preserve $_expected_sm policy: $(cat "$PROCD_LOG")"
		fi
	done
done
# Stop the daemon after it takes its instance lock and before it installs
# policy. The orphan lookup waits here so the test can change the live
# config without racing startup. No firewall or cleanup function is stubbed.
mkdir -p "$SC/stop-bin" || fixture_error 'cannot create daemon lab'
ln -s /bin/false "$SC/stop-bin/surflare-proxy" || fixture_error 'proxy stub'
ln -s /bin/true "$SC/stop-bin/killall" || fixture_error 'process stub'
mkfifo "$SC/ready" "$SC/release" || fixture_error 'cannot create stop gates'
cat >"$SC/stop-bin/pgrep" <<'EOF' || fixture_error 'orphan lookup stub'
#!/bin/bash
[[ $* == '-f surflare_watchdog.sh' ]] || exit 1
printf 'ready\n' >"$STOP_LAB/ready" || exit 2
IFS= read -rt 8 _ <"$STOP_LAB/release" || exit 2
exit 1
EOF
chmod +x "$SC/stop-bin/pgrep" || fixture_error 'cannot run orphan lookup'
stop_daemon() {
	local boot=$1 live=$2 restart=${3:-no} msg lock_rc=0
	local ready_fd release_fd
	mode_conf "$boot"
	rm -f /run/surflare_watchdog.restart || fixture_error 'stale restart marker'
	if [[ $restart == yes ]]; then
		touch /run/surflare_watchdog.restart || fixture_error 'restart marker'
	fi
	: >/dev/kmsg || fixture_error 'cannot reset kernel log'
	exec {ready_fd}<>"$SC/ready" {release_fd}<>"$SC/release" ||
		fixture_error 'cannot open stop gates'
	STOP_LAB="$SC" PATH="$SC/stop-bin:$SC/p-bin:$PATH" \
		/bin/bash /repo/surflare_watchdog.sh {ready_fd}>&- {release_fd}>&- &
	WD_PID=$!
	IFS= read -rt 8 msg <&"$ready_fd" && [[ $msg == ready ]] ||
		fixture_error 'daemon never reached orphan lookup'
	flock -n -E 75 /run/surflare_watchdog.instance.lock true || lock_rc=$?
	[[ $lock_rc == 75 ]] || fixture_error 'daemon did not hold its instance lock'
	mode_conf "$live"
	kill -TERM "$WD_PID" || fixture_error 'cannot signal daemon'
	printf 'go\n' >&"$release_fd" || fixture_error 'cannot release daemon'
	wait "$WD_PID" || fixture_error 'daemon exited abnormally'
	WD_PID=''
	exec {ready_fd}>&- {release_fd}>&-
	# The lab's kmsg file contains only the last write. The caller checks
	# the final cleanup verdict alongside the kernel and file state.
	[[ ! -e /run/surflare_watchdog.restart ]]
}
# Refuse a mixed-family DNS table without stranding independent cleanup.
# Each init caller gets a complete armed fixture, not the prior caller's leftovers.
nft -s list ruleset >"$SC/armed.nft" || fixture_error 'cannot save armed rules'
restore_armed() {
	local family
	nft flush ruleset && nft -f "$SC/armed.nft" || return 1
	for family in -4 -6; do
		ip "$family" rule del pref 22441 fwmark 1 lookup 100 2>/dev/null || :
	done
	seed_marks_and_files || return 1
	mode_conf retired
	policy_snapshot site >"$SC/site"
}
for _actor in stop_service deadman; do
	restore_armed || fixture_error 'cannot restore init policy'
	mode_conf surflare
	policy_snapshot dns-only >"$SC/dns-only" || fixture_error 'cannot read retained DNS'
	if [[ $_actor == stop_service ]]; then
		_msg='Service stopped: TEARDOWN FAILED'
	else
		_msg='could not finish orphan cleanup; nftables state may remain'
	fi
	if run_init "$_actor" && grep -Fxq 'watchdog --teardown rc=1' "$PROCD_LOG" &&
		grep -Fq "$_msg" "$PROCD_LOG" &&
		! grep -Fq 'LAN stays blocked' "$PROCD_LOG" &&
		grep -Fq 'conflicting DNS enforcement table' /dev/kmsg &&
		policy_matches dns-only; then
		ok "$_actor preserves conflicting DNS and completes independent cleanup"
	else
		bad "$_actor mishandled the mixed DNS family: $(cat "$PROCD_LOG")"
	fi
done
restore_armed || fixture_error 'cannot restore daemon policy'
# Unlike the one-shot CLI, daemon exit also stops the proxy log monitor.
# Its counters are removed even when the live mode preserves firewall policy.
policy_snapshot daemon >"$SC/daemon" ||
	fixture_error 'cannot read daemon policy'
for _case in retired bogus retired-restart; do
	seed_files "${monitor_files[@]}" || fixture_error 'cannot seed monitor files'
	_live=$_case _restart=no _reported=$_case
	case $_case in
	retired-restart)
		_live=retired
		_reported=retired
		_restart=yes
		;;
	bogus) _reported=unknown ;;
	esac
	if stop_daemon surflare "$_live" "$_restart" &&
		grep -Fq "SESSION_MODE=$_reported, household tables preserved" /dev/kmsg &&
		policy_matches daemon; then
		ok "daemon stop preserves live $_case policy"
	else
		bad "daemon stop changed $_case policy or left a restart marker"
		cat /dev/kmsg >&2
	fi
done

seed_files "${monitor_files[@]}" || fixture_error 'cannot seed monitor files'
mode_conf retired
if /bin/bash /repo/surflare_watchdog.sh --teardown-all &&
	policy_matches site; then
	ok 'explicit teardown removes only owned retired policy and state'
else
	bad 'explicit teardown did not leave only the expected site state'
fi

# Fresh, matching vendor state for each caller. A successful stop cannot
# leave deadman an already empty ruleset that would pass without doing work.
mode_conf surflare
for _actor in stop_service deadman daemon; do
	/bin/bash -c '
		. /repo/surflare_watchdog.sh --source-only && _ensure_dns_enforce
	' || fixture_error 'vendor DNS writer failed'
	nft list table ip dns_enforce >/dev/null ||
		fixture_error 'missing vendor ip DNS table'
	for _table in killswitch cn_dns_direct sw_lan_tproxy surflare surflare_moat; do
		nft add table inet "$_table" || fixture_error "cannot seed $_table"
	done
	seed_marks_and_files || fixture_error 'cannot seed vendor recovery state'
	if [[ $_actor == daemon ]]; then
		if stop_daemon surflare surflare &&
			grep -Fq 'Stop: full teardown' /dev/kmsg && policy_matches site; then
			ok 'daemon stop removes matching vendor policy and preserves site state'
		else
			bad 'daemon stop did not clean matching vendor state'
			cat /dev/kmsg >&2
		fi
		continue
	fi
	if [[ $_actor == stop_service ]]; then
		_msg='Service stopped: all nft tables removed'
	else
		_msg='Orphan killswitch removed'
	fi
	if run_init "$_actor" && grep -Fxq 'watchdog --teardown rc=0' "$PROCD_LOG" &&
		grep -Fq "$_msg" "$PROCD_LOG" && policy_matches site &&
		{ [[ $_actor != stop_service ]] ||
			grep -Fxq 'surflare disconnect' "$PROCD_LOG"; }; then
		ok "$_actor removes matching vendor policy and preserves site state"
	else
		bad "$_actor did not clean the matching vendor state: $(cat "$PROCD_LOG")"
	fi
done
mode_conf retired

# --- Case 3c: _cleanup_on_startup in retired mode refuses proxy adopt and clears stale session state ---
cat >/work/bin/surflare <<'EOF'
#!/bin/sh
printf 'Loss: 0.0%s\n' '%'
EOF
cat >/work/bin/surflare-proxy <<'EOF'
#!/usr/bin/python3
import os
import socket
import time

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 10800))
s.listen(4)
open(os.environ['SP_READY'], 'w').close()
time.sleep(60)
EOF
chmod 755 /work/bin/surflare /work/bin/surflare-proxy

# Subcheck 1: live wd_test.sh startup over stale :10800 + 0x1 session tables and live proxy.
rm -f "$SC/sp10800.ready" /run/surflare_watchdog.pid
SP_READY="$SC/sp10800.ready" /work/bin/surflare-proxy >/dev/null 2>&1 </dev/null &
SP_PID=$!
for _ in $(seq 1 30); do
	[ -f "$SC/sp10800.ready" ] && ss -ltn 2>/dev/null | grep -qE ':10800([[:space:]]|$)' && break
	sleep 0.1
done
nft delete table inet sw_lan_tproxy 2>/dev/null || true
nft delete table inet surflare 2>/dev/null || true
nft -f /etc/surflare-lan-tproxy.nft
nft -f - <<'NFTEOF'
table inet surflare {
	chain output {
		type filter hook output priority mangle; policy accept;
		oifname "lo" tcp dport 10800 drop
		meta l4proto { tcp, udp } meta mark set 0x00000001 accept
	}
}
NFTEOF
ip rule add fwmark 0x1 lookup 100 2>/dev/null || true
: >"$SC/wd_kmsg.log"
/bin/bash "$SC/wd_test.sh" >"$SC/wd2.out" 2>"$SC/wd2.err" </dev/null &
WD_PID=$!
_cu1_ready=0
for _ in $(seq 1 80); do
	if grep -q 'Sessionless egress active (SESSION_MODE=retired)' "$SC/wd_kmsg.log" 2>/dev/null &&
		nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"'; then
		_cu1_ready=1
		break
	fi
	sleep 0.2
done
_cu1_ok=0
if [ "$_cu1_ready" -eq 1 ] &&
	grep -q 'Startup: killing inherited surflare-proxy' "$SC/wd_kmsg.log" &&
	! grep -q 'Startup: adopting running proxy' "$SC/wd_kmsg.log" &&
	grep -q 'Startup cleanup (retired): clearing any stale session state' "$SC/wd_kmsg.log" &&
	! ss -ltn 2>/dev/null | grep -qE ':10800([[:space:]]|$)' &&
	! nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' &&
	nft list chain inet surflare output 2>/dev/null | grep -q 'type route hook output priority mangle'; then
	_cu1_ok=1
fi
kill -TERM "$WD_PID" "${SP_PID:-}" 2>/dev/null || true
wait "$WD_PID" "${SP_PID:-}" 2>/dev/null || true
WD_PID=""
SP_PID=""

# Subcheck 2: direct _cleanup_on_startup preserves healthy retired tables.
rm -f /run/surflare_watchdog.pid "$SC/cu_ret1.log"
bash -c '. "$1/wd_r3_helpers.sh"; _CU_LOG="$1/cu_ret1.log"; _SOURCE_ONLY=1 . /repo/surflare_watchdog.sh --source-only; SESSION_MODE=retired; log() { printf "%s\n" "$*" >>"$_CU_LOG"; }; _cleanup_on_startup' _ "$SC"
_cu2_ok=0
if nft list chain inet surflare output 2>/dev/null | grep -q 'dport 53' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "surflare-retired"' &&
	grep -q 'Startup cleanup (retired): clearing any stale session state' "$SC/cu_ret1.log" &&
	! grep -q 'tproxy stays tombstoned' "$SC/cu_ret1.log"; then
	_cu2_ok=1
fi

# Subcheck 3: direct _cleanup_on_startup clears stale :10800 + 0x1 + live proxy without adopting.
rm -f "$SC/sp10800.ready" "$SC/cu_ret2.log" /run/surflare_watchdog.pid
SP_READY="$SC/sp10800.ready" /work/bin/surflare-proxy >/dev/null 2>&1 </dev/null &
SP_PID=$!
for _ in $(seq 1 30); do
	[ -f "$SC/sp10800.ready" ] && ss -ltn 2>/dev/null | grep -qE ':10800([[:space:]]|$)' && break
	sleep 0.1
done
nft delete table inet sw_lan_tproxy 2>/dev/null || true
nft delete table inet surflare 2>/dev/null || true
nft -f /etc/surflare-lan-tproxy.nft
nft -f - <<'NFTEOF'
table inet surflare {
	chain output {
		type filter hook output priority mangle; policy accept;
		oifname "lo" tcp dport 10800 drop
		meta l4proto { tcp, udp } meta mark set 0x00000001 accept
	}
}
NFTEOF
ip rule add fwmark 0x1 lookup 100 2>/dev/null || true
bash -c '. "$1/wd_r3_helpers.sh"; _CU_LOG="$1/cu_ret2.log"; _SOURCE_ONLY=1 . /repo/surflare_watchdog.sh --source-only; SESSION_MODE=retired; log() { printf "%s\n" "$*" >>"$_CU_LOG"; }; _cleanup_on_startup' _ "$SC"
_sp_after_ss=0
ss -ltn 2>/dev/null | grep -qE ':10800([[:space:]]|$)' && _sp_after_ss=1
kill -9 "${SP_PID:-}" 2>/dev/null || true
wait "${SP_PID:-}" 2>/dev/null || true
SP_PID=""
_cu3_ok=0
if [ "$_sp_after_ss" -eq 0 ] &&
	grep -q 'Startup: killing inherited surflare-proxy' "$SC/cu_ret2.log" &&
	! grep -q 'Startup: adopting running proxy' "$SC/cu_ret2.log" &&
	grep -q 'Startup cleanup (retired): clearing any stale session state' "$SC/cu_ret2.log" &&
	! nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "surflare-retired"' &&
	! nft list table inet surflare >/dev/null 2>&1 &&
	! ip rule show 2>/dev/null | grep -q 'fwmark 0x1 lookup 100'; then
	_cu3_ok=1
fi
rm -f /work/bin/surflare /work/bin/surflare-proxy /run/surflare_watchdog.pid
/bin/bash "$SC/wd_test.sh" --teardown-all
if [ "$_cu1_ok" -eq 1 ] && [ "$_cu2_ok" -eq 1 ] && [ "$_cu3_ok" -eq 1 ]; then
	ok "retired _cleanup_on_startup kills inherited :10800 proxy without adopting, clears stale session tables, and preserves healthy retired substrate"
else
	bad "retired _cleanup_on_startup failed (cu1=$_cu1_ok cu2=$_cu2_ok cu3=$_cu3_ok ss=$_sp_after_ss)"
fi

# --- Case 4: live --retire-session, zoro-exit off & on without --force, guards
# Seed partial killswitch (missing output chain), bootlock, active tables, storm_cool_until, and a fresh restore stamp.
bash -c '. "$1/wd_r3_helpers.sh"; . /repo/surflare_watchdog.sh --source-only; log() { :; }; nft_apply_locked() { shift; "$@"; }; _install_killswitch' _ "$SC"
nft delete chain inet killswitch output
nft -f - <<'NFTEOF'
table inet surflare_boot_lock {
	chain forward { type filter hook forward priority filter; policy drop; }
	chain output { type filter hook output priority filter; policy drop; }
}
NFTEOF
nft delete table inet sw_lan_tproxy 2>/dev/null || true
nft delete table inet surflare 2>/dev/null || true
nft -f /etc/surflare-lan-tproxy.nft
nft -f - <<'NFTEOF'
table inet surflare {
	chain output {
		type filter hook output priority mangle; policy accept;
		oifname "lo" tcp dport 10800 drop
		meta l4proto { tcp, udp } meta mark set 0x00000001 accept
	}
}
NFTEOF
echo "$(($(date +%s) + 600))" >/run/surflare_watchdog.storm_cool_until
date +%s >/run/surflare/zoro_mode_restore.stamp
printf 'on\n' >/etc/zoro-exit.requested

# --retire-session must refuse to run while another watchdog holds the singleton lock.
_ret_lock_rc=0
(
	flock -n 9 || exit 9
	/bin/bash "$SC/wd_test.sh" --retire-session 2>/dev/null
) 9>/run/surflare_watchdog.singleton.lock || _ret_lock_rc=$?
if [ "$_ret_lock_rc" -ne 0 ] && nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800'; then
	ok "--retire-session refuses while singleton lock is held without mutating live tables"
else
	bad "--retire-session bypassed singleton lock (rc=$_ret_lock_rc)"
fi

: >"$SC/wd_kmsg.log"
_ret_inst_rc=0
(
	flock -n 7 || exit 9
	/bin/bash "$SC/wd_test.sh" --retire-session 7>&- 2>/dev/null
) 7>/run/surflare_watchdog.instance.lock || _ret_inst_rc=$?
if [ "$_ret_inst_rc" -ne 0 ] &&
	grep -q 'cannot run --retire-session while another watchdog instance is active' "$SC/wd_kmsg.log" &&
	[ -e /run/surflare_watchdog.storm_cool_until ] &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800'; then
	ok "--retire-session refuses when fd 200 INSTANCE_LOCK is held without mutating live tables"
else
	bad "--retire-session bypassed fd 200 INSTANCE_LOCK (rc=$_ret_inst_rc)"
fi

/bin/bash "$SC/wd_test.sh" --retire-session
if ! nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -qE 'iifname "br-lan".*meta l4proto tcp reject.*comment "surflare-retired"' &&
	nft list chain inet surflare output 2>/dev/null | grep -q 'type route hook output priority mangle' &&
	! nft list chain inet surflare output 2>/dev/null | grep -qE 'mark set 0x0*1([^0-9a-fA-F]|$)|10800' &&
	nft list chain inet killswitch output 2>/dev/null | grep -q 'reject' &&
	! nft list table inet surflare_boot_lock >/dev/null 2>&1 &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"' &&
	[ ! -e /run/surflare_watchdog.storm_cool_until ]; then
	ok "live --retire-session replaces :10800/0x1, repairs partial killswitch/bootlock, clears storm_cool_until, and immediately restores Zoro"
else
	bad "live --retire-session failed to convert active tables, repair killswitch, or restore Zoro"
fi

if /bin/sh /repo/router/zoro-exit off; then
	if ! nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "zoro-exit"' &&
		nft list table inet killswitch >/dev/null 2>&1 &&
		nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -qE 'iifname "br-lan".*meta l4proto tcp reject.*comment "surflare-retired"'; then
		ok "zoro-exit off works without --force in retired mode and leaves reject+killswitch"
	else
		bad "zoro-exit off left Zoro rule or broke retired safety net"
	fi
else
	bad "zoro-exit off failed without --force in retired mode"
fi

: >"$SC/srv_direct.jsonl"
r_off_ext=$(tcp_fetch 203.0.113.10 8443 || true)
l_off_ext=$(nsenter -t "$CLIENT_PID" -n -- bash -c "$(declare -f tcp_fetch); tcp_fetch 203.0.113.10 8443" || true)
r_off_cn=$(tcp_fetch 203.0.113.130 8443 || true)
if [ "$r_off_ext" != "VIA_7895" ] && [ "$r_off_ext" != "DIRECT_203" ] &&
	[ "$l_off_ext" != "VIA_7895" ] && [ "$l_off_ext" != "DIRECT_203" ] &&
	[ "$r_off_cn" = "DIRECT_203" ] &&
	! grep -q '"203.0.113.10"' "$SC/srv_direct.jsonl"; then
	ok "non-CN router and LAN traffic fail closed after zoro-exit off while CN succeeds"
else
	bad "fail-closed check failed r_ext=$r_off_ext l_ext=$l_off_ext r_cn=$r_off_cn"
fi

if /bin/sh /repo/router/zoro-exit on &&
	/bin/sh /repo/router/zoro-exit status | grep -q 'order=ok' &&
	[ "$(tcp_fetch 203.0.113.10 8443 || true)" = "VIA_7895" ]; then
	ok "zoro-exit on succeeds without --force in retired mode and restores forwarding"
else
	bad "zoro-exit on failed without --force in retired mode"
fi

# Delete killswitch -> zoro-exit off without --force must refuse in retired mode.
nft delete table inet killswitch
_no_ks_off=0
_no_ks_off_err=$(/bin/sh /repo/router/zoro-exit off 2>&1) || _no_ks_off=$?
# Install a full killswitch and remove retired anchor -> on and off must refuse.
bash -c '. "$1/wd_r3_helpers.sh"; . /repo/surflare_watchdog.sh --source-only; log() { :; }; nft_apply_locked() { shift; "$@"; }; _install_killswitch' _ "$SC"
_rh=$(nft -a list chain inet sw_lan_tproxy prerouting 2>/dev/null |
	awk '/iifname "br-lan"/ && /meta l4proto tcp/ && /reject/ && /comment "surflare-retired"/ { sub(/.*# handle /, ""); print; exit }')
[ -n "$_rh" ] && nft delete rule inet sw_lan_tproxy prerouting handle "$_rh"
_ref_off=0
_ref_off_err=$(/bin/sh /repo/router/zoro-exit off 2>&1) || _ref_off=$?
_ref_on=0
_ref_on_err=$(/bin/sh /repo/router/zoro-exit on 2>&1) || _ref_on=$?
if [ "$_no_ks_off" -ne 0 ] && [ "$_ref_off" -ne 0 ] && [ "$_ref_on" -ne 0 ] &&
	printf '%s\n' "$_no_ks_off_err" | grep -q 'Killswitch table missing in SESSION_MODE=retired' &&
	printf '%s\n' "$_ref_off_err" | grep -q 'Retired TCP reject anchor missing' &&
	printf '%s\n' "$_ref_on_err" | grep -q 'Retired TCP reject anchor missing'; then
	ok "zoro-exit off (missing killswitch) and on/off (missing retired anchor) refuse without --force"
else
	bad "zoro-exit missing guard (no_ks=$_no_ks_off off=$_ref_off on=$_ref_on)"
fi

# Re-establish healthy :10800 tproxy anchor so unknown SESSION_MODE fail-closed checks are unmasked.
nft -f /etc/surflare-lan-tproxy.nft

# Unknown SESSION_MODE (bogus file, directory, dangling symlink) fails closed across all 4 consumers.
printf 'MODE="rule"\nSESSION_MODE="bogus"\n' >/etc/surflare/mode.conf
_unk_on=0
_unk_on_err=$(/bin/sh /repo/router/zoro-exit on 2>&1) || _unk_on=$?
_unk_off=0
_unk_off_err=$(/bin/sh /repo/router/zoro-exit off 2>&1) || _unk_off=$?
_unk_hp=0
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _unk_hp=$?
_unk_wd=0
_unk_err=$(/bin/bash "$SC/wd_test.sh" 2>&1) || _unk_wd=$?

rm -f /etc/surflare/mode.conf
mkdir -p /etc/surflare/mode.conf
_dir_on=0
_dir_on_err=$(/bin/sh /repo/router/zoro-exit on 2>&1) || _dir_on=$?
_dir_off=0
_dir_off_err=$(/bin/sh /repo/router/zoro-exit off 2>&1) || _dir_off=$?
_dir_hp=0
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _dir_hp=$?
_dir_wd=0
_dir_err=$(/bin/bash "$SC/wd_test.sh" 2>&1) || _dir_wd=$?

rmdir /etc/surflare/mode.conf
ln -s /etc/surflare/nonexistent-mode.conf /etc/surflare/mode.conf
_sym_on=0
_sym_on_err=$(/bin/sh /repo/router/zoro-exit on 2>&1) || _sym_on=$?
_sym_off=0
_sym_off_err=$(/bin/sh /repo/router/zoro-exit off 2>&1) || _sym_off=$?
_sym_hp=0
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _sym_hp=$?
_sym_wd=0
_sym_err=$(/bin/bash "$SC/wd_test.sh" 2>&1) || _sym_wd=$?
rm -f /etc/surflare/mode.conf

if [ "$_unk_on" -ne 0 ] && [ "$_unk_off" -ne 0 ] && [ "$_unk_hp" -ne 0 ] && [ "$_unk_wd" -ne 0 ] &&
	[ "$_dir_on" -ne 0 ] && [ "$_dir_off" -ne 0 ] && [ "$_dir_hp" -ne 0 ] && [ "$_dir_wd" -ne 0 ] &&
	[ "$_sym_on" -ne 0 ] && [ "$_sym_off" -ne 0 ] && [ "$_sym_hp" -ne 0 ] && [ "$_sym_wd" -ne 0 ] &&
	printf '%s\n' "$_unk_on_err" | grep -q 'unrecognized SESSION_MODE' &&
	printf '%s\n' "$_unk_off_err" | grep -q 'unrecognized SESSION_MODE' &&
	printf '%s\n' "$_dir_on_err" | grep -q 'unrecognized SESSION_MODE' &&
	printf '%s\n' "$_dir_off_err" | grep -q 'unrecognized SESSION_MODE' &&
	printf '%s\n' "$_sym_on_err" | grep -q 'unrecognized SESSION_MODE' &&
	printf '%s\n' "$_sym_off_err" | grep -q 'unrecognized SESSION_MODE' &&
	printf '%s\n' "$_unk_err" | grep -q 'invalid SESSION_MODE' &&
	printf '%s\n' "$_dir_err" | grep -q 'invalid SESSION_MODE' &&
	printf '%s\n' "$_sym_err" | grep -q 'invalid SESSION_MODE'; then
	ok "unrecognized, directory, and dangling-symlink mode.conf all fail closed"
else
	bad "mode.conf fail-closed check failed (unk=$_unk_on/$_unk_off/$_unk_hp/$_unk_wd dir=$_dir_on/$_dir_off/$_dir_hp/$_dir_wd sym=$_sym_on/$_sym_off/$_sym_hp/$_sym_wd)"
fi

# --- Case 5: boot guard arms only through boot(), outlives its deadline, and blocks WAN ---
printf 'MODE="rule"\nSESSION_MODE="retired"\n' >/etc/surflare/mode.conf
nft delete table inet sw_lan_tproxy 2>/dev/null || true
nft delete table inet surflare 2>/dev/null || true
nft delete table inet surflare_boot_lock 2>/dev/null || true
nft delete table inet killswitch 2>/dev/null || true
nft add table inet killswitch
rm -rf /run/surflare-bootlock
mkdir -p /etc/rc.d /etc/init.d /var/lock
ln -sf /repo/router/services/procd/surflare-bootlock /etc/init.d/surflare-bootlock
ln -sf ../init.d/surflare-bootlock /etc/rc.d/S18surflare-bootlock
: >/var/lock/zoro-exit.lock

# The procd entry points no longer arm anything: only boot owns the guard.
BOOTLOCK_TIMEOUT=1 SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c '
	logger() { :; }
	eval "$(tail -n +2 /repo/router/services/procd/surflare-bootlock)"
	start_service
'
_bl_start_armed=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 && _bl_start_armed=1
for _entry in start_service stop_service; do
	_body=$(sed -n "/^${_entry}[[:space:]]*()/,/^}/p" /repo/router/services/procd/surflare-bootlock)
	[ -n "$_body" ] || _bl_start_armed=1
	printf '%s\n' "$_body" |
		grep -v '^[[:space:]]*#' | grep -q '\bboot\b' && _bl_start_armed=1
done

# A first arm outside early boot is refused before any table is created.
BOOTLOCK_TIMEOUT=1 SURFLARE_NFT_LOCK=/var/lock/zoro-exit.lock SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c '
	logger() { :; }
	eval "$(tail -n +2 /repo/router/services/procd/surflare-bootlock)"
	boot
' 2>/dev/null
_bl_late_rc=$?
_bl_late_armed=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 && _bl_late_armed=1

# An invalid alarm interval is rejected instead of arming an unchecked guard.
rm -rf /run/surflare-bootlock
BOOTLOCK_TIMEOUT=0 SURFLARE_NFT_LOCK=/var/lock/zoro-exit.lock SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c '
	logger() { :; }
	eval "$(tail -n +2 /repo/router/services/procd/surflare-bootlock)"
	initscript=/etc/rc.d/S18surflare-bootlock
	boot
' 2>/dev/null
_bl_bad_to=$?
_bl_bad_to_armed=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 && _bl_bad_to_armed=1
_bl_bad_to_state=0
[ -e /run/surflare-bootlock ] && _bl_bad_to_state=1

# The early-boot arm installs the guard and keeps it past the deadline: the
# alarm only reports, it never releases and never publishes a completion.
BOOTLOCK_TIMEOUT=1 SURFLARE_NFT_LOCK=/var/lock/zoro-exit.lock SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c '
	logger() { :; }
	eval "$(tail -n +2 /repo/router/services/procd/surflare-bootlock)"
	initscript=/etc/rc.d/S18surflare-bootlock
	boot
'
_bl_arm_rc=$?
_bl_armed=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 && _bl_armed=1
sleep 1.6
_bl_retained=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 && _bl_retained=1
_bl_checked=0
cmp -s /run/surflare-bootlock/arm /run/surflare-bootlock/checked && _bl_checked=1
_bl_complete=0
[ -e /run/surflare-bootlock/complete ] && _bl_complete=1
: >"$SC/srv_direct.jsonl"
_bl_ext=$(nsenter -t "$CLIENT_PID" -n -- bash -c "$(declare -f tcp_fetch); tcp_fetch 203.0.113.10 8443" || true)
if [ "$_bl_start_armed" -eq 0 ] && [ "$_bl_late_rc" -ne 0 ] && [ "$_bl_late_armed" -eq 0 ] &&
	[ "$_bl_bad_to" -ne 0 ] && [ "$_bl_bad_to_armed" -eq 0 ] && [ "$_bl_bad_to_state" -eq 0 ] &&
	[ "$_bl_arm_rc" -eq 0 ] &&
	[ "$_bl_armed" -eq 1 ] && [ "$_bl_retained" -eq 1 ] && [ "$_bl_checked" -eq 1 ] && [ "$_bl_complete" -eq 0 ] &&
	[ "$_bl_ext" != "VIA_7895" ] && [ "$_bl_ext" != "DIRECT_203" ] &&
	! grep -q '"203.0.113.10"' "$SC/srv_direct.jsonl"; then
	ok "boot guard arms only in early boot, keeps the lock past its deadline without publishing a release, and blocks WAN"
else
	bad "surflare-bootlock case 5a failed (start=$_bl_start_armed late=$_bl_late_rc/$_bl_late_armed bad_to=$_bl_bad_to/$_bl_bad_to_armed/$_bl_bad_to_state arm=$_bl_arm_rc/$_bl_armed retained=$_bl_retained checked=$_bl_checked complete=$_bl_complete ext=$_bl_ext)"
fi

# Re-arming an already reported boot must keep one guard and one deadline
# record rather than installing a second timer or dropping the table.
_bl_timer_ok=1
_bl_arm_before=$(cat /run/surflare-bootlock/arm)
BOOTLOCK_TIMEOUT=1 SURFLARE_NFT_LOCK=/var/lock/zoro-exit.lock SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c '
	logger() { :; }
	eval "$(tail -n +2 /repo/router/services/procd/surflare-bootlock)"
	boot
'
_bl_rearm_rc=$?
[ "$_bl_rearm_rc" -eq 0 ] || _bl_timer_ok=0
nft list chain inet surflare_boot_lock forward >/dev/null 2>&1 || _bl_timer_ok=0
[ -f /run/surflare-bootlock/arm ] || _bl_timer_ok=0
[ "$_bl_arm_before" = "$(cat /run/surflare-bootlock/arm)" ] || _bl_timer_ok=0
if [ "$_bl_timer_ok" -eq 1 ]; then
	ok "surflare-bootlock re-arm keeps the guard and the original deadline record"
else
	bad "surflare-bootlock branch coverage failed (rearm=$_bl_rearm_rc)"
fi
nft delete table inet surflare_boot_lock 2>/dev/null || true
rm -rf /run/surflare-bootlock

# Verify MODE= whitespace normalization and matched outer quote pairing across _conf_mode and all 5 SESSION_MODE readers.
awk '/^_read_session_mode\(\) \{/,/^}$/' /repo/surflare_watchdog.sh >"$SC/wd_rsm_mode.sh"
_mtrim_ok=1
[ "$(grep -c 'function unwrap_val(' /repo/surflare_watchdog.sh)" -eq 1 ] || _mtrim_ok=0
for _mcase in \
	'global|retired|MODE=" global " # inline comment\r\nSESSION_MODE=" retired "\r\n' \
	"global|retired|MODE='global'\nSESSION_MODE='retired'\n" \
	'rule|retired|MODE= "rule" \nSESSION_MODE= retired \n' \
	'rule|surflare|MODE= rule\nSESSION_MODE= surflare\n'; do
	_exp_mode="${_mcase%%|*}"
	_rest="${_mcase#*|}"
	_exp_sess="${_rest%%|*}"
	_body="${_rest#*|}"
	printf '%b' "$_body" >/etc/surflare/mode.conf
	_wd_pair=$(bash -c '. /repo/surflare_watchdog.sh --source-only; printf "%s|%s" "$MODE" "$SESSION_MODE"')
	_wd_mode=$(bash -c '. "$1/wd_rsm_mode.sh"; _read_session_mode /etc/surflare/mode.conf mode' _ "$SC")
	_ze_sm=$(ZORO_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c 'MODE_CONF="$ZORO_MODE_CONF"; eval "$(sed -n "/^session_mode() {/,/^}/p" /repo/router/zoro-exit)"; session_mode')
	_bl_sm=$(SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c 'eval "$(sed -n "/^_session_mode() {/,/^}/p" /repo/router/services/procd/surflare-bootlock)"; _session_mode')
	_pw_sm=$(SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c 'eval "$(sed -n "/^_session_mode() {/,/^}/p" /repo/router/services/procd/surflare-watchdog)"; _session_mode')
	_hp_rc=0
	nft -f /etc/surflare-lan-tproxy.nft
	ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy || _hp_rc=$?
	if [ "$_exp_sess" = "retired" ]; then
		nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' && _hp_rc=91
	else
		nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' || _hp_rc=92
	fi
	if [ "$_wd_pair" != "${_exp_mode}|${_exp_sess}" ] ||
		[ "$_wd_mode" != "$_exp_mode" ] ||
		[ "$_ze_sm" != "$_exp_sess" ] ||
		[ "$_bl_sm" != "$_exp_sess" ] ||
		[ "$_pw_sm" != "$_exp_sess" ] ||
		[ "$_hp_rc" -ne 0 ]; then
		_mtrim_ok=0
	fi
done
for _bad_body in \
	'MODE = "rule"\nSESSION_MODE="retired"\n' \
	'MODE="rule"\nSESSION_MODE="ret'\''ired"\n' \
	'MODE="rule"\nSESSION_MODE=""retired""\n' \
	'MODE="rule"\nSESSION_MODE="retired'\''\n' \
	'MODE="rule"\nSESSION_MODE="retired\n' \
	'MODE="rule"\nSESSION_MODE=retired"\n' \
	'MODE="rule'\''\nSESSION_MODE="retired"\n' \
	'MODE="global\nSESSION_MODE="retired"\n'; do
	printf '%b' "$_bad_body" >/etc/surflare/mode.conf
	_bad_wd=$(bash -c '. /repo/surflare_watchdog.sh --source-only; printf "%s|%s" "$MODE" "$SESSION_MODE"')
	_bad_mode=$(bash -c '. "$1/wd_rsm_mode.sh"; _read_session_mode /etc/surflare/mode.conf mode' _ "$SC")
	_bad_ze=$(ZORO_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c 'MODE_CONF="$ZORO_MODE_CONF"; eval "$(sed -n "/^session_mode() {/,/^}/p" /repo/router/zoro-exit)"; session_mode')
	_bad_bl=$(SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c 'eval "$(sed -n "/^_session_mode() {/,/^}/p" /repo/router/services/procd/surflare-bootlock)"; _session_mode')
	_bad_pw=$(SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c 'eval "$(sed -n "/^_session_mode() {/,/^}/p" /repo/router/services/procd/surflare-watchdog)"; _session_mode')
	_bad_hp=0
	ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy 2>/dev/null || _bad_hp=$?
	if [ "$_bad_wd" != "rule|unknown" ] || [ -n "$_bad_mode" ] || [ "$_bad_ze" != "unknown" ] ||
		[ "$_bad_bl" != "unknown" ] || [ "$_bad_pw" != "unknown" ] || [ "$_bad_hp" -eq 0 ]; then
		_mtrim_ok=0
	fi
done
if [ "$_mtrim_ok" -eq 1 ]; then
	ok "all 5 mode.conf parsers trim MODE= and SESSION_MODE= consistently and reject embedded, repeated, unmatched, or mismatched quotes"
else
	bad "mode.conf whitespace symmetry check failed (wd=${_wd_pair:-?} ze=${_ze_sm:-?} bl=${_bl_sm:-?} pw=${_pw_sm:-?} bad=${_bad_wd:-?}/${_bad_ze:-?}/${_bad_bl:-?}/${_bad_pw:-?}/${_bad_hp:-?})"
fi

printf 'MODE="rule"\nSESSION_MODE="retired"\n' >/etc/surflare/mode.conf
nft delete table inet killswitch 2>/dev/null || true
nft delete table inet surflare_boot_lock 2>/dev/null || true
rm -rf /run/surflare-bootlock
BOOTLOCK_TIMEOUT=5 SURFLARE_NFT_LOCK=/var/lock/zoro-exit.lock SURFLARE_MODE_CONF=/etc/surflare/mode.conf /bin/sh -c '
	logger() { :; }
	eval "$(tail -n +2 /repo/router/services/procd/surflare-bootlock)"
	initscript=/etc/rc.d/S18surflare-bootlock
	boot
'
# Arm the guard for real first, otherwise the handoff assertion below is
# satisfied by an empty table and proves nothing.
nft list table inet surflare_boot_lock >/dev/null 2>&1 || bad "case 5b could not arm the boot guard"

# Hand off from bootlock to watchdog active killswitch, stop :7895 listener, reload via real hotplug.
bash -c '. "$1/wd_r3_helpers.sh"; . /repo/surflare_watchdog.sh --source-only; log() { :; }; nft_apply_locked() { shift; "$@"; }; _install_killswitch' _ "$SC"
if [ -n "${TPROXY_PID:-}" ]; then
	kill "$TPROXY_PID" 2>/dev/null || true
	wait "$TPROXY_PID" 2>/dev/null || true
	TPROXY_PID=""
fi
nft -f /etc/surflare-lan-tproxy.nft
_hp_c5_rc=0
ACTION=load /bin/sh /repo/router/rule/hotplug-nftables-20-surflare-lan-tproxy || _hp_c5_rc=$?
: >"$SC/srv_direct.jsonl"
_hp_c5_ext=$(nsenter -t "$CLIENT_PID" -n -- bash -c "$(declare -f tcp_fetch); tcp_fetch 203.0.113.10 8443" || true)
if [ "$_hp_c5_rc" -eq 0 ] &&
	! nft list table inet surflare_boot_lock >/dev/null 2>&1 &&
	[ -f /run/surflare-bootlock/complete ] &&
	! nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'tproxy.*10800' &&
	nft list chain inet sw_lan_tproxy prerouting 2>/dev/null | grep -q 'comment "surflare-retired"' &&
	[ "$_hp_c5_ext" != "VIA_7895" ] && [ "$_hp_c5_ext" != "DIRECT_203" ] &&
	! grep -q '"203.0.113.10"' "$SC/srv_direct.jsonl"; then
	ok "watchdog killswitch clears bootlock and hotplug reload stays fail-closed without :10800 or :7895 listener"
else
	bad "case 5b hotplug fail-closed check failed (rc=$_hp_c5_rc ext=$_hp_c5_ext)"
fi
# Case 5c: the reconciler must finish an interrupted handoff, must never
# resurrect the guard behind an armed killswitch, and must not move the first
# release timestamp.
_rc_ok=1
_rc_mark() {
	[ "$_rc_ok" -eq 1 ] && _rc_stage="$1"
	return 0
}
_rc_mark direct-restore
: >"$SC/reconcile.log"
rm -f /run/surflare-bootlock/complete
# A direct restore with the killswitch already armed must neither reinstall the
# guard nor log a restoration: the final state alone would hide that mistake,
# because the watchdog's own release would clean it up again.
bash -c 'logf=$1; . /etc/init.d/surflare-bootlock; logger() { printf "%s\n" "$*" >>"$logf"; }; _boot_restore_missing_guard /run/surflare-bootlock "$(cat /proc/sys/kernel/random/boot_id)"' _ "$SC/reconcile.log" || _rc_ok=0
! grep -q 'Missing boot guard restored' "$SC/reconcile.log" || _rc_ok=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 && _rc_ok=0
bash -c '. "$1/wd_r3_helpers.sh"; . /repo/surflare_watchdog.sh --source-only; log() { :; }; PLATFORM=router; _reconcile_cold_guard' _ "$SC" || _rc_ok=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 && _rc_ok=0
[ -f /run/surflare-bootlock/complete ] || _rc_ok=0
_rc_mark first-timestamp
_rc_before=$(cat /run/surflare-bootlock/complete)
bash -c '. "$1/wd_r3_helpers.sh"; . /repo/surflare_watchdog.sh --source-only; log() { :; }; PLATFORM=router; _release_boot_guard' _ "$SC" || _rc_ok=0
_rc_after=$(cat /run/surflare-bootlock/complete)
[ "$_rc_before" = "$_rc_after" ] || _rc_ok=0
_rc_mark restore-without-killswitch
# With no killswitch armed, a guard lost inside the boot window is restored.
nft delete table inet killswitch 2>/dev/null || true
rm -f /run/surflare-bootlock/complete
bash -c '. "$1/wd_r3_helpers.sh"; . /repo/surflare_watchdog.sh --source-only; log() { :; }; PLATFORM=router; _reconcile_cold_guard' _ "$SC" || _rc_ok=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 || _rc_ok=0
_rc_mark chain-only-killswitch
# Chains without a single reject rule are not an armed killswitch: the guard
# has to come back, otherwise the LAN would be left with no protection at all.
rm -f /run/surflare-bootlock/complete
nft delete table inet surflare_boot_lock 2>/dev/null || true
nft delete table inet killswitch 2>/dev/null || true
nft add table inet killswitch
nft add chain inet killswitch forward
nft add chain inet killswitch output
: >"$SC/reconcile.log"
bash -c 'logf=$1; . /etc/init.d/surflare-bootlock; logger() { printf "%s\n" "$*" >>"$logf"; }; _boot_restore_missing_guard /run/surflare-bootlock "$(cat /proc/sys/kernel/random/boot_id)"' _ "$SC/reconcile.log" || _rc_ok=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 || _rc_ok=0
grep -q 'Missing boot guard restored' "$SC/reconcile.log" || _rc_ok=0
_rc_mark forward-only-reject
# A reject in forward only is just as unprotected: output has none.
nft delete table inet surflare_boot_lock 2>/dev/null || true
rm -f /run/surflare-bootlock/complete
nft add rule inet killswitch forward reject
: >"$SC/reconcile.log"
bash -c 'logf=$1; . /etc/init.d/surflare-bootlock; logger() { printf "%s\n" "$*" >>"$logf"; }; _boot_restore_missing_guard /run/surflare-bootlock "$(cat /proc/sys/kernel/random/boot_id)"' _ "$SC/reconcile.log" || _rc_ok=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 || _rc_ok=0
grep -q 'Missing boot guard restored' "$SC/reconcile.log" || _rc_ok=0
_rc_mark output-only-reject
# The mirror half is just as unprotected: reject in output only, none in
# forward. One chain's verdict must never stand in for the other's.
nft delete table inet surflare_boot_lock 2>/dev/null || true
rm -f /run/surflare-bootlock/complete
nft flush chain inet killswitch forward
nft add rule inet killswitch output reject
: >"$SC/reconcile.log"
bash -c 'logf=$1; . /etc/init.d/surflare-bootlock; logger() { printf "%s\n" "$*" >>"$logf"; }; _boot_restore_missing_guard /run/surflare-bootlock "$(cat /proc/sys/kernel/random/boot_id)"' _ "$SC/reconcile.log" || _rc_ok=0
nft list table inet surflare_boot_lock >/dev/null 2>&1 || _rc_ok=0
grep -q 'Missing boot guard restored' "$SC/reconcile.log" || _rc_ok=0
nft delete table inet killswitch 2>/dev/null || true
_rc_mark unlock-spelling
# The publish must stay inside the same locked batch as the destroy, and no
# spelling of an early unlock may appear in that function.
_release_src=$(sed -n '/^_boot_release_locked()/,/^}/p' /repo/surflare_watchdog.sh)
[ -n "$_release_src" ] || _rc_ok=0
if printf '%s\n' "$_release_src" | grep -qE 'exec 8>&-|flock[[:space:]][^;]*-u'; then
	_rc_ok=0
fi
if [ "$_rc_ok" -eq 1 ]; then
	ok "reconciler finishes an interrupted handoff, never re-arms behind an armed killswitch, and keeps the first release time"
else
	bad "case 5c reconcile failed at $_rc_stage"
fi
nft delete table inet surflare_boot_lock 2>/dev/null || true
rm -rf /run/surflare-bootlock

/bin/bash "$SC/wd_test.sh" --teardown-all
rm -f /etc/surflare/mode.conf

printf 'RESULT: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 59 ]
