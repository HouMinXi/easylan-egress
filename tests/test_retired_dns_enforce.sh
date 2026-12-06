#!/bin/bash
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for tool in bwrap unshare nsenter ip nft jq dnsmasq dig ping python3; do
	if ! command -v "$tool" >/dev/null; then
		printf 'SKIP: DNS policy lab requires %s\n' "$tool"
		exit 2
	fi
done
if ! unshare -Urn true 2>/dev/null; then
	printf 'SKIP: private user and network namespaces are unavailable\n'
	exit 2
fi
DIG=$(readlink -f "$(command -v dig)")

exec bwrap --die-with-parent --unshare-user --uid 0 --gid 0 \
	--unshare-net --unshare-pid --unshare-ipc --cap-add CAP_NET_ADMIN \
	--cap-add CAP_SYS_ADMIN --cap-add CAP_NET_BIND_SERVICE --cap-add CAP_NET_RAW \
	--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
	--symlink usr/lib64 /lib64 --proc /proc --dev /dev \
	--tmpfs /etc --tmpfs /var --tmpfs /run --tmpfs /tmp --tmpfs /usr/local \
	--ro-bind "$ROOT" /repo --ro-bind "$DIG" /fixture-dig \
	--chdir /tmp --clearenv \
	--setenv PATH /usr/bin:/bin --setenv LC_ALL C \
	--setenv HOST_NET "$(readlink /proc/self/ns/net)" \
	-- /usr/bin/python3 -I -B /repo/tests/fixtures/retired_dns_enforcement.py
