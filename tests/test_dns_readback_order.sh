#!/bin/bash
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for tool in bwrap unshare nft jq python3; do
	if ! command -v "$tool" >/dev/null; then
		printf 'SKIP: DNS readback lab requires %s\n' "$tool"
		exit 2
	fi
done
if ! unshare -Urn true 2>/dev/null; then
	printf 'SKIP: private user and network namespaces are unavailable\n'
	exit 2
fi
exec bwrap --die-with-parent --unshare-user --uid 0 --gid 0 \
	--unshare-net --unshare-pid --unshare-ipc --cap-add CAP_NET_ADMIN \
	--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
	--symlink usr/lib64 /lib64 --proc /proc --dev /dev \
	--tmpfs /etc --tmpfs /var --tmpfs /run --tmpfs /tmp --tmpfs /usr/local \
	--ro-bind "$ROOT" /repo --chdir /tmp --clearenv \
	--setenv PATH /usr/bin:/usr/sbin:/bin:/sbin --setenv LC_ALL C \
	--setenv HOST_NET "$(readlink /proc/self/ns/net)" \
	-- /usr/bin/python3 -I -B /repo/tests/dns_readback_order_lab.py
