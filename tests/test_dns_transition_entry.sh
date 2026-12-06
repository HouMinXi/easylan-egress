#!/bin/bash
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for tool in bwrap unshare nsenter ip nft jq dnsmasq dig python3 strace; do
	if ! command -v "$tool" >/dev/null; then
		printf 'SKIP: DNS transition lab requires %s\n' "$tool"
		exit 2
	fi
done
if ! unshare -Urn true 2>/dev/null; then
	printf 'SKIP: private user and network namespaces are unavailable\n'
	exit 2
fi
DIG=$(readlink -f "$(command -v dig)")
LOG=$(mktemp "${TMPDIR:-/tmp}/dns-transition-entry.XXXXXX")
trap 'rm -f -- "$LOG"' EXIT
ran=0
run_case() {
	local mode=$1 session=$2 case=$3 rc=0
	local -a mutation_args=()
	local lab_path=/usr/bin:/usr/sbin:/bin:/sbin
	if [ -n "${DNS_MUTATION_PYTHON:-}" ]; then
		local prefix
		prefix=$(dirname "$(dirname "$DNS_MUTATION_PYTHON")")
		mutation_args=(--ro-bind "$prefix" "$prefix"
			--ro-bind "$DNS_MUTATION_LAUNCHER" /mutation-bin/python3
			--bind "$DNS_MUTATION_RECEIPTS" /mutation-receipts
			--setenv DNS_MUTATION_RECEIPTS /mutation-receipts
			--setenv MUTANT_UNDER_TEST "${MUTANT_UNDER_TEST:-}")
		lab_path=/mutation-bin:$lab_path
	fi
	bwrap --die-with-parent --unshare-user --uid 0 --gid 0 \
		--unshare-net --unshare-pid --unshare-ipc --unshare-uts \
		--cap-add CAP_NET_ADMIN --cap-add CAP_SYS_ADMIN \
		--cap-add CAP_NET_BIND_SERVICE --cap-add CAP_NET_RAW \
		--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/sbin /sbin \
		--symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev \
		--tmpfs /etc --tmpfs /var --tmpfs /run --tmpfs /tmp --tmpfs /usr/local \
		--ro-bind "$ROOT" /repo --ro-bind "$DIG" /fixture-dig --clearenv \
		--setenv PATH "$lab_path" --setenv LC_ALL C \
		--setenv HOST_NET "$(readlink /proc/self/ns/net)" --chdir /tmp \
		"${mutation_args[@]}" \
		-- /usr/bin/python3 -I -B /repo/tests/fixtures/dns_transition_entry.py \
		"$mode" "$session" "$case" >"$LOG" 2>&1 || rc=$?
	cat "$LOG"
	if [[ $rc != 0 ]]; then
		printf 'FAIL: DNS transition %s/%s/%s returned %s\n' "$mode" "$session" "$case" "$rc" >&2
		return "$rc"
	fi
	grep -Fx "CASE: $mode/$session/$case" "$LOG" >/dev/null
	grep -Fx 'RESULT: DNS transition entry assertions completed' "$LOG" >/dev/null
	ran=$((ran + 1))
}
if [ "$#" -eq 3 ]; then
	run_case "$1" "$2" "$3"
	printf 'RESULT: one DNS transition case completed\n'
	exit 0
elif [ "$#" -ne 0 ]; then
	printf 'Usage: %s [rule|global surflare|retired case]\n' "$0" >&2
	exit 2
fi
for mode in rule global; do
	for session in surflare retired; do
		for case in basic stale-boot stale-input requested-on pending-off unowned-table mixed-families guard-bypass guard-unscoped cleanup-running busy reject post-read clearance-loss bundle bundle-all bundle-mixed bundle-flip lease-churn lease-reconcile symlink-clearance; do
			run_case "$mode" "$session" "$case"
		done
		run_case "$mode" "$session" packets
	done
done
if [ "$ran" -ne 88 ]; then
	printf 'FAIL: expected 88 DNS transition cases, completed %s\n' "$ran" >&2
	exit 1
fi
printf 'RESULT: %s DNS transition cases completed\n' "$ran"
