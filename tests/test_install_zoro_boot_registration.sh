#!/usr/bin/env bash
# Exercise the installer-owned Zoro registration block against a private root.
set -u
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT INT TERM
FAKE_ROOT="$T/root"
REPO="$T/repo"
export FAKE_ROOT REPO
install_root="$FAKE_ROOT/etc"
mkdir -p "$install_root/init.d" "$install_root/rc.d" \
	"$REPO/router/services/procd" "$REPO/scripts" \
	"$FAKE_ROOT/usr/local/bin" "$FAKE_ROOT/usr/bin"
cp scripts/zoro-keep-paths.list "$REPO/scripts/zoro-keep-paths.list"
mkdir -p "$install_root/rc.d"
cp router/services/procd/zoro-xray "$REPO/router/services/procd/zoro-xray"
sed -i '1c #!/bin/sh' "$REPO/router/services/procd/zoro-xray"
ln -sf ../init.d/some-other-service "$install_root/rc.d/S96zoro-xray"
ln -sf ../init.d/zoro-xray "$install_root/rc.d/S95zoro-xray"
printf '%s\n' on >"$install_root/zoro-exit.requested"
: >"$install_root/sysupgrade.conf"
sed "s|^/|$FAKE_ROOT/|" scripts/zoro-keep-paths.list >"$REPO/scripts/zoro-keep-paths.list"
pass=0
fail=0
ok() {
	printf 'PASS: %s\n' "$1"
	pass=$((pass + 1))
}
bad() {
	printf 'FAIL: %s\n' "$1" >&2
	fail=$((fail + 1))
}

# Extract the production registration block and redirect only absolute install
# destinations into FAKE_ROOT. Keep the production inventory loop unchanged.
sed -n '/^\t# The Zoro boot registration/,/^\t# Reload sw_lan_tproxy/p' install.sh | sed '$d' |
	sed -e 's#/etc/#${FAKE_ROOT}/etc/#g' \
		-e 's#/usr/local/bin/xray#${FAKE_ROOT}/usr/local/bin/xray#g' >"$T/block.sh"
# Build a separate ordering probe from the actual installer preflight, replacing
# only its source inventory path with the private test copy and adding a write
# sentinel immediately after the preflight.
{
	printf '%s\n' '#!/bin/bash' 'set -e' 'INIT=procd'
	printf 'REPO=%q\n' "$REPO"
	sed -n '/^# Refuse an invalid Zoro preservation inventory/,/^EOF_ZORO_PREFLIGHT$/p' install.sh
	printf '%s\n' $'\tfi'
	printf ': >%q\n' "$T/preflight-write-sentinel"
} >"$T/preflight.sh"

if [ ! -s "$T/block.sh" ]; then
	bad "could not extract the production Zoro registration block"
	printf 'RESULT: %d passed, %d failed\n' "$pass" "$fail"
	exit 1
fi
{
	printf '%s\n' '#!/bin/bash' 'set -e'
	printf 'SVC_ROUTER=%q\n' "$REPO/router/services"
	printf 'REPO=%q\n' "$REPO"
	printf 'FAKE_ROOT=%q\n' "$FAKE_ROOT"
	printf '_zoro_keep_paths=$(sed '\''/^[[:space:]]*#/d; /^[[:space:]]*$/d'\'' "$REPO/scripts/zoro-keep-paths.list")\n'
	cat "$T/block.sh"
} >"$T/run-block.sh"
# The extracted registration block runs only the post-preflight install work.
sed -i 's#${FAKE_ROOT}/etc/init.d/zoro-xray enable#:#' "$T/run-block.sh"
if bash "$T/run-block.sh" >"$T/install.out" 2>&1; then
	ok "install registration block executes in the private root"
else
	bad "install registration block failed"
	cat "$T/install.out"
fi
if [ -L "$install_root/rc.d/S96zoro-xray" ] &&
	[ "$(readlink "$install_root/rc.d/S96zoro-xray")" = "$install_root/init.d/zoro-xray" ]; then
	ok "install repairs wrong S96 target to installed service"
else
	bad "install did not repair the wrong S96 target"
fi
if [ -e "$install_root/init.d/zoro-xray" ] && [ ! -e "$install_root/rc.d/S95zoro-xray" ]; then
	ok "install copies the service and removes stale S95"
else
	bad "service install or stale S95 cleanup failed"
fi
expected="$T/expected-zoro-xray"
sed '1c #!/bin/sh' router/services/procd/zoro-xray >"$expected"
if cmp -s "$expected" "$install_root/init.d/zoro-xray"; then
	ok "installed procd service matches the repository payload"
else
	bad "installed procd service payload differs"
fi
for path in $(sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' "$REPO/scripts/zoro-keep-paths.list"); do
	case $path in /tmp/*) ;; *) path="$FAKE_ROOT$path" ;; esac
	if grep -qxF "$path" "$install_root/sysupgrade.conf"; then
		ok "sysupgrade preserves $path"
	else
		bad "sysupgrade does not preserve $path"
	fi
done
# The unit must stay in the install manifest, or the direct flows stop shipping it.
if grep -qxF 'router/services/procd/zoro-xray:/etc/init.d/zoro-xray:755' \
	scripts/installed-files.list; then
	ok "the install manifest carries the procd unit"
else
	bad "the install manifest lost the procd unit"
fi

# Execute the actual preflight before a sentinel write. A missing or unsafe
# inventory must exit before the sentinel is created.
rm -f "$T/preflight-write-sentinel"
if bash "$T/preflight.sh" && [ -f "$T/preflight-write-sentinel" ]; then
	ok "a valid inventory reaches the first write after preflight"
else
	bad "a valid inventory did not complete preflight"
fi

# The inventory carries the boot contract. A comment-only file or a missing one
# leaves those paths unprotected, so the block must refuse instead of shrinking
# the preserved set while reporting success.
printf '# no paths here\n' >"$REPO/scripts/zoro-keep-paths.list"
rm -f "$T/preflight-write-sentinel"
if bash "$T/preflight.sh" >"$T/install-empty.out" 2>&1 || [ -e "$T/preflight-write-sentinel" ]; then
	bad "install preflight accepted an empty inventory or wrote before refusing"
else
	ok "install preflight refuses an empty inventory before the first write"
fi
rm -f "$REPO/scripts/zoro-keep-paths.list" "$T/preflight-write-sentinel"
if bash "$T/preflight.sh" >"$T/install-missing.out" 2>&1 || [ -e "$T/preflight-write-sentinel" ]; then
	bad "install preflight accepted a missing inventory or wrote before refusing"
else
	ok "install preflight refuses a missing inventory before the first write"
fi

sed "s|^/|$FAKE_ROOT/|" scripts/zoro-keep-paths.list >"$REPO/scripts/zoro-keep-paths.list"
printf '/etc/hosts*\n' >>"$REPO/scripts/zoro-keep-paths.list"
rm -f "$T/preflight-write-sentinel"
if bash "$T/preflight.sh" >"$T/install-unsafe.out" 2>&1 || [ -e "$T/preflight-write-sentinel" ]; then
	bad "install preflight accepted an unsafe entry or wrote before refusing"
else
	ok "install preflight refuses an unsafe entry before the first write"
fi

printf 'RESULT: %d passed, %d failed\n' "$pass" "$fail"
# Eight fixed assertions plus one per inventory path: adapts to list growth
# while still catching a dropped fixed assertion or a skipped path.
_n_inv=$(sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' scripts/zoro-keep-paths.list | grep -c .)
[ "$fail" -eq 0 ] && [ "$pass" -eq $((_n_inv + 9)) ]
