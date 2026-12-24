#!/usr/bin/env bash
# Zoro's cold-start contract: requested state controls registration. WAN state
# is data-plane input only and never publishes an empty procd instance set.
set -u
cd "$(dirname "$0")/.." || exit 1
SUT=${SUT:-router/services/procd/zoro-xray}
pass=0
fail=0
ok() {
	printf 'PASS: %s\n' "$*"
	pass=$((pass + 1))
}
bad() {
	printf 'FAIL: %s\n' "$*"
	fail=$((fail + 1))
}

if [ "$(sed -n 's/^START=\([0-9]*\)$/\1/p' "$SUT")" = 96 ] &&
	[ "$(sed -n 's/^STOP=\([0-9]*\)$/\1/p' "$SUT")" = 10 ] &&
	grep -q '^USE_PROCD=1$' "$SUT"; then
	ok "procd boot and stop ordering are configured"
else
	bad "procd mode or boot/stop ordering changed"
fi
body=$(sed -n '/^_publish_if_requested()/,/^}/p' "$SUT")
if printf '%s\n' "$body" | grep -qE '^[[:space:]]*_requested_on \|\| return 0' &&
	! printf '%s\n' "$body" | grep -qE '_wan_ready.*return 0|return 0.*_wan_ready'; then
	ok "an explicit on registers the complete instance regardless of WAN state"
else
	bad "registration still couples service ownership to WAN readiness"
fi
if ! grep -q "jsonfilter -e '@.up'" "$SUT"; then
	ok "registration path does not query WAN readiness"
else
	bad "registration still performs a WAN up-state query"
fi
body=$(sed -n '/^_publish_if_requested()/,/^}/p' "$SUT")
if ! printf '%s\n' "$body" | grep -qE 'sleep|WAN_BOOT_WAIT'; then
	ok "registration does not block boot or delay trigger installation"
else
	bad "a sleep delays trigger registration"
fi
if grep -q "procd_add_interface_trigger 'interface\.\*' \"\$WAN_INTERFACE\" /etc/init.d/zoro-xray reload" "$SUT"; then
	ok "a WAN event retries registration"
else
	bad "no WAN event retry"
fi
if ! grep -q 'ZORO_TEST_ROOT' "$SUT" && ! grep -q 'ZORO_TEST_MODE' "$SUT"; then
	ok "installed service has no caller-controlled test seam"
else
	bad "installed service still has a caller-controlled test seam"
fi
FIXTURE=tests/fixtures/openwrt-procd
if [ -f "$FIXTURE/upstream.tar.base64" ] &&
	[ "$(base64 -d "$FIXTURE/upstream.tar.base64" | sha256sum | cut -d' ' -f1)" = \
		6beb1f2c7b418cf4735526950a71d4fd6a1e3e437bafd27f4fb666aeb262e678 ]; then
	ok "the procd fixture payload digest is pinned"
else
	bad "the procd fixture payload digest changed"
fi
if grep -q '^WAN_INTERFACE=wan$' "$SUT" &&
	grep -qxF 'REQUESTED_STATE=${ZORO_STATE_FILE:-/etc/zoro-exit.requested}' "$SUT"; then
	ok "the installed defaults keep the requested state and WAN interface stable"
else
	bad "the installed defaults changed"
fi

T=$(mktemp -d) || exit 1
mkdir -p "$T/bin" "$T/etc/init.d" "$T/etc/rc.d" "$T/log" || exit 1
trap 'chmod -R u+w "$T" 2>/dev/null || true; rm -rf "$T"' EXIT
# Keep the fixture inspectable during development: an empty T would skip this.
[ -n "$T" ] || exit 2
cp "$SUT" "$T/original"
cp "$T/original" "$T/etc/init.d/zoro-xray"
for cmd in logger tr; do
	if [ "$cmd" = tr ]; then
		tr_bin=$(command -v tr)
		cat >"$T/bin/$cmd" <<EOF
#!/bin/sh
exec "$tr_bin" "\$@"
EOF
	else
		cat >"$T/bin/$cmd" <<EOF
#!/bin/sh
printf '%s %s\\n' '$cmd' "\$*" >>"$T/calls"
EOF
	fi
	chmod +x "$T/bin/$cmd"
done
for cmd in procd_add_interface_trigger procd_open_instance procd_set_param procd_close_instance; do
	cat >"$T/bin/$cmd" <<EOF
#!/bin/sh
printf '%s %s\\n' '$cmd' "\$*" >>"$T/calls"
case '$cmd' in
procd_open_instance) : >"$T/registered" ;;
procd_close_instance) : >"$T/closed" ;;
procd_add_interface_trigger) exit 0 ;;
esac
EOF
	chmod +x "$T/bin/$cmd"
done
for cmd in ifstatus jsonfilter sleep; do
	cat >"$T/bin/$cmd" <<EOF
#!/bin/sh
printf '%s %s\\n' '$cmd' "\$*" >>"$T/calls"
case '$cmd' in
ifstatus) printf '{"up":true}\\n' ;;
jsonfilter) printf '1\\n' ;;
esac
EOF
	chmod +x "$T/bin/$cmd"
done
cat >"$T/bin/readlink" <<'EOF'
#!/bin/sh
printf '%s\n' '/etc/init.d/zoro-xray'
EOF
chmod +x "$T/bin/readlink"
run_case() {
	local name=$1 requested=$2 expected=$3 state_mode=${4:-present} wan=${5:-wan} rc
	local state_file="$T/requested"
	: >"$T/calls"
	rm -f "$T/registered" "$T/closed"
	printf '%s\n' "$requested" >"$state_file"
	case "$state_mode" in
	empty) : >"$state_file" ;;
	missing) rm -f "$state_file" ;;
	nonexistent) state_file=/proc/self/fd/999999 ;;
	esac
	sed "s|/etc/zoro-exit.requested|$state_file|g; s|WAN_INTERFACE=wan|WAN_INTERFACE=$wan|g" "$T/original" >"$T/etc/init.d/zoro-xray"
	PATH="$T/bin:/usr/bin:/bin" \
		/bin/sh -c '. "$1"; start_service' sh "$T/etc/init.d/zoro-xray" >"$T/log/$name" 2>&1
	rc=$?
	if [ "$rc" -ne 0 ]; then
		bad "$name service invocation failed (rc=$rc)"
		cat "$T/log/$name"
		return
	fi
	local opens closes params trigger_count
	opens=$(awk '$1 == "procd_open_instance" { n++ } END { print n+0 }' "$T/calls")
	closes=$(awk '$1 == "procd_close_instance" { n++ } END { print n+0 }' "$T/calls")
	params=$(awk '$1 == "procd_set_param" { n++ } END { print n+0 }' "$T/calls")
	trigger_count=$(awk '$1 == "procd_add_interface_trigger" { n++ } END { print n+0 }' "$T/calls")
	if [ "$expected" = yes ]; then
		if [ -e "$T/registered" ] && [ -e "$T/closed" ] && [ "$opens" -eq 1 ] && [ "$closes" -eq 1 ] && [ "$params" -eq 4 ]; then
			ok "$name publishes exactly one complete procd instance"
		else
			bad "$name publication mismatch (open=$opens close=$closes params=$params)"
			cat "$T/log/$name"
		fi
	else
		if [ ! -e "$T/registered" ] && [ ! -e "$T/closed" ] && [ "$opens" -eq 0 ] && [ "$closes" -eq 0 ] && [ "$params" -eq 0 ]; then
			ok "$name publishes no procd instance"
		else
			bad "$name published without admission (open=$opens close=$closes params=$params triggers=$trigger_count)"
			cat "$T/log/$name"
		fi
	fi
	local logged_readiness
	logged_readiness=$(awk '$1 ~ /^(ifstatus|jsonfilter|sleep)$/ { n++ } END { print n+0 }' "$T/calls")
	if [ "$logged_readiness" -eq 0 ]; then
		ok "$name does not query or wait for WAN readiness"
	else
		bad "$name queried or waited for WAN readiness ($logged_readiness calls)"
		cat "$T/calls"
	fi
}

run_case off off no
run_case unset '' no
run_case empty on no empty
run_case missing on no missing
run_case nonexistent on no nonexistent
run_case unknown unknown no
run_case wan_down on yes
run_case padded_on 'on  ' yes
run_case wan_up on yes
# A requested-state symlink must be refused before any procd publication.
rm -f "$T/requested" "$T/request-target" "$T/registered" "$T/closed"
printf '%s\n' on >"$T/request-target"
ln -s "$T/request-target" "$T/requested"
: >"$T/calls"
sed "s|/etc/zoro-exit.requested|$T/requested|g" "$T/original" >"$T/etc/init.d/zoro-xray"
PATH="$T/bin:/usr/bin:/bin" \
	/bin/sh -c '. "$1"; start_service' sh "$T/etc/init.d/zoro-xray" \
	>"$T/log/symlink-state" 2>&1
if [ ! -e "$T/registered" ] && [ ! -e "$T/closed" ]; then
	ok "requested-state symlink is refused without publication"
else
	bad "requested-state symlink reached procd publication"
fi
rm -f "$T/requested"
printf '%s\n' on >"$T/requested"

# Boot-link repair belongs to install.sh; service publication must remain
# independent of the boot symlink's current target.
ln -sf ../init.d/some-other-service "$T/etc/rc.d/S96zoro-xray"
: >"$T/calls"
printf '%s\n' on >"$T/requested"
rm -f "$T/registered" "$T/closed"
sed "s|/etc/zoro-exit.requested|$T/requested|g" "$T/original" >"$T/etc/init.d/zoro-xray"
PATH="$T/bin:/usr/bin:/bin" \
	/bin/sh -c '. "$1"; start_service' sh "$T/etc/init.d/zoro-xray" \
	>"$T/log/wrong-link-runtime" 2>&1
if [ -e "$T/registered" ] && [ -e "$T/closed" ]; then
	ok "runtime registration is independent of the boot symlink"
else
	bad "runtime registration depends on the boot symlink"
fi

# Exercise rc.common's real reload wrapper: it opens the procd builder before
# calling reload_service, so a direct function call is not an equivalent test.
printf '%s\n' on >"$T/requested"
rm -f "$T/registered" "$T/closed"
sed "s|/etc/zoro-exit.requested|$T/requested|g; s|/var/lock/zoro-exit.lock|$T/reload.lock|g" "$T/original" >"$T/etc/init.d/zoro-xray"
: >"$T/reload.lock"
# The stubs must resolve here too, otherwise this case passes whether or not the
# hook suppresses publication: nothing would be registered either way.
flock "$T/reload.lock" -c "PATH='$T/bin:/usr/bin:/bin' RELOAD_LOCK='$T/reload.lock' /bin/sh -c '. \"\$1\"; start() { start_service \"\$@\"; }; reload_service' sh '$T/etc/init.d/zoro-xray'" >"$T/log/reload-busy" 2>&1
rc=$?
if [ "$rc" -eq 0 ] && [ ! -e "$T/registered" ] && [ ! -e "$T/closed" ]; then
	ok "reload refuses publication when the off transition owns the policy lock"
else
	bad "reload did not preserve the existing instance while off held the lock"
	cat "$T/log/reload-busy"
	cat "$T/calls"
fi
: >"$T/calls"
rm -f "$T/registered" "$T/closed"
PATH="$T/bin:/usr/bin:/bin" RELOAD_LOCK="$T/reload.lock" /bin/sh -c '. "$1"; start() { start_service "$@"; }; reload_service' sh "$T/etc/init.d/zoro-xray" >"$T/log/reload" 2>&1
rc=$?
if [ "$rc" -eq 0 ] && [ -e "$T/registered" ] && [ -e "$T/closed" ] &&
	[ "$(awk '$1 == "procd_open_instance" { n++ } END { print n+0 }' "$T/calls")" -eq 1 ] &&
	[ "$(awk '$1 == "procd_close_instance" { n++ } END { print n+0 }' "$T/calls")" -eq 1 ] &&
	[ "$(awk '$1 == "procd_set_param" { n++ } END { print n+0 }' "$T/calls")" -eq 4 ]; then
	ok "reload publishes exactly one complete procd instance when admitted"
else
	bad "reload did not publish one complete procd instance"
	cat "$T/log/reload"
	cat "$T/calls"
fi
reload_readiness=$(awk '$1 ~ /^(logger|ifstatus|jsonfilter|sleep)$/ { n++ } END { print n+0 }' "$T/calls")
if [ "$reload_readiness" -eq 0 ]; then
	ok "reload does not query or wait for WAN readiness"
else
	bad "reload queried or waited for WAN readiness ($reload_readiness calls)"
	cat "$T/calls"
fi
if grep -q 'command /usr/local/bin/xray run -config /etc/zoro-n100-primary.json' "$T/calls"; then
	ok "real startup registers the unchanged Xray command"
else
	bad "Xray command changed or was not registered"
fi

# The installed test set must include every companion that exercises this change.
for companion in tests/test_zoro_procd_payload.sh tests/test_zoro_reinstall_procd_boot_link.sh tests/test_install_zoro_boot_registration.sh; do
	if [ -f "$companion" ]; then
		ok "companion test exists: $companion"
	else
		bad "companion test missing: $companion"
	fi
done

if ! grep -q '^service_started()' "$SUT" &&
	grep -q '^service_triggers()' "$SUT" &&
	! sed -n '/^service_triggers()/,/^}/p' "$SUT" | grep -q 'procd_open_instance'; then
	ok "service registration is bounded to start_service and absent from triggers"
else
	bad "service registration can recurse or leak into trigger publication"
fi

# The trigger hook is the wrong JSON context for an instance. It must only
# register an interface event; WAN readiness is irrelevant to registration.
: >"$T/calls"
printf '%s\n' on >"$T/requested"
sed "s|/etc/zoro-exit.requested|$T/requested|g" "$T/original" >"$T/etc/init.d/zoro-xray"
PATH="$T/bin:/usr/bin:/bin" \
	/bin/sh -c '. "$1"; service_triggers' sh "$T/etc/init.d/zoro-xray" \
	>"$T/log/trigger-only" 2>&1
if grep -q '^procd_add_interface_trigger' "$T/calls" &&
	! grep -q '^procd_open_instance' "$T/calls"; then
	ok "the trigger hook never writes an instance into the triggers array"
else
	bad "the trigger hook creates an invalid instance"
fi

# Prove the admission guard has teeth at its real fix site. Removing the guard
# must make an explicit off request publish an instance; the unmutated case above
# must keep off stopped.
cp "$T/etc/init.d/zoro-xray" "$T/original"
if ! grep -qE '^[[:space:]]*_requested_on \|\| return 0$' "$T/original"; then
	bad "requested-state admission guard is missing before injection"
else
	sed '/_requested_on || return 0$/d' "$T/original" >"$T/etc/init.d/zoro-xray"
	if grep -qE '^[[:space:]]*_requested_on \|\| return 0$' "$T/etc/init.d/zoro-xray"; then
		bad "admission-guard injection did not change the real function"
	else
		: >"$T/calls"
		rm -f "$T/registered" "$T/closed"
		rm -f "$T/etc/rc.d/S96zoro-xray"
		printf '%s\n' off >"$T/requested"
		sed '/_requested_on || return 0$/d' "$T/original" |
			sed "s|/etc/zoro-exit.requested|$T/requested|g" >"$T/etc/init.d/zoro-xray"
		PATH="$T/bin:/usr/bin:/bin" \
			/bin/sh -c '. "$1"; start_service' sh "$T/etc/init.d/zoro-xray" \
			>"$T/log/injected-off" 2>&1
		if [ -e "$T/registered" ]; then
			ok "withdrawn admission guard exposes the off-state regression"
		else
			bad "withdrawn admission guard did not expose off-state registration"
		fi
	fi
fi
cp "$T/original" "$T/etc/init.d/zoro-xray"

printf 'RESULT: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] && [ "$pass" -eq 38 ]
