#!/bin/sh
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
FAKE_ROOT=$TMP/router
export FAKE_ROOT
mkdir -p "$FAKE_ROOT/etc/init.d" "$FAKE_ROOT/etc/rc.d"
ln -sf ../init.d/zoro-xray "$FAKE_ROOT/etc/rc.d/S95zoro-xray"

# Extract the production shell argument and redirect only its filesystem paths.
sed -n '/^enrol "enable Zoro at boot" /{n;s/^[[:space:]]*//;s/^\x27//;s/\x27$//;p;}' \
	"$ROOT/scripts/surflare_reinstall_router.sh" |
	sed -e "s#/etc/init.d/zoro-xray#$FAKE_ROOT/etc/init.d/zoro-xray#g" \
		-e "s#/etc/rc.d/S95zoro-xray#$FAKE_ROOT/etc/rc.d/S95zoro-xray#g" \
		-e "s#/etc/rc.d/S96zoro-xray#$FAKE_ROOT/etc/rc.d/S96zoro-xray#g" >"$TMP/enrol-command.sh"

# Assert the extractor found a command before executing it.
[ -s "$TMP/enrol-command.sh" ] || {
	echo 'FAIL: could not extract Zoro enrollment command' >&2
	exit 1
}

# Model rc.common's false-success case: enable returns zero without S96.
cat >"$FAKE_ROOT/etc/init.d/zoro-xray" <<'INIT'
#!/bin/sh
set -eu
ln -sf ../init.d/zoro-xray "$FAKE_ROOT/etc/rc.d/K10zoro-xray"
exit 0
INIT
chmod +x "$FAKE_ROOT/etc/init.d/zoro-xray"

sh "$TMP/enrol-command.sh"
[ -L "$FAKE_ROOT/etc/rc.d/S96zoro-xray" ] || {
	echo 'FAIL: reinstall did not create S96zoro-xray' >&2
	exit 1
}
[ -L "$FAKE_ROOT/etc/rc.d/K10zoro-xray" ] || {
	echo 'FAIL: fake rc.common K link missing' >&2
	exit 1
}
[ ! -e "$FAKE_ROOT/etc/rc.d/S95zoro-xray" ] || {
	echo 'FAIL: stale S95 link remains' >&2
	exit 1
}
# Run the same enrollment a second time and check idempotence.
sh "$TMP/enrol-command.sh"
[ -L "$FAKE_ROOT/etc/rc.d/S96zoro-xray" ]
[ "$(readlink "$FAKE_ROOT/etc/rc.d/S96zoro-xray")" = ../init.d/zoro-xray ]
# Add a wrong-target link regression for both installers. The fallback must
# repair it even when the target is dangling; -L alone is not enough.
ln -sf ../init.d/some-other-service "$FAKE_ROOT/etc/rc.d/S96zoro-xray"
sh "$TMP/enrol-command.sh"
case "$(readlink "$FAKE_ROOT/etc/rc.d/S96zoro-xray")" in
../init.d/zoro-xray | "$FAKE_ROOT/etc/init.d/zoro-xray") ;;
*)
	echo 'FAIL: wrong-target S96 link was accepted' >&2
	exit 1
	;;
esac

echo 'PASS: reinstall repairs missing and wrong-target S96 link after false-success enable'
