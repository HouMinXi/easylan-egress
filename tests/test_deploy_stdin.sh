#!/usr/bin/env bash
# Regression for stdin draining across bundle deploy: scp/ssh without </dev/null
# or -n inherit the caller's stdin, so a piped 'y\n' answer is drained before the
# restart prompt and set -euo pipefail kills the deploy script, while genuine EOF
# must abort cleanly before mutating any live target.
# Runs scripts/surflare_deploy.sh in bundle mode against a local REMOTE_ROOT
# and real staging/swap/verify flow with ssh/scp stubs enforcing stdin drain
# semantics. Two inline teeth checks strip </dev/null from $SCP_CMD and -n from
# $SSH_CMD in copies to prove both guards are active.
# shellcheck disable=SC2015  # ok/bad idiom
set -u
cd "$(dirname "$0")/.." || exit 1
DEPLOY="scripts/surflare_deploy.sh"
fail=0

pass=0
ok() {
	pass=$((pass + 1))
	echo "PASS: $1"
}
bad() {
	echo "FAIL: $1"
	fail=1
}

STUB="$(mktemp -d)"
RROOT="$(mktemp -d)"
REPO_COPY="$(mktemp -d)"
LOG="$(mktemp)"
OUT="$(mktemp)"
stop_fixture() {
	local pid
	if [ -f "$RROOT/run/surflare_watchdog.pid" ]; then
		pid="$(cat "$RROOT/run/surflare_watchdog.pid" 2>/dev/null || true)"
		[ -n "$pid" ] && kill "$pid" 2>/dev/null || true
	fi
}
cleanup() {
	stop_fixture
	rm -rf "$STUB" "$RROOT" "$REPO_COPY" "$LOG" "$OUT"
}
trap cleanup EXIT
export LOG RROOT

# Copy minimal bundle repo using real installed-files.list + real scripts/zoro-exit/etc,
# replacing init.d/surflare-watchdog with a clean POSIX daemon stub for local REMOTE_ROOT.
mkdir -p "$REPO_COPY/scripts" "$REPO_COPY/router/services/procd" "$REPO_COPY/router/rule" \
	"$REPO_COPY/router/lib"
cp scripts/installed-files.list "$REPO_COPY/scripts/installed-files.list"
# The audit refuses to judge retention without the Zoro inventory, so a staged
# repo has to carry the second input the real tree carries.
cp scripts/zoro-keep-paths.list "$REPO_COPY/scripts/zoro-keep-paths.list"
cp router/lib/dns_transition.py "$REPO_COPY/router/lib/dns_transition.py"
cp router/lib/smartdns_exit.py "$REPO_COPY/router/lib/smartdns_exit.py"
cp router/zoro-exit "$REPO_COPY/router/zoro-exit"
cp router/services/procd/surflare-bootlock "$REPO_COPY/router/services/procd/surflare-bootlock"
cp router/services/procd/zoro-xray "$REPO_COPY/router/services/procd/zoro-xray"
cp router/rule/hotplug-nftables-20-surflare-lan-tproxy "$REPO_COPY/router/rule/hotplug-nftables-20-surflare-lan-tproxy"
cp router/rule/surflare-lan-tproxy.nft "$REPO_COPY/router/rule/surflare-lan-tproxy.nft"
printf '#!/usr/bin/env bash\nNODE="x"\nTRANSIT="y"\n' >"$REPO_COPY/surflare_watchdog.sh"
cat >"$REPO_COPY/router/services/procd/surflare-watchdog" <<'EOF'
#!/bin/sh
R="${REMOTE_ROOT:-}"
case "${1:-}" in
restart | start)
	if [ -f "${R}/run/surflare_watchdog.pid" ]; then
		_old=$(cat "${R}/run/surflare_watchdog.pid" 2>/dev/null || true)
		[ -n "$_old" ] && kill "$_old" 2>/dev/null || true
	fi
	mkdir -p "${R}/run"
	sleep 60 </dev/null >/dev/null 2>&1 &
	printf '%s\n' "$!" >"${R}/run/surflare_watchdog.pid"
	[ -n "${LOG:-}" ] && echo "RESTART" >>"$LOG"
	;;
esac
exit 0
EOF
chmod 755 "$REPO_COPY/surflare_watchdog.sh" "$REPO_COPY/router/services/procd/surflare-watchdog"

seed_remote() {
	stop_fixture
	rm -rf "${RROOT:?}/usr" "${RROOT:?}/etc" "${RROOT:?}/run" "${RROOT:?}/tmp"
	mkdir -p "$RROOT/usr/local/sbin" "$RROOT/usr/bin" "$RROOT/etc/init.d" \
		"$RROOT/etc/hotplug.d/nftables" "$RROOT/etc/surflare" "$RROOT/run" "$RROOT/tmp"
	printf '/usr/\n/etc/\n' >"$RROOT/etc/sysupgrade.conf"
	chmod 1777 "$RROOT/tmp"
	printf '#!/usr/bin/env bash\nNODE="x"\nTRANSIT="y"\necho v0\n' >"$RROOT/usr/local/sbin/surflare_watchdog.sh"
	printf '#!/bin/sh\necho old-zoro\n' >"$RROOT/usr/bin/zoro-exit"
	cp "$REPO_COPY/router/services/procd/surflare-watchdog" "$RROOT/etc/init.d/surflare-watchdog"
	cp router/services/procd/surflare-bootlock "$RROOT/etc/init.d/surflare-bootlock"
	cp router/rule/hotplug-nftables-20-surflare-lan-tproxy "$RROOT/etc/hotplug.d/nftables/20-surflare-lan-tproxy"
	cp router/rule/surflare-lan-tproxy.nft "$RROOT/etc/surflare-lan-tproxy.nft"
	chmod 755 "$RROOT/usr/local/sbin/surflare_watchdog.sh" "$RROOT/usr/bin/zoro-exit" "$RROOT/etc/init.d/surflare-watchdog"
}

cat >"$STUB/scp" <<'EOF'
#!/usr/bin/env bash
cat >/dev/null 2>&1 || true
echo "SCP $*" >>"$LOG"
src="$1"
dst="${2#*:}"
# Inspect the actual destination before either upload creates a file.
parent=$(dirname "$dst")
printf 'UPLOAD %s %s %s\n' "$(basename "$src")" "$(stat -c %a "$parent" 2>/dev/null || echo absent)" "$parent" >>"$LOG"
if [[ "${FAIL_UPLOAD:-}" == "${src##*/}" ]]; then
	echo "fixture: transfer failed" >&2
	exit 1
fi
cp "$src" "$dst" || exit 1
if [[ ${src##*/} == bundle.tar.gz && ${CHANGE_STAGE:-} == public ]]; then
	chmod 755 "$parent"
fi
EOF

cat >"$STUB/ssh" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "-n" ]; then shift; else cat >/dev/null 2>&1 || true; fi
host="$1"
shift
echo "SSH $host $*" >>"$LOG"
if [[ $1 == *"mktemp -d "* && -n ${BAD_STAGE:-} ]]; then
	prefix=$RROOT/tmp/surflare-stage-
	case $BAD_STAGE in
	child) echo "${prefix}ABC123/other" ;;
	prefix) echo "$RROOT/tmp/other-ABC123" ;;
	short) echo "${prefix}abc" ;;
	multiline) printf '%s\n' noise "${prefix}ABC123" ;;
	failed) echo "${prefix}ABC123"; echo END_ALLOCATION >>"$LOG"; exit 1 ;;
	esac
	echo END_ALLOCATION >>"$LOG"
	exit 0
fi
PATH="$STUB:$PATH" exec /bin/sh -c "$1"
EOF
# Record the real allocator and the directory mode at remote extraction.
cat >"$STUB/mktemp" <<'EOF'
#!/usr/bin/env bash
path=$("$REAL_MKTEMP" "$@") || exit 1
printf 'ALLOC %s %s %s\n' "$1" "$2" "$path" >>"$LOG"
printf '%s\n' "$path"
EOF
cat >"$STUB/tar" <<'EOF'
#!/usr/bin/env bash
if [[ $1 == -xzf ]]; then
	parent=$(dirname "$2")
	printf 'UNPACK %s %s\n' "$(stat -c %a "$parent")" "$parent" >>"$LOG"
fi
exec "$REAL_TAR" "$@"
EOF
REAL_TAR=$(command -v tar)
REAL_MKTEMP=$(command -v mktemp)
export REAL_TAR REAL_MKTEMP STUB
chmod 755 "$STUB/scp" "$STUB/ssh" "$STUB/tar" "$STUB/mktemp"
export SSH_CMD="$STUB/ssh"
export SCP_CMD="$STUB/scp"
export REMOTE_ROOT="$RROOT"
# The fake router's keep list is read by the real audit over the fake SSH.
export KEEP_CMD="cat '$RROOT/etc/sysupgrade.conf'"

# Case 1: piped 'y' survives scp and ssh probes and drives bundle install + restart.
seed_remote
: >"$LOG"
printf 'y\n' | DEPLOY_WAIT=1 DEPLOY_CONFIRM_TIMEOUT=10 DEPLOY_REPO="$REPO_COPY" \
	bash "$DEPLOY" >"$OUT" 2>&1
rc=$?
if [ "$rc" -eq 0 ] && grep -q '^RESTART$' "$LOG" && grep -q 'Deploy OK' "$OUT"; then
	ok "piped answer reaches restart prompt in bundle mode (rc=$rc)"
else
	bad "piped answer lost in bundle mode: rc=$rc restart=$(grep -c '^RESTART$' "$LOG") out=[$(tail -3 "$OUT")]"
fi

# Both transfers must see the same, already-private child of the shared tmp.
archive_parent=$(awk '$1 == "UPLOAD" && $2 == "bundle.tar.gz" && $3 == "700" {print $4}' "$LOG")
script_parent=$(awk '$1 == "UPLOAD" && $2 == "remote-install.sh" && $3 == "700" {print $4}' "$LOG")
if [[ "$archive_parent" == "$RROOT/tmp/"* && "$archive_parent" == "$script_parent" ]] &&
	grep -Fxq "ALLOC -d $RROOT/tmp/surflare-stage-XXXXXX $archive_parent" "$LOG" &&
	grep -Fxq "UNPACK 700 $archive_parent" "$LOG" && [ ! -e "$archive_parent" ]; then
	ok "both uploads and unpack used the same private mktemp directory"
else
	bad "uploads did not stay in a private directory through unpack and commit"
fi

seed_remote
: >"$LOG"
CHANGE_STAGE=public bash "$DEPLOY" --repo "$REPO_COPY" --no-restart >"$OUT" 2>&1
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'unsafe upload directory' "$OUT" &&
	! grep -q '^UNPACK ' "$LOG" && [ ! -e "$RROOT/etc/surflare/current" ]; then
	ok "a directory that has lost privacy is rejected before extraction"
else
	bad "a public staging directory reached extraction or failed for another reason (rc=$rc)"
fi

# Reject the allocation reply before any subsequent remote operation.
for shape in child prefix short multiline failed; do
	seed_remote
	: >"$LOG"
	BAD_STAGE="$shape" bash "$DEPLOY" --repo "$REPO_COPY" --no-restart >"$OUT" 2>&1
	rc=$?
	reason='unexpected reply'
	[ "$shape" != failed ] || reason='could not create'
	if [ "$rc" -eq 1 ] && grep -q "$reason" "$OUT" &&
		[ "$(tail -1 "$LOG")" = END_ALLOCATION ] && ! grep -q '^SCP ' "$LOG"; then
		ok "invalid staging reply ($shape) rejected before copy or cleanup"
	else
		bad "invalid staging reply ($shape) was not rejected safely (rc=$rc)"
	fi
done

# Neither failed upload should leave a script or archive on the router.
for upload in bundle.tar.gz remote-install.sh; do
	seed_remote
	: >"$LOG"
	expected=1
	[ "$upload" != remote-install.sh ] || expected=4
	FAIL_UPLOAD="$upload" bash "$DEPLOY" --repo "$REPO_COPY" --no-restart >"$OUT" 2>&1
	rc=$?
	if [ "$rc" -eq "$expected" ] && grep -q 'fixture: transfer failed' "$OUT" &&
		! compgen -G "$RROOT/tmp/surflare-stage-*" >/dev/null &&
		! compgen -G "$RROOT/etc/surflare/rollback-*" >/dev/null &&
		! grep -Eq '^(INSTALL_STATUS=|UPGRADE_RETENTION=|Deploy OK)' "$OUT" &&
		[ ! -e "$RROOT/etc/surflare/current" ] && [ ! -e "$RROOT/run/surflare_deploy.pending" ]; then
		ok "failed $upload upload leaves no staged payload (rc=$rc)"
	else
		bad "failed $upload upload: rc=$rc, expected $expected and clean staging"
	fi
done

# A confirmed install stays committed even if the read-only audit fails.
for install in restart no-restart; do
	for scenario in covered missing empty interrupted; do
		seed_remote
		keep=
		case "$scenario" in
		covered)
			retention=PASS
			expected=0
			;;
		missing)
			retention=MISSING
			expected=5
			printf '/etc/\n' >"$RROOT/etc/sysupgrade.conf"
			;;
		empty | interrupted)
			retention=UNKNOWN
			expected=6
			if [ "$scenario" = empty ]; then
				: >"$RROOT/etc/sysupgrade.conf"
			else
				keep="$KEEP_CMD; exit 255"
			fi
			;;
		esac
		args=()
		[ "$install" != no-restart ] || args=(--no-restart)
		: >"$LOG"
		printf 'y\n' | KEEP_CMD="$keep" DEPLOY_WAIT=1 DEPLOY_CONFIRM_TIMEOUT=10 \
			DEPLOY_REPO="$REPO_COPY" bash "$DEPLOY" "${args[@]}" >"$OUT" 2>&1
		rc=$?
		commit=("$RROOT"/etc/surflare/rollback-*/COMMITTED)
		success=0
		[ "$expected" -ne 0 ] || success=1
		if [ "$rc" -eq "$expected" ] && [ -f "${commit[0]}" ] &&
			[ ! -e "${commit[0]%/COMMITTED}/ROLLED_BACK" ] &&
			[ ! -e "$RROOT/run/surflare_deploy.pending" ] &&
			grep -qx 'INSTALL_STATUS=COMMITTED' "$OUT" &&
			[ "$(grep '^UPGRADE_RETENTION=' "$OUT")" = "UPGRADE_RETENTION=$retention" ] &&
			{ [ "$expected" -ne 6 ] || ! grep -q '^RESULT:' "$OUT"; } &&
			[ "$(grep -c 'Deploy OK' "$OUT")" -eq "$success" ]; then
			ok "$install/$scenario: committed, retention $retention, exit $rc"
		else
			bad "$install/$scenario: expected committed/$retention/$expected, got $rc: $(tail -2 "$OUT")"
		fi
	done
done

# The bundle source may have a different manifest from the deploy tool.
seed_remote
printf 'extra:/opt/extra:644\n' >>"$REPO_COPY/scripts/installed-files.list"
bash "$DEPLOY" --repo "$REPO_COPY" --no-restart >"$OUT" 2>&1
rc=$?
if [ "$rc" -eq 5 ] && grep -qx 'UPGRADE_RETENTION=MISSING' "$OUT" &&
	grep -Eq '^/opt/extra +WOULD-BE-LOST$' "$OUT"; then
	ok "retention uses the full manifest from --repo"
else
	bad "retention missed the alternate manifest: rc=$rc: $(tail -2 "$OUT")"
fi
cp scripts/installed-files.list "$REPO_COPY/scripts/installed-files.list"

no_audit() {
	! grep -Eq '^(INSTALL_STATUS=|UPGRADE_RETENTION=|Deploy OK)' "$OUT" &&
		! grep -Fq "$KEEP_CMD" "$LOG"
}
: >"$LOG"
bash "$DEPLOY" --rollback --no-restart >"$OUT" 2>&1
rc=$?
if [ "$rc" -eq 0 ] && grep -q '^ROLLBACK VERIFIED:' "$OUT" && no_audit; then
	ok "explicit rollback bypasses the retention audit"
else
	bad "explicit rollback handling: rc=$rc: $(tail -2 "$OUT")"
fi

# Exercise the post-commit caller as a sourced function. Both checks must
# use the selected manifest and the same executable, including spaces.
mkdir -p "$STUB/tree/scripts"
printf 'data:/etc/fixture:644\n' >"$STUB/tree/scripts/installed-files.list"
cp scripts/zoro-keep-paths.list "$STUB/tree/scripts/zoro-keep-paths.list"
printf 'contents\n' >"$STUB/tree/data"
cat >"$STUB/ssh wrapper" <<'EOF'
#!/usr/bin/env bash
[ "$1" = -n ] && [ "$2" = fixture ] || exit 2
case $3 in
md5sum*)
	printf 'DRIFT_TARGET %s\n' "$3" >>"$LOG"
	printf '%s  /etc/fixture\n' "$(md5sum "$STUB/tree/data" | cut -d' ' -f1)"
	;;
*) {
	printf '/etc/fixture\n'
	sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' "$STUB/tree/scripts/zoro-keep-paths.list"
} ;;
esac
EOF
chmod +x "$STUB/ssh wrapper"
for wrapper in "$STUB/ssh wrapper" "./ssh wrapper"; do
	: >"$LOG"
	(
		# shellcheck source=../scripts/surflare_deploy.sh
		source "$PWD/$DEPLOY"
		cd "$STUB" || exit 1
		REMOTE_ROOT='' N100=fixture SSH_CMD="$wrapper" DEPLOY_REPO=tree _run_post_deploy_audits
	) >"$OUT" 2>&1
	rc=$?
	if [ "$rc" -eq 0 ] && grep -Eq '^DRIFT_TARGET md5sum +/etc/fixture$' "$LOG" &&
		grep -qx 'UPGRADE_RETENTION=PASS' "$OUT" && ! grep -q '^WARN:' "$OUT"; then
		ok "drift and retention use the selected tree and SSH executable: $wrapper"
	else
		bad "post-install tools disagree for $wrapper: rc=$rc: $(tail -4 "$OUT")"
	fi
done

# Running a copied deploy tool without its sibling must diagnose the local
# problem rather than imply that the router is unreachable or not installed.
seed_remote
cp "$DEPLOY" "$STUB/deploy-alone.sh"
bash "$STUB/deploy-alone.sh" --repo "$REPO_COPY" --no-restart >"$OUT" 2>&1
rc=$?
if [ "$rc" -eq 6 ] && grep -qx 'INSTALL_STATUS=COMMITTED' "$OUT" &&
	grep -qx 'UPGRADE_RETENTION=UNKNOWN' "$OUT" && ! grep -q 'Deploy OK' "$OUT" &&
	grep -Fq 'surflare_upgrade_audit.sh is missing or not executable' "$OUT"; then
	ok "missing local audit tool is identified after commit"
else
	bad "missing local audit tool not diagnosed: rc=$rc: $(tail -2 "$OUT")"
fi

# Force a true ID collision by reusing both the clock and the local work
# directory name. Never give the new attempt ownership of the old snapshot.
seed_remote
mkdir "$STUB/clock"
printf '#!/bin/sh\necho 20260201T120000Z\n' >"$STUB/clock/date"
cat >"$STUB/clock/mktemp" <<'EOF'
#!/bin/sh
if [ "$#" -eq 1 ] && [ "$1" = -d ] && [ ! -e "$STUB/clock/work" ]; then
	mkdir -m 700 "$STUB/clock/work" || exit 1
	printf '%s\n' "$STUB/clock/work"
else
	exec "$REAL_MKTEMP" "$@"
fi
EOF
chmod +x "$STUB/clock/date" "$STUB/clock/mktemp"
fixed_time_install() {
	PATH="$STUB/clock:$PATH" bash "$DEPLOY" --repo "$REPO_COPY" --no-restart >"$OUT" 2>&1
}
cp "$RROOT/usr/bin/zoro-exit" "$STUB/original-zoro"
fixed_time_install
first=$?
saved=("$RROOT"/etc/surflare/rollback-*/BACKUP_MANIFEST.tsv)
before=$(sha256sum "${saved[0]}")
fixed_time_install
rc=$?
backup=${saved[0]%/*}
if [ "$first" -eq 0 ] && [ "$rc" -eq 1 ] && [ -f "$backup/COMMITTED" ] &&
	[ -n "$before" ] && [ "$(sha256sum "${saved[0]}")" = "$before" ] &&
	grep -q 'remote staging or checksum verification failed' "$OUT" &&
	! compgen -G "$RROOT/tmp/surflare-stage-*" >/dev/null &&
	cmp -s "$RROOT/usr/bin/zoro-exit" "$REPO_COPY/router/zoro-exit" &&
	bash "$DEPLOY" --rollback --no-restart >"$OUT" 2>&1 &&
	[ -f "$backup/ROLLED_BACK" ] && [ ! -e "$backup/STAGED_ONLY" ] &&
	cmp -s "$RROOT/usr/bin/zoro-exit" "$STUB/original-zoro"; then
	ok "a release ID collision leaves the committed backup usable for rollback"
else
	bad "collision with a committed release: rc=$first/$rc: $(tail -2 "$OUT")"
fi

# Case 2: genuine EOF aborts cleanly before mutating any live file and cleans stage.
seed_remote
v0_sum=$(sha256sum "$RROOT/usr/local/sbin/surflare_watchdog.sh" | cut -d' ' -f1)
: >"$LOG"
DEPLOY_WAIT=1 DEPLOY_CONFIRM_TIMEOUT=10 DEPLOY_REPO="$REPO_COPY" \
	bash "$DEPLOY" </dev/null >"$OUT" 2>&1
rc=$?
after_sum=$(sha256sum "$RROOT/usr/local/sbin/surflare_watchdog.sh" | cut -d' ' -f1)
if [ "$rc" -eq 0 ] && grep -q 'Aborted by user' "$OUT" && no_audit &&
	! compgen -G "$RROOT/tmp/surflare-stage-*" >/dev/null &&
	! compgen -G "$RROOT/etc/surflare/rollback-*" >/dev/null &&
	! grep -q '^RESTART$' "$LOG" && [ "$v0_sum" = "$after_sum" ]; then
	ok "EOF degrades to clean pre-swap abort leaving live target untouched (rc=$rc)"
else
	bad "EOF abort broken: rc=$rc aborted=$(grep -c 'Aborted by user' "$OUT") restart=$(grep -c '^RESTART$' "$LOG")"
fi

# Teeth 1: strip </dev/null from $SCP_CMD line in a COPY -> Case 1 loses answer.
NEUT="$(mktemp --suffix=.sh)"
if python3 - "$DEPLOY" "$NEUT" <<'PYEOF'; then
import sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8").read()
needle = '"${N100}:${_remote_stage_tgz}" </dev/null'
assert needle in text, "scp stdin redirect not found; injection target drifted"
open(dst, "w", encoding="utf-8").write(text.replace(needle, '"${N100}:${_remote_stage_tgz}"', 1))
PYEOF
	:
else
	bad "scp injection copy generation failed"
fi
if [ ! -s "$NEUT" ]; then
	bad "scp injection copy empty or missing"
else
	seed_remote
	: >"$LOG"
	printf 'y\n' | DEPLOY_WAIT=1 DEPLOY_CONFIRM_TIMEOUT=10 DEPLOY_REPO="$REPO_COPY" \
		bash "$NEUT" >"$OUT" 2>&1 || true
	if grep -q '^RESTART$' "$LOG"; then
		bad "neutered scp redirect still preserves stdin; injection ineffective"
	elif grep -q 'Aborted by user' "$OUT"; then
		ok "injection (scp redirect neutered) drains piped answer before prompt -- teeth proven"
	else
		bad "scp injection failed unexpectedly without hitting EOF prompt: $(tail -2 "$OUT")"
	fi
fi
rm -f "$NEUT"

# Teeth 2: strip -n from cfg-probe $SSH_CMD in a COPY -> Case 1 loses answer earlier.
NEUT="$(mktemp --suffix=.sh)"
if python3 - "$DEPLOY" "$NEUT" <<'PYEOF'; then
import sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8").read()
needle = '"$SSH_CMD" -n "$N100" "{ grep -m1'
assert needle in text, "cfg ssh -n not found; injection target drifted"
open(dst, "w", encoding="utf-8").write(text.replace(needle, '"$SSH_CMD" "$N100" "{ grep -m1', 1))
PYEOF
	:
else
	bad "ssh -n injection copy generation failed"
fi
if [ ! -s "$NEUT" ]; then
	bad "ssh -n injection copy empty or missing"
else
	seed_remote
	: >"$LOG"
	printf 'y\n' | DEPLOY_WAIT=1 DEPLOY_CONFIRM_TIMEOUT=10 DEPLOY_REPO="$REPO_COPY" \
		bash "$NEUT" >"$OUT" 2>&1 || true
	if grep -q '^RESTART$' "$LOG"; then
		bad "cfg ssh without -n still preserves stdin; injection ineffective"
	elif grep -q 'Aborted by user' "$OUT"; then
		ok "injection (cfg ssh -n stripped) drains piped answer before prompt -- teeth proven"
	else
		bad "ssh -n injection failed unexpectedly without hitting EOF prompt: $(tail -2 "$OUT")"
	fi
fi
rm -f "$NEUT"

bash -n "$DEPLOY" && ok "bash -n deploy" || bad "bash -n deploy"

# A retired case used to be invisible here: only failures moved the exit code.
[ "$pass" -eq 28 ] || {
	echo "PASS count $pass != 28" >&2
	fail=1
}
exit "$fail"
