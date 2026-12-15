#!/bin/bash
# A hung test used to cost the whole run: results and logs were temporary files
# deleted by cleanup(), and nothing was printed until every test had finished.
# Measured on master 2026-12-15, the suite returned 124 with a zero-byte log.
#
# This checks the replacement contract on a small fixture repository:
#   * each test is reported as it finishes, not only in a final summary
#   * results and logs survive the run, including an outer timeout
#   * a timeout kills the hung test's children, not just its wrapper
# and then runs the hang case against the pre-fix runner to show the checks
# really can fail.
set -u
cd "$(dirname "$0")/.." || exit 1
pass=0
fail=0
ok() {
	echo "PASS: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fixture() {
	# $1 = directory, $2 = runner source, $3 = "hang" to add a hanging test
	dir=$1
	mkdir -p "$dir/tests" "$dir/scripts"
	cp "$2" "$dir/scripts/run-tests.sh"
	printf '#!/bin/sh\necho fine\nexit 0\n' >"$dir/tests/test_a.sh"
	printf '#!/bin/sh\necho "SKIP: needs root"\nexit 2\n' >"$dir/tests/test_b.sh"
	printf '#!/bin/sh\necho boom\nexit 1\n' >"$dir/tests/test_c.sh"
	if [ "${3:-}" = "hang" ]; then
		rm "$dir/tests/test_b.sh" "$dir/tests/test_c.sh"
		# shellcheck disable=SC2016  # the generated script must expand $! itself
		printf '#!/bin/sh\nsleep 300 &\necho $! >"$HANG_PID_FILE"\nsleep 300\n' \
			>"$dir/tests/test_d_hang.sh"
	fi
	git init -q "$dir"
	(
		cd "$dir" || exit 1
		git config user.email fixture@example.com
		git config user.name fixture
		git add -A
		git commit -qm init
	)
}

# --- normal run: reporting is incremental and the evidence survives ----------
dir="$TMP/normal"
fixture "$dir" "$PWD/scripts/run-tests.sh"
ev="$TMP/ev-normal"
RUN_TESTS_EVIDENCE="$ev" sh "$dir/scripts/run-tests.sh" >"$TMP/normal.out" 2>&1
rc=$?
if [ "$rc" -eq 1 ]; then
	ok "one failing test makes the run fail (rc=1)"
else
	bad "expected rc=1, got $rc"
fi
if grep -q 'RESULT: hard_fails=1 skipped=1 broken=0' "$TMP/normal.out"; then
	ok "summary counts the pass, the skip and the failure"
else
	bad "summary wrong: $(grep RESULT "$TMP/normal.out")"
fi

a_line=$(grep -n 'test_a.sh' "$TMP/normal.out" | head -1 | cut -d: -f1)
r_line=$(grep -n '^RESULT:' "$TMP/normal.out" | cut -d: -f1)
if [ -n "$a_line" ] && [ -n "$r_line" ] && [ "$a_line" -lt "$r_line" ]; then
	ok "a finished test is reported before the final summary"
else
	bad "no per-test line before the summary"
fi

rows=$(wc -l <"$ev/results.tsv")
if [ "$rows" -eq 3 ]; then
	ok "results.tsv has one row per test"
else
	bad "expected 3 result rows, got $rows"
fi
if grep -q boom "$ev/logs/test_c.sh.log"; then
	ok "the failing test's log is kept"
else
	bad "failing test log missing"
fi

# --- outer timeout: partial evidence and no surviving child -----------------
dir="$TMP/hang"
fixture "$dir" "$PWD/scripts/run-tests.sh" hang
ev="$TMP/ev-hang"
HANG_PID_FILE="$TMP/hang.pid" RUN_TESTS_EVIDENCE="$ev" \
	timeout -k 2 8 sh "$dir/scripts/run-tests.sh" >"$TMP/hang.out" 2>&1
rc=$?
if [ "$rc" -eq 124 ] || [ "$rc" -eq 130 ]; then
	ok "the outer timeout ends the run (rc=$rc)"
else
	bad "hang run rc=$rc"
fi

if [ -f "$ev/results.tsv" ] && grep -q '^test_a.sh 0$' "$ev/results.tsv"; then
	ok "the test that finished before the hang is still recorded"
else
	bad "partial results were lost on timeout"
fi
if [ -f "$ev/logs/test_d_hang.sh.log" ]; then
	ok "the hung test's log is kept"
else
	bad "hung test log missing"
fi
sleep 1
if [ -f "$TMP/hang.pid" ]; then
	child=$(cat "$TMP/hang.pid")
	if [ -d "/proc/$child" ]; then
		bad "the hung test's child is still alive as pid $child"
		kill "$child" 2>/dev/null
	else
		ok "the hung test's child was killed with it"
	fi
else
	bad "the hang fixture never wrote its child pid"
fi

# --- control: the pre-fix runner really does lose that evidence -------------
# The pre-fix runner is frozen as a fixture. Reading it from origin/master
# instead would break as soon as the fix merged, and on any clone without that
# remote. Never "refresh" the fixture: it is the bug this test guards against.
dir="$TMP/old"
old="$TMP/old-runner.sh"
if ! cp "$PWD/tests/fixtures/run-tests-pre-evidence.txt" "$old"; then
	bad "cannot read the pre-fix runner fixture"
	exit 1
fi
fixture "$dir" "$old" hang
ev="$TMP/ev-old"
HANG_PID_FILE="$TMP/old-hang.pid" RUN_TESTS_EVIDENCE="$ev" \
	timeout -k 2 8 sh "$dir/scripts/run-tests.sh" >"$TMP/old.out" 2>&1
if [ ! -f "$ev/results.tsv" ]; then
	ok "control: the pre-fix runner leaves no partial results, so the new check bites"
else
	bad "control failed: the pre-fix runner also preserved results"
fi
if [ -f "$TMP/old-hang.pid" ]; then
	child=$(cat "$TMP/old-hang.pid")
	[ -d "/proc/$child" ] && kill "$child" 2>/dev/null
fi

echo "RESULT: pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
