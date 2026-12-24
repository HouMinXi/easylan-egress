#!/bin/sh
# Run the test suite, and report what running it did to the tree.
#
# Two facts about this suite used to live only in someone's memory: it must not
# be run twice at once, and a test that writes into the repository turns the
# next `git status` into a lie. Neither is enforceable by remembering, so this
# refuses to start a second instance and re-checks the tree afterwards.
#
# A third fact cost a whole run on 2026-12-15: results and logs lived in
# temporary files that cleanup() deleted, and the summary was printed only after
# every test had finished. One hung test plus an outer timeout returned 124 with
# a zero-byte log and nothing to diagnose. Results are now appended to an
# evidence directory that this script never deletes, each test is reported as it
# finishes, and a signal kills the test's whole process group.
#
# Usage: run-tests.sh
# Env: RUN_TESTS_EVIDENCE overrides the evidence directory.
# Exit: 0 every test passed, 1 a test failed or the tree changed, 2 could not start.
set -u

REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO" || exit 2

# Lock the repository directory itself.  A lock file under TMPDIR is only a
# lock while every caller agrees on TMPDIR: a second run with a different one
# took the "free" lock and ran alongside the first.
LOCK="$REPO"
exec 9<"$LOCK"
if ! flock -n 9; then
	echo "FATAL: another suite run holds the lock on $LOCK; wait for it or stop it" >&2
	exit 2
fi

if ! command -v timeout >/dev/null 2>&1; then
	echo "FATAL: timeout (coreutils) is required to bound each test" >&2
	exit 2
fi

EVIDENCE=${RUN_TESTS_EVIDENCE:-${TMPDIR:-/tmp}/surflare-suite-$(date +%Y%m%d-%H%M%S)-$$}
LOGS="$EVIDENCE/logs"
RESULTS="$EVIDENCE/results.tsv"
if ! mkdir -p "$LOGS"; then
	echo "FATAL: cannot create evidence directory $EVIDENCE" >&2
	exit 2
fi
: >"$RESULTS" || exit 2
echo "EVIDENCE: $EVIDENCE"

BEFORE_FILE=$(mktemp) || exit 2
CURRENT=""
cleanup() { rm -f "$BEFORE_FILE"; }
on_signal() {
	# GNU timeout runs its command in a separate process group and forwards a
	# signal to that group, so killing the wrapper reaches the test and the
	# children it forked. tests/test_suite_evidence.sh proves a hung test's
	# child does not survive this.
	if [ -n "$CURRENT" ]; then
		kill "$CURRENT" 2>/dev/null
	fi
	echo "ABORT: interrupted; partial results and every log are in $EVIDENCE" >&2
	exit 130
}
trap cleanup EXIT
trap on_signal INT TERM

if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
	echo "NOTE: the tree is already dirty; a change below is not attributable" >&2
fi
git status --porcelain 2>/dev/null | sort >"$BEFORE_FILE"

hard=0
skip=0
broken=0
for t in tests/test_*.sh; do
	name=$(basename "$t")
	# Run each test with the interpreter its shebang names.  Forcing sh made
	# every bash test a syntax error under dash, and a syntax error looks
	# exactly like the skip convention handled below.
	case "$(head -1 "$t")" in
	*bash*) interp="bash" ;;
	*) interp="sh" ;;
	esac
	# Parse before running: "cannot parse" must never be reported as "skipped".
	if ! "$interp" -n "$t" 2>"$LOGS/$name.log"; then
		printf '%s %s\n' "$name" "3" >>"$RESULTS"
		hard=$((hard + 1))
		printf '%-46s PARSE-ERROR\n' "$name"
		tail -n 6 "$LOGS/$name.log" | sed 's/^/    /'
		continue
	fi
	# 9>&- is not decoration: a test that leaves a background child (a curl
	# against a blackhole address, a sleep) hands it the lock descriptor, and
	# that child outlives the run and blocks every later one.
	# 480 rather than 360: 360 had already replaced 240 for the proxy-log suite
	# (about 45 s idle, about 250 s with the machine busy), and the DNS bypass
	# injection suite now also runs the exit-check suite twice -- control and
	# mutated arm -- which takes about 310 s idle and crossed 360 when loaded.
	# timeout puts the test in its own process group, which is what lets
	# on_signal reach the children a hung test left behind.
	timeout -k 5 480 "$interp" "$t" >"$LOGS/$name.log" 2>&1 9>&- &
	CURRENT=$!
	wait "$CURRENT"
	# Capture before any substitution: `printf ... "$(basename ...)" "$?"`
	# expands the command first, and under a non-POSIX shell that resets $?
	# to zero -- every test then records a pass.
	rc=$?
	CURRENT=""
	printf '%s %s\n' "$name" "$rc" >>"$RESULTS"
	case "$rc" in
	0)
		printf '%-46s ok\n' "$name"
		;;
	# Exit 2 is the suite's "could not run" code, and it is only that when
	# the test said so. mktemp failing exits 2 as well, and that test ran
	# nothing; counting it as a skip reports a clean suite for a broken one.
	2)
		if grep -q '^SKIP:' "$LOGS/$name.log" 2>/dev/null; then
			skip=$((skip + 1))
			printf '%-46s SKIP\n' "$name"
		else
			broken=$((broken + 1))
			printf '%-46s rc=%s (no SKIP line)\n' "$name" "$rc"
			tail -n 12 "$LOGS/$name.log" | sed 's/^/    /'
		fi
		;;
	*)
		hard=$((hard + 1))
		printf '%-46s rc=%s\n' "$name" "$rc"
		# A failing test's output is the only thing that explains it later,
		# and it has to survive the run, so the log is never cleaned up.
		tail -n 12 "$LOGS/$name.log" | sed 's/^/    /'
		;;
	esac
done

after=$(git status --porcelain 2>/dev/null | sort)
before=$(cat "$BEFORE_FILE")
if [ "$before" != "$after" ]; then
	echo "FATAL: the suite changed the working tree:" >&2
	printf '%s\n' "$after" | grep -vxF -f "$BEFORE_FILE" >&2
	exit 1
fi

echo "RESULT: hard_fails=$hard skipped=$skip broken=$broken"
echo "EVIDENCE: $EVIDENCE"
[ "$hard" -eq 0 ] && [ "$broken" -eq 0 ]
