#!/bin/bash
# Two copies of the suite ran at once and agreed with each other and with a
# serial run. That is evidence for one night; this pins the property that made
# it true, so a new test cannot quietly reintroduce a shared path.
#
# The rule: a test may build files in a directory it creates itself. A literal
# path in /tmp is shared by every concurrent run by definition, and the loser
# reads as a flaky assertion -- ded-exit-inject did exactly that.
set -u
cd "$(dirname "$0")/.." || exit 1
pass=0
fail=0
ok() { echo "PASS: $*"; pass=$((pass + 1)); }
bad() { echo "FAIL: $*"; fail=$((fail + 1)); }

# Paths under /tmp that are not scoped to this run: no $, no $$, no mktemp.
literal_tmp() {
	grep -nE "/tmp/[A-Za-z0-9][A-Za-z0-9_.-]*" "$1" 2>/dev/null |
		grep -v '\$' |
		grep -v '^[0-9]*:#'
}

offenders=""
for t in tests/*.sh; do
	[ "$(basename "$t")" = "$(basename "$0")" ] && continue
	hits=$(literal_tmp "$t")
	[ -z "$hits" ] && continue
	# Reading a well-known system path is not the same as building one there.
	hits=$(printf '%s\n' "$hits" | grep -vE '/tmp/(surflare-|dedex\.)?[a-z-]*\.(state|log)' || true)
	[ -z "$hits" ] && continue
	offenders="$offenders$t: $hits\n"
done

if [ -z "$offenders" ]; then
	ok "no test builds files at a fixed path under /tmp"
else
	bad "tests share /tmp paths, which makes concurrent runs lie"
	printf '%b' "$offenders" | head -8
fi

# A test that needs scratch space must get it from mktemp, not from a name it
# invented.
n_mktemp=0
n_needing=""
for t in tests/*.sh; do
	[ "$(basename "$t")" = "$(basename "$0")" ] && continue
	if grep -qE '/tmp/|[^a-z]TMP' "$t"; then
		if grep -qE 'mktemp|TMPDIR|\$\$' "$t"; then
			n_mktemp=$((n_mktemp + 1))
		else
			n_needing="$n_needing $(basename "$t")"
		fi
	fi
done
if [ -z "$n_needing" ]; then
	ok "every test that uses scratch space gets it from mktemp ($n_mktemp tests)"
else
	bad "these tests use scratch space without mktemp:$n_needing"
fi

# Every tests/*.sh that the suite does not run has to be declared. A manual
# harness that nothing names reads as coverage while protecting nothing.
undeclared=""
for t in tests/*.sh; do
	base=$(basename "$t")
	case "$base" in test_*) continue ;; esac
	[ "$base" = "$(basename "$0")" ] && continue
	grep -q "$base" tests/MANUAL.md 2>/dev/null || undeclared="$undeclared $base"
done
if [ -z "$undeclared" ]; then
	ok "every harness outside the suite is declared in tests/MANUAL.md"
else
	bad "undeclared harnesses:$undeclared"
fi

# The runner's reported status must survive the echo that follows it. Under a
# non-POSIX shell, `printf ... "$(basename ...)" "$?"` runs the substitution
# first and every test records a pass.
if grep -qE '^[[:space:]]*rc[[:space:]]*=[[:space:]]*\$\?' scripts/run-tests.sh; then
	ok "the runner captures each test's status before any substitution"
else
	bad "the runner reads \$? after a command substitution, which hides failures"
fi

# The runner is what makes 'must be run serially' a tool constraint instead of a
# memory: it refuses a second instance and reports a tree the suite dirtied.
RUNNER=scripts/run-tests.sh
if [ -x "$RUNNER" ] && sh -n < "$RUNNER"; then
	ok "the suite runner is present and parses"
else
	bad "no usable $RUNNER"
fi

if grep -q 'flock' "$RUNNER" 2>/dev/null; then
	ok "the runner takes a lock, so two runs cannot interleave by accident"
else
	bad "the runner has no lock"
fi

if grep -q 'git status --porcelain' "$RUNNER" 2>/dev/null; then
	ok "the runner notices when the suite leaves files in the tree"
else
	bad "the runner would not notice a test writing into the repository"
fi

# Pin the event block: branch pushes must not duplicate pull-request checks.
if /usr/bin/python3 -I -B - "$PWD" <<'PY'; then
from pathlib import Path
import sys

workflow = (Path(sys.argv[1]) / ".github/workflows/ci.yml").read_text()
lines = workflow.splitlines()
start = lines.index("on:")
end = next(
    index for index in range(start + 1, len(lines))
    if lines[index] and not lines[index].startswith((" ", "#"))
)
actual = [line for line in lines[start:end] if line.strip()]
expected = [
    "on:",
    "  push:",
    "    branches:",
    "      - master",
    "  pull_request:",
    "  workflow_dispatch:",
]
if actual != expected:
    raise AssertionError(
        "CI must check master pushes, pull requests and manual dispatch only; "
        f"got {actual!r}"
    )
PY
	ok "CI checks master pushes, pull requests and manual runs without overlap"
else
	bad "CI triggers duplicate branch checks or omit an enabled event"
fi

# Exercise the diagnostic step itself: a Bash-only failed test must be rerun
# with Bash, while POSIX tests and a clean suite retain their own behavior.
if /usr/bin/python3 -I -B - "$PWD" <<'PY'; then
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap

workflow = (Path(sys.argv[1]) / ".github/workflows/ci.yml").read_text()
step = workflow.split("      - name: show what failed\n", 1)[1]
step = step.split("      - name:", 1)[0]
block = textwrap.dedent(step.split("        run: |\n", 1)[1]).rstrip()
if not block:
    raise AssertionError("the workflow has no diagnostic command")

with tempfile.TemporaryDirectory(prefix="ci-diagnostic-") as scratch:
    root = Path(scratch)
    (root / "tests").mkdir()
    (root / "test_bash.sh").write_text(
        '#!/bin/bash\n'
        'if shopt -qo posix; then exit 9; fi\n'
        'items=(one two)\nprintf "BASH_CASE:%s\\n" "${items[1]}"\nexit 1\n'
    )
    (root / "test_posix.sh").write_text(
        '#!/bin/sh\nprintf "POSIX_CASE:ran\\n"\nexit 7\n'
    )
    for name in ("test_bash.sh", "test_posix.sh"):
        (root / "tests" / name).write_bytes((root / name).read_bytes())
    env = {"PATH": "/usr/bin:/bin", "HOME": scratch, "RUNNER_TEMP": scratch}
    cases = [
        ("plain", "test_bash.sh rc=1\n", ("test_bash.sh",)),
        ("padded", "test_bash.sh                                rc=1\n", ("test_bash.sh",)),
        ("indented", "    test_bash.sh rc=1\n", ("test_bash.sh",)),
        ("reason", "test_bash.sh rc=1 (assertion failed)\n", ("test_bash.sh",)),
        ("mixed", "test_bash.sh rc=1\ntest_posix.sh rc=7\n", ("test_bash.sh", "test_posix.sh")),
        ("clean", "RESULT: hard_fails=0 skipped=0 broken=0\n", ()),
    ]
    for label, log, expected in cases:
        (root / "suite.log").write_text(log)
        run = subprocess.run(
            ["/bin/bash", "-c", block], cwd=root, env=env,
            capture_output=True, text=True, timeout=15,
        )
        output = run.stdout + run.stderr
        groups = tuple(line.removeprefix("::group::rerun ")
                       for line in run.stdout.splitlines()
                       if line.startswith("::group::rerun "))
        if run.returncode != 0 or groups != expected:
            raise AssertionError((label, run.returncode, groups, output))
        for name, marker in (("test_bash.sh", "BASH_CASE:two"),
                             ("test_posix.sh", "POSIX_CASE:ran")):
            if output.count(marker) != int(name in expected):
                raise AssertionError((label, name, "wrong interpreter or missing execution", output))
        if "syntax error" in output.lower():
            raise AssertionError((label, "diagnostic rerun hid the assertion", output))
        print("PASS diagnostic workflow:", label)
PY
	ok "CI diagnostics rerun each failed test with its declared interpreter"
else
	bad "CI diagnostics did not execute the failed test with its interpreter"
fi

echo "RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
