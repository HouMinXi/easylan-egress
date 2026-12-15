#!/bin/sh
# With no options, test the shipped timer. Replay examples are a separate run.
set -eu
cd "$(dirname "$0")/.."
if ! command -v python3 >/dev/null 2>&1; then
	echo "SKIP: Python 3 is required for offline boot handoff checks"
	exit 2
fi
case "${1:-}" in
--self-test)
	shift
	exec python3 -I -B tests/test_boot_handoff.py "$@"
	;;
--examples | --check | -h | --help)
	exec python3 -I -B tests/test_boot_handoff.py "$@"
	;;
'') ;;
*)
	echo "Usage: $0 [--self-test | --examples | --check FILE]" >&2
	exit 64
	;;
esac
python3 -I -B tests/test_boot_handoff.py
exec python3 -I -B tests/fixtures/boot_handoff_timer.py
