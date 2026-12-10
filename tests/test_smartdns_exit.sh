#!/bin/bash
# Run the selected-exit configuration, lifecycle and wire checks.
set -u
exec /usr/bin/python3 -I -B "$(dirname "$0")/test_smartdns_exit.py"
