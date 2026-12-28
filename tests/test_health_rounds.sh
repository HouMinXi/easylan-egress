#!/bin/bash
set -u
exec /usr/bin/python3 -IBS "$(dirname "$0")/test_health_rounds.py" -v
