#!/bin/sh
# The link-flap collector is a witness that runs unattended on the router, so its
# failure mode has to be measured rather than assumed: a drop must become one
# episode, a missing carrier file must not become one, and a storm must stay
# countable without filling the overlay.
set -u
python3 -I -B "$(dirname "$0")/flap_forensics_lab.py" || exit $?
exec python3 -I -B "$(dirname "$0")/flap_forensics_contract.py"
