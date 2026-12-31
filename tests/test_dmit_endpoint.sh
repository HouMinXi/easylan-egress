#!/bin/bash
# Check the two generated ports without running staging or touching a service.
set -eu
cd "$(dirname "$0")/../deploy/dmit"
python3 -IBS - <<'PY'
import ast
import json
from pathlib import Path

# Extract just the configuration literals. Never execute the staging script.
module = ast.parse(Path('stage_dmit.py').read_text())
assignments = {node.targets[0].id: node.value for node in module.body
               if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}


def field(node, name):
    assert isinstance(node, ast.Dict)
    value, = [v for k, v in zip(node.keys, node.values) if ast.literal_eval(k) == name]
    return value


def port(node):
    value = field(node, 'port')
    if isinstance(value, ast.Name):
        value = assignments[value.id]
    return ast.literal_eval(value)


inbounds = field(assignments['config'], 'inbounds')
main, stats = inbounds.elts
assert ast.literal_eval(field(main, 'protocol')) == 'vless'
assert port(main) == 23847, 'listener port'
assert port(stats) == 10085, 'stats port'
settings = field(field(main, 'streamSettings'), 'realitySettings')
assert ast.literal_eval(field(settings, 'dest').right) == ':443', 'destination port'
write, = [c for c in ast.walk(module) if isinstance(c, ast.Call)
          and ast.unparse(c.func) == 'PARAMS.write_text']
assert port(write.args[0].left.args[0]) == 23847, 'generated client port'
assert json.loads(Path('client-params.json.template').read_bytes())['port'] == 23847, 'template port'
print('PASS: listener, client, template, destination and stats ports')
PY

# Only the stubs see the host and certificate-check arguments.
function timeout() {
	printf 'tcp %s\n' "$*" >>"$TRACE"
}
function ssh() {
	case "$*" in
	*claude.ai*) echo 200 ;;
	*ipinfo.io*) echo '{"country": "US", "city": "fixture"}' ;;
	*) echo '{}' ;;
	esac
}
function openssl() {
	case "$1" in
	s_client) printf 'tls %s\n' "$*" >>"$TRACE" ;;
	x509) echo DNS:www.samsung.com ;;
	*) return 1 ;;
	esac
}
TRACE=$(mktemp)
trap 'rm -f "$TRACE"' EXIT
export TRACE
export -f timeout ssh openssl
result=$(DMIT_IP=example.invalid SPOOF_DOMAIN=www.samsung.com bash acceptance.sh) || {
	printf '%s\n' "$result" >&2
	exit 1
}
check_line() {
	grep -qxF -- "$1" || {
		printf 'FAIL: %s\n' "$2" >&2
		exit 1
	}
}
check_line 'tcp 15 bash -c cat </dev/null >/dev/tcp/example.invalid/23847' \
	'handshake endpoint' <"$TRACE"
check_line 'tls s_client -connect example.invalid:23847 -servername www.samsung.com' \
	'certificate endpoint' <"$TRACE"
check_line '  mtr -T -P 23847 -c 60 --report example.invalid' \
	'manual endpoint' <<<"$result"
check_line 'RESULT: pass=4 fail=0' 'acceptance summary' <<<"$result"
echo 'PASS: endpoint for handshake, certificate and manual check'
