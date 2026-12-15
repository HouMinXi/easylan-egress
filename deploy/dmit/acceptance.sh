#!/usr/bin/env bash
# DMIT LAX.AS3.Pro.Pocket single-host acceptance, per the self-hosted tunnel spec
# section 4.4 items 1-6. Read-only on the VPS: installs nothing, changes nothing.
#
# Usage:
#   DMIT_IP=<ip> [SPOOF_DOMAIN=www.samsung.com] bash acceptance.sh
#
# Run it AFTER staging. It returns a verdict: exit 1 when any check fails.
# Items 2 and 6 stay manual and are not counted.
set -uo pipefail

IP=${DMIT_IP:?set DMIT_IP to the address in the activation mail}
SPOOF_DOMAIN=${SPOOF_DOMAIN:-www.samsung.com}
SSH="ssh -o ConnectTimeout=10 -o BatchMode=yes -i $HOME/.ssh/id_ed25519_dmit -o IdentitiesOnly=yes root@$IP"

PASS_N=0
FAIL_N=0
step() { printf '\n=== %s ===\n' "$1"; }
pass() {
	printf 'PASS %s\n' "$1"
	PASS_N=$((PASS_N + 1))
}
fail() {
	printf 'FAIL %s\n' "$1"
	FAIL_N=$((FAIL_N + 1))
}

step "1. TCP 443 handshake from home, no ICMP assumption"
if timeout 15 bash -c "cat </dev/null >/dev/tcp/$IP/443" 2>/dev/null; then
	pass "TCP 443 reachable from this host"
else
	fail "TCP 443 not reachable from this host"
fi
echo "NOTE: the spec also requires this handshake from the N100 pppoe-wan interface."

step "2. Evening-peak path check, TCP mtr 30 minutes (manual, not counted)"
echo "  mtr -T -P 443 -c 60 --report $IP"

step "3. Region gate on the VPS itself"
code=$($SSH 'curl -sS -o /dev/null -w "%{http_code}" -I --max-time 20 https://claude.ai 2>/dev/null || echo curl-failed' | tail -1)
if [ "$code" = "200" ] || [ "$code" = "403" ]; then
	pass "claude.ai answers $code (an app-unavailable-in-region redirect would fail)"
else
	fail "claude.ai region gate returned $code"
fi

step "4. IP ownership from two independent sources"
country=$($SSH 'curl -sS --max-time 20 https://ipinfo.io/json 2>/dev/null' | grep -o '"country"[^,]*' | head -1)
if [ "$country" = '"country": "US"' ]; then
	pass "ipinfo reports US"
else
	fail "ipinfo country is ${country:-unknown}, expected US"
fi
$SSH 'curl -sS --max-time 20 https://api.ip.sb/geoip 2>/dev/null | tr -d "\n" | cut -c1-300; echo' |
	sed 's/^/    ip.sb: /'

step "5. Reality fallback presents the decoy certificate"
san=$(openssl s_client -connect "$IP:443" -servername "$SPOOF_DOMAIN" </dev/null 2>/dev/null |
	openssl x509 -noout -ext subjectAltName 2>/dev/null)
if printf '%s' "$san" | grep -q "$SPOOF_DOMAIN"; then
	pass "the TLS chain covers $SPOOF_DOMAIN, so the fallback is the decoy site"
else
	fail "no certificate for $SPOOF_DOMAIN on $IP:443"
fi

step "6. Real model request through this exit (manual, not counted)"
echo "  A minimal POST to the provider endpoint returning a content field passes."
echo "  No key belongs in this script."

printf '\nRESULT: pass=%s fail=%s\n' "$PASS_N" "$FAIL_N"
[ "$FAIL_N" -eq 0 ]
