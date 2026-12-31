#!/usr/bin/env python3
"""Stage xray VLESS+Reality on the DMIT host, test, then activate.

Prints only non-secret fingerprints. Client parameters stay in a root-only file.

Re-running keeps the existing uuid and shortId when the parameter file exists,
so issued clients are not silently invalidated. The keypair changes only when
you regenerate it yourself with `xray x25519`.
"""
import hashlib
import json
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path

CONF = Path("/usr/local/etc/xray/config.json")
NEW = CONF.parent / "config.staged.json"
KEYS = Path("/root/.dmit-x25519.txt")
PARAMS = Path("/root/.dmit-client-params.json")
DECOY = "www.samsung.com"
LISTEN_PORT = 23847


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def sha16(value):
    return hashlib.sha256(value.encode()).hexdigest()[:16]


if not KEYS.exists():
    # Nothing else creates this file, so a first run on a fresh host used to
    # die here with FileNotFoundError.
    fresh = run(["xray", "x25519"])
    if fresh.returncode != 0:
        raise SystemExit("xray x25519 failed: " + fresh.stderr[-400:])
    KEYS.write_text(fresh.stdout)
    KEYS.chmod(0o600)

text = KEYS.read_text()
priv = re.search(r"PrivateKey:\s*(\S+)", text).group(1)
# Newer xray prints "Password (PublicKey):", older builds "Public key:". Match
# both rather than depending on one build's label.
pub_match = re.search(r"(?:Password\s*\(PublicKey\)|PublicKey|Public key):\s*(\S+)", text)
if not pub_match:
    raise SystemExit("no public key line recognised in " + str(KEYS))
pub = pub_match.group(1)

previous = {}
if PARAMS.exists():
    try:
        previous = json.loads(PARAMS.read_text())
    except ValueError:
        previous = {}
uuid = previous.get("id") or run(["xray", "uuid"]).stdout.strip()
if not uuid:
    raise SystemExit("xray uuid produced nothing")
short_id = previous.get("shortId") or secrets.token_hex(8)

config = {
    "log": {"loglevel": "warning", "access": "none"},
    "api": {"tag": "api", "services": ["StatsService"]},
    "stats": {},
    "policy": {
        "system": {
            "statsInboundUplink": True,
            "statsInboundDownlink": True,
            "statsOutboundUplink": True,
            "statsOutboundDownlink": True,
        }
    },
    "inbounds": [
        {
            "listen": "0.0.0.0",
            "port": LISTEN_PORT,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {"id": uuid, "flow": "xtls-rprx-vision", "email": "dmit-tunnel"}
                ],
                "decryption": "none",
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": False,
                    "dest": DECOY + ":443",
                    "xver": 0,
                    "serverNames": [DECOY],
                    "privateKey": priv,
                    "shortIds": [short_id],
                },
            },
        },
        {
            # The stats API is loopback only. Binding it to the public address
            # would expose it without any authentication.
            "listen": "127.0.0.1",
            "port": 10085,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
            "tag": "api",
        },
    ],
    "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    # `xray run -test` accepts a config with no routing section, so the test
    # below cannot catch this. Without the rule the api inbound dials itself
    # and floods to accept4: too many open files.
    "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]},
}

NEW.write_text(json.dumps(config, indent=2) + "\n")
NEW.chmod(0o600)

test = run(["xray", "run", "-test", "-format", "json", "-config", str(NEW)])
print("config_test_rc=%d" % test.returncode)
if test.returncode != 0:
    print(test.stdout[-2000:])
    print(test.stderr[-2000:])
    raise SystemExit("config test failed, nothing activated")

if CONF.exists():
    # A timestamped name: the previous fixed name was overwritten on the second
    # run, which destroyed the pre-change backup exactly when it was needed.
    backup = CONF.with_suffix(".json.bak-" + time.strftime("%Y%m%d-%H%M%S"))
    backup.write_bytes(CONF.read_bytes())
    backup.chmod(0o600)
    print("backed_up_existing_config")

NEW.replace(CONF)
CONF.chmod(0o600)
# The unit runs as user xray, and a root-owned 0600 config is exactly what made
# it exit 23 on the other host. Keep the file readable by that user when it
# exists, and say so when it does not.
try:
    shutil.chown(CONF, user="xray", group="xray")
except (KeyError, PermissionError):
    print("note: could not chown the config to xray:xray; it stays root-owned")
PARAMS.write_text(json.dumps({
    # Re-running must not wipe the address the operator filled in.
    "address": previous.get("address", "__SERVER_IPV4__"),
    "port": LISTEN_PORT,
    "id": uuid,
    "publicKey": pub,
    "shortId": short_id,
    "serverName": DECOY,
    "fingerprint": "firefox",
    "flow": "xtls-rprx-vision",
    "email": "dmit-tunnel",
}, indent=2) + "\n")
PARAMS.chmod(0o600)

restart = run(["systemctl", "restart", "xray"])
print("restart_rc=%d" % restart.returncode)
status = run(["systemctl", "is-active", "xray"])
active = status.stdout.strip()
print("active=%s" % active)
if restart.returncode != 0 or active != "active":
    # Printing a status and exiting 0 is how a broken deploy read as success.
    raise SystemExit("xray is not active after the restart; see journalctl -u xray")
print("priv_sha16=%s pub_sha16=%s uuid_sha16=%s shortid_sha16=%s" % (
    sha16(priv), sha16(pub), sha16(uuid), sha16(short_id)))
print("config_sha256=%s" % hashlib.sha256(CONF.read_bytes()).hexdigest()[:16])
