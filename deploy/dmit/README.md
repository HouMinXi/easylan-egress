# DMIT exit (LAX.AS3.Pro.Pocket)

Files kept here so a reinstall cannot erase the only copy. This repository is
public: every credential and the node address are placeholders. Real values live
in `pass` and in the surflare-watchdog project memory, entry 115.

| File | Purpose |
|---|---|
| `stage_dmit.py` | Stages xray VLESS+Reality with a TLS decoy fallback and a loopback-only stats API, then writes `/root/.dmit-client-params.json`. It generates `/root/.dmit-x25519.txt` itself on the first run. It does **not** install MariaDB, vnstat or sshd hardening; those were part of the first delivery and are not covered by these assets. |
| `acceptance.sh` | Read-only acceptance with a real verdict (exit 1 on any failed check): TCP 23847, region gate, IP ownership, decoy certificate. |
| `client-params.json.template` | Shape of the client parameters. The live file is written by the staging script. |

The server and client use TCP port 23847. The fallback destination still uses HTTPS on port 443.
The statistics service listens only on loopback port 10085.

## State on 2026-12-15

xray is active, the decoy answers for `www.samsung.com`, the stats API responds
on `127.0.0.1:10085`, and `acceptance.sh` returned `pass=4 fail=0`.
Traffic accounting is back: vnstat watches eth0 and `zoro-quota-alert.sh` runs
daily from `/etc/cron.d/dmit-quota-alert` with `QUOTA_GB=1500`, verified against
the current-month record. MariaDB was dropped as unnecessary: no consumer was
ever identified, and the stats API already reports per-user traffic.
N100 currently points at Zoro; DMIT is a working standby, not the active path.

(An earlier note in this file claimed the host was empty. That came from a
service list truncated with `head -12`, which cut off `xray.service`.)

## Order of operations

1. Copy `stage_dmit.py` to the host and run `python3 stage_dmit.py`. The root
   password is only needed for sshpass-based ssh access; the script never reads
   `DMIT_ROOT_PASSWORD`.
2. Fill `__SERVER_IPV4__` in `/root/.dmit-client-params.json` with the address
   from the activation mail.
3. Run `DMIT_IP=<ip> bash acceptance.sh` and read the `RESULT:` line.

The staging script keeps the existing uuid and shortId. It writes port 23847 even if the old client file specified 443.
Update clients that still use the old port before you switch traffic.
The Reality keypair changes only when you replace
`/root/.dmit-x25519.txt` yourself. Backups of the live config are timestamped
and are never overwritten by a later run.

## Things the config test cannot catch

`xray run -test` accepts a config with no `routing` section, so the api routing
rule (`inboundTag:["api"] -> outboundTag:"api"`) is written explicitly. Without
it the api inbound dials itself and floods to `accept4: too many open files`.
The decoy is `www.samsung.com` on both the server and the client template; the
SNI has to match `serverNames` or the Reality handshake cannot complete.
