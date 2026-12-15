# Zoro exit and the N100 client side

Templates of the files that currently exist only on the hosts. Placeholders:
`__PRIVATEKEY__`, `__PUBLICKEY__`, `__SHORTID__`, `__ID__`, `__SERVER_IPV4__`.
Real values are in pass and in the surflare-watchdog project memory, entry 114.

| Template | Live path | Reload |
|---|---|---|
| `xray-config.json.template` | Zoro `/usr/local/etc/xray/config.json` | back up, `xray run -test -config <file>.json`, `systemctl restart xray` |
| `n100-primary.json.template` | N100 `/etc/zoro-n100-primary.json` | `zoro-exit check` |
| `smartdns-custom.conf.template` | N100 `/etc/smartdns/custom.conf` | `/etc/init.d/smartdns restart` |

Listen addresses are kept from the live config on purpose: the public VLESS
inbound is `0.0.0.0:443`, while the stats API and the N100 `socks-in` are
`127.0.0.1`. The tproxy/redirect inbounds stay `0.0.0.0` because they intercept
LAN traffic. Do not "tidy" these into placeholders.

The smartdns template mirrors the live file, including its comments and its
empty section bodies. It is a backup of what is deployed, not a cleaned-up
reference config.

## Things that are easy to get wrong

* The stats API needs three parts together: `stats` + `policy` + the `api`
  object/inbound **and** a routing rule `inboundTag:["api"] -> outboundTag:"api"`.
  Without the rule the api inbound dials itself and floods to
  `accept4: too many open files`.
* The xray unit runs as user `xray` with the config at mode 600, so the staged
  file has to stay `.json` and readable by that user; `run -test` rejects any
  other extension.
* Stage as `<name>.new.json`, test, then rename. Never write the live file in
  place.
* Per-user traffic needs `email` on the client; `log.access` stays `none`.
* `surflare_quota_alert.sh` and `zoro-quota-alert.sh` measure the month by
  `year`+`month` in `vnstat --json m`, never by position `interfaces[0].traffic.month[0]`.
