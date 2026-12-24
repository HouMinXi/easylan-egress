# Zoro Manual Exit and Sessionless Operation

Manual exit switching through `/usr/bin/zoro-exit` steers `br-lan` TCP egress to port `:7895` ahead of Surflare `:10800`, or serves as primary egress when `SESSION_MODE=retired`.

## Manual Exit Switch (`/usr/bin/zoro-exit`)

`install.sh` deploys `/usr/bin/zoro-exit` (`router/zoro-exit`) on OpenWrt and iStoreOS `procd` routers. Enabling Zoro provides manual primary-exit switching; Surflare never acts as automatic backup if Zoro fails while active.

```bash
ssh root@<router-ip> /usr/bin/zoro-exit status
ssh root@<router-ip> /usr/bin/zoro-exit check
ssh root@<router-ip> /usr/bin/zoro-exit on
ssh root@<router-ip> /usr/bin/zoro-exit on --force
ssh root@<router-ip> /usr/bin/zoro-exit off
```

### Activation and Configuration Requirements (`on` and `on --repair`)

Enabling Zoro with `on` requires `/etc/init.d/zoro-xray`, configuration `/etc/zoro-n100-primary.json`, and an active `:10800` rule (or the `surflare-retired` IPv4 TCP reset anchor when `SESSION_MODE=retired`), unless you pass `--force`. Inside `/etc/zoro-n100-primary.json`, `xray` requires:

- A `tproxy` inbound listening on port `7895`
- A loopback `socks` inbound listening on `127.0.0.1:7890`
- An outbound `sockopt.mark: 255` (`0xff`) so `inet killswitch` exempts Zoro tunnel traffic

Before changing `nftables`, `on` probes the Zoro uplink through SOCKS version 5 (SOCKS5) `127.0.0.1:7890`. After the probe succeeds, `on` installs policy routing (`fwmark 0x2` to routing table `101`) and inserts the Zoro `tproxy ip to :7895` rule before the Surflare `:10800` `tproxy` rule (or retired IPv4 reject anchor). With `--force` and neither rule present, `on` inserts before the first `br-lan` TCP `reject` rule (tombstone or IPv6 reset), or appends to `sw_lan_tproxy` prerouting.

When `/etc/zoro-exit.requested` cannot be read reliably, `on --repair` exits `3` with `health=unknown`.

### Deactivation (`off`) and Exit `5`

`off` removes the Zoro `tproxy` classifier rule, removes `fwmark 0x2` / table `101` routing, clears shared-chain Zoro DNS exemptions, and stops the `instance1` member of `/etc/init.d/zoro-xray`.

- In `SESSION_MODE=surflare`, `off` exits with an error when the Surflare `:10800` rule is absent (for example, during a tombstone) unless you pass `--force`.
- In `SESSION_MODE=retired`, `off` requires both the `surflare-retired` IPv4 TCP reset anchor and an active `inet killswitch` table unless you pass `--force`.
- When `nft` output cannot be read, `off` exits with an error even when you pass `--force` so it does not stop `zoro-xray` while `nftables` keeps directing LAN TCP to `:7895`.
- When stopping `zoro-xray` fails after clearing rules cleanly, `off` exits `5` with `reason=service-stop-failed` (`4` from `off` stays reserved for lock contention; `ensure` and `on` also use `4` for `no-table` / `xray` / `uplink` / `dns` deferral).

## Read-Only Health Inspection (`status` and `check`)

`status` prints `mode`, `nft`, `route`, `xray_listening`, `surflare_10800` (inspecting `:10800` only, printing `no` in `retired` mode), `order`, `dns` (when `mode` is not `off`), and `probe_dns_*` fields (`skipped` in `status`). When `/etc/zoro-exit.requested` is `on` and fewer than four inspected chains exist, `status` exits `4` early with `mode=lost`, `nft=missing`, and `reason=no-table`, omitting `preserved_tagged_rules`.

`check` performs a read-only SOCKS probe against `127.0.0.1:7890` (`probe_scope=socks`) when the inspected on-state permits it. Probing requires the five DNS rules, the policy route, an active `:7895` listener, and no detected data-rule misordering (`order=ok` or `unverified`). The direct UDP DNS observation then runs only if curl completes with HTTP `200` or `204`; otherwise `probe_dns=skipped` still includes the fixed DNS scope and target. Neither probe mutates kernel state:

| Field | Meaning and Contract |
| :--- | :--- |
| `probe_scope=socks` | Proves probing uses `127.0.0.1:7890` (verifies `xray` outbound health, not LAN client `:7895` traffic) |
| `nft=ok` / `nft=missing` | Presence of all four inspected `nftables` chains (`sw_lan_tproxy`, `surflare` prerouting/output, `killswitch`) |
| `dns=ok\|missing\|misplaced\|residue` | Presence and ordering check for the five shared-chain Zoro DNS rules (`missing`, `misplaced`, or `residue` exits `1`) |
| `fallback=ok` / `fallback=missing` | Presence of the Surflare `:10800` `tproxy` rule text (`missing` in `retired` mode; not proof that Surflare passes packets) |
| `probe_curl_exit` | curl's exit code for the SOCKS HTTP probe: `0` means the transfer completed, not that HTTP or DNS passed. Omitted when curl did not run. |
| `probe_http` | HTTP status after a completed transfer; `000` on a curl failure, even if headers arrived first; `skipped` when curl did not run. |
| `probe_dns_scope=router-external-ipv4-udp` | Fixed DNS probe scope; `probe_dns_target` prints the exact constant address dialed by the probe |
| `probe_dns=ok\|fail\|skipped` | `ok` requires a valid answer to the fixed query, including transaction, question, reply code and reachable answer-chain validation. An unavailable DNS observation has `probe_dns_reason=interpreter-unavailable` or `probe-error`, and `check` exits `1`. Earlier state or SOCKS failures leave DNS skipped without a reason; their own return code applies. |
| `probe_dns_egress=unverified` | Note clarifying that local transaction ID confirmation does not prove Zoro tunnel egress |
| `dns_lan=not-checked` | Note clarifying that `check` does not verify downstream `br-lan` client DNS behavior |

Summary of `zoro-exit` return codes across `check`, `status`, `ensure`, and `off`:

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Healthy requested `on` state or deliberate clean `off` |
| `1` | Broken `on` state, `mode=lost` with intact tables, `off` residue, or failed `ensure` repair (`rules`, `route`, `anchor`, `data`, `cleanup`, `lock`) |
| `2` | Invalid command-line interface (CLI) usage or arguments |
| `3` | Unreadable `nft` or route state (`reason=nft-or-route`), unrecognized/unreadable `/etc/zoro-exit.requested` (`mode=unknown`, `reason=request` from `ensure`, and `reason=request-unreadable` from `on --repair`), or a failing DNS configuration verdict (`reason=dns-configuration` from `ensure` and `on --repair`) |
| `4` | Lock contention (bounded by the command's lock wait policy) or deferred recovery (`health=deferred`, `reason=no-table` / `xray` / `uplink` / `dns`). The `ensure` command prints `health=busy` on lock contention; `on` and `off` log the contention without emitting that field. `status` and `check` report `mode=lost` when the requested-on state has no inspected chains. |
| `5` | `zoro-exit off` cleared rules cleanly, but stopping `instance1` reported failure (`reason=service-stop-failed`). The OpenWrt service script's `stop` ends in an `if` with no `else` and reports 0 whatever procd answered, so this fires only for a service script that returns a status itself; otherwise `status` and `check` carry the outcome. |

## Cold Start

The service uses `START=96`, after the watchdog's `START=95`. During boot it
reads `/etc/zoro-exit.requested` after deleting ASCII spaces, carriage returns
and newlines; the remaining text must be exactly `on`. An absent or unreadable
file leaves it stopped.
With requested `on`, `start_service` registers the unchanged Xray command
without consulting WAN readiness. The procd respawn policy owns process
recovery. `off`, an absent file, and an unreadable or unrecognized value leave
it stopped. `service_triggers` separately registers the WAN interface event;
a later event invokes `reload_service` under the existing procd lock and
republishes the same managed instance when requested state is `on`. If it is
not `on`, no Xray instance is registered. While `zoro-exit` holds the shared
policy lock (for `on`, `off`, or `ensure`, or watchdog `nft_apply_locked`), the hook publishes nothing and returns 0 so
the running instance is left alone; a lock file it cannot open is logged and
also publishes nothing. Upstream Xray health is not implied.
The trigger hook only registers interface events and never creates an instance
outside procd's `instances` object.

The service file is installed by the direct reinstall flow. The versioned
bundle also ships that file, but bundle activation does not create or enable
`/etc/rc.d/S96zoro-xray`; the link is established by `install.sh` or
`scripts/surflare_reinstall_router.sh`. Keeping the unit across an upgrade
needs both `/etc/init.d/zoro-xray` and, when a bundle deploy made that file a
symlink through `/etc/surflare/current`, `/etc/surflare/` itself. Both are in
`scripts/zoro-keep-paths.list` and therefore in `/etc/sysupgrade.conf`, and
the upgrade audit checks that list. The requested-state file is on that list
too. Enabling does not restart an already running
Xray. The watchdog remains the repair fallback if the listener is lost.

`on` records its request atomically before the uplink probe and DNS/route
activation; failure restores the prior request value (for a prior regular or absent file; a prior symlink/non-regular record replaced under `on --force` is removed on failure rather than recreated). It keeps an already working forwarding set (prior request `on`, an untouched
classifier rule, its policy route and a live listener) and otherwise removes
this CLI's classifier rules and owned DNS rules and the policy route (when
either half is present). It stops a listener only when this attempt started
it AND the prior request was not `on` — under a prior `on` the watchdog's
SmartDNS controller targets `zoro`, so stopping the listener would leave
`127.0.0.1:7890` closed while SmartDNS still routes foreign DNS through it.
Restoring the prior intent never switches SmartDNS to `zoro` while that
listener is down; it switches to the fallback mode instead.
When the service or config payload itself is missing and nothing is
listening, it also moves DNS to the fallback mode so name resolution follows
the forwarding. An unreadable or corrupt request record (`unknown`) can be replaced without
deleting it by hand: `off` writes its temporary file and renames it over the
record (`mv` replaces a symlink itself, never its target), and `on --force`
is allowed past the prior-intent preflight. Plain `on` without `--force` refuses a
non-regular/symlink record and, when DNS is controller-managed, also refuses an
unrecognized value; on unmanaged DNS plain `on` overwrites a corrupt regular
file with `on`. `on --repair` refuses an unreadable record in all cases. `off`
atomically records its request before changing DNS, then prepares replacement
DNS before deleting forwarding; write, DNS, interruption or cleanup-verification
failure restores the previous request and retains the listener. A repair whose
DNS controller returns `deferred:dns` keeps the listener it restored, removes
only forwarding installed by that attempt, and leaves a previously healthy set
untouched while asynchronous activation continues.

## Two Rule Ownership Models

Rule management differs by who declares each `nftables` chain:

1. **Classifier Chain (`inet sw_lan_tproxy prerouting`)**: Owned directly by the routing writers. `on` and `ensure` replace any rule carrying the Zoro slot comment tag, and `off` deletes it, including stale variants carrying extra selectors. Nothing tagged in that chain reports as preserved.
2. **Shared Chains (`inet surflare`, `inet killswitch`)**: Declared by watchdog templates and shared across components. Ownership matches the **complete rule body**. When a tagged rule carries a body different from what `zoro-exit` installs, `zoro-exit off` leaves that foreign rule intact and prints `preserved_tagged_rules=<n>` with a warning. `check` prints any non-zero `preserved_tagged_rules` across readable chains.

Rules carrying operator-added `counter` or `log` statements still match ownership regardless of statement position. Adding a `quota` statement alters match semantics, so `zoro-exit` neither accepts a rule with `quota` as installed nor deletes it as foreign. Ownership matching, protocol checks, and data-rule detection normalize numeric kernel protocol outputs (`meta l4proto 6/17`, `ip protocol 1`, `ip6 nexthdr 58`, `meta nfproto 2/10`) emitted under `nft -nn` or when `/etc/protocols` is missing.

## Shared Lock and Watchdog Daemon Restoration

The CLI and watchdog serialize mutations on `/var/lock/zoro-exit.lock`.
`zoro-exit` takes this lock with its own `flock`; watchdog nft writes use the
separate `nft_apply_locked` wrapper where the source inventory enrolls them.
`zoro-exit` holds the lock across its whole run; `nft_apply_locked` holds it across each enrolled write call rather than across multi-command transactions.

- `zoro-exit ensure` re-reads `/etc/zoro-exit.requested` under lock and outputs `health=ok`, `repaired` (`data`, `route`, `missing`, `misplaced`), `off`, `cleaned`, `deferred`, `busy`, `unknown`, or `failed`. It never writes intent or starts `zoro-xray`. Before newly arming forwarding from nothing, it probes the SOCKS5 upstream; `health=deferred` with `reason=uplink` adds no route or rule when that probe fails. Repairing an already armed rule set (route, order or DNS) does not wait for that probe, because a diverting rule without its route is an outage. `health=unknown` can be emitted with `reason=request`, `reason=dns-configuration` or `reason=nft-or-route`. `on --repair` reports `health=unknown` with `reason=request-unreadable` for an unreadable request record.
- Cleanup under `ensure` checks a full hierarchy snapshot across all four owned chains and both policy-routing components so no partial residue remains. A missing `sw_lan_tproxy` table does not block clearing stale Zoro DNS rules in `surflare` or `killswitch`.
- The watchdog invokes `ensure` (bounded by `ZORO_RESTORE_TIMEOUT=25s` plus a one-second kill grace; `ensure` has no TERM trap to run, while `on --repair` unwinds on TERM and is given 165 seconds after TERM before SIGKILL (25 + 165 = 190 s worst case). Its signal handler restores the prior request file and unwinds forwarding (`nft`/`ip`/`procd`, seconds), or keeps a healthy inherited overlay (prior request `on`); it deliberately does not start a SmartDNS transaction inside the signal handler, because ash defers traps until a foreground child exits and a 150 s restore started late would be SIGKILLed mid-restart. Instead the watchdog's SmartDNS controller, which derives its target from the restored request file, converges the resolver on its next pass) when rule shape, order, routes, DNS rules, or listener state drift. Only a `deferred:xray` dead-listener verdict triggers explicit `on --repair`, which re-checks intent under lock so a concurrent manual `off` wins; if `on --repair` fails with a non-`4` exit code, the daemon pages without waiting for the deferral counter, except when the repair reports `health=deferred` with `reason=uplink` (uplink probe failure): that is counted as an `uplink` deferral so a boot race does not page on attempt 1 or freeze recovery for 300 s. Uplink deferrals also clear `_zoro_rstamp` at the 20th strike so they never enter the 300 s restore-stamp suppression (repeat pages are throttled by the 1 h `zoro_mode_lost.stamp`). Exit `3` (`unknown`) clears `_zoro_rstamp` and never pages.
- Normal `ensure` repairs throttle at `300s` (bypassed on contention, `no-table`, `deferred:xray`, `deferred:dns`, `deferred:uplink`, `unknown`, or timeout). Reaching 20 consecutive identical exit-`4` deferrals logs `cause=` locally and sends a static out-of-band Zoro mode-loss alert (note: the alert payload omits the local deferral cause string). For `deferred:uplink` the page text names the failing uplink and states that no new Zoro forwarding was armed (it does not claim tproxy was rebuilt), because the separate uplink alert requires the Zoro rule and cannot report an unarmed switch.
- While `/etc/zoro-exit.requested` is `on`, the daemon probes the Zoro SOCKS uplink every `ZORO_UPLINK_INTERVAL=300s`, including during Surflare storm cooldowns. Alerts report `surflare: Zoro uplink down` (`HTTP <code> (curl exit <rc>)`) only after matching the full classifier data rule (`iifname br-lan`, IPv4 TCP, `tproxy ip to :<ZORO_TPROXY_PORT>`, `meta mark set <ZORO_TPROXY_MARK>`, `ct mark set 0x00000200`), pinned byte-for-byte in `tests/test_zoro_uplink_alert.sh`.

## Lock-Coverage Inventory and Enforcement (`check-nft-locked-writes.sh`)

`scripts/check-nft-locked-writes.sh` statically audits exact `nft` write sites across `surflare_watchdog.sh` (`scripts/nft-write-sites.json`) and `router/zoro-exit` (`scripts/nft-write-sites-zoro-exit.json`) using `shfmt` and Python. It scans heredocs, tracks wrapper launchers (`command`, `exec`, `env`, `timeout`), unquotes escapes (`\nft`, `$'\x6e\x66\x74'`), and rejects brace expansion or suspicious indirections targeting `nft`. It verifies static write-site drift while `tests/test_nft_locked_callers.sh` verifies dynamic lock behavior at run time.

DNS fallback cleanup tracks lock failures in `/run/surflare_dns_cleanup_defer` because `connect_vpn` executes inside a subshell whose variables do not persist. Three lock-acquisition failures (setup error `70`, contention `75`, missing `flock` `126` or `127`) increment the counter. Once deferrals reach `_DNS_CLEANUP_MAX_DEFERRALS (default 3)` and the initial deferral age reaches `_DNS_CLEANUP_MIN_DEFER_SECS (default 60)`, cleanup proceeds unlocked with a log entry.

## Sessionless Mode (`SESSION_MODE=retired` and `unknown`)

`SESSION_MODE=retired` selects operation without the Surflare session (`surflare`, `surflare-proxy`, and `:10800`). Router installation and DNS policy require one explicit `MODE=rule` or `global` and one `SESSION_MODE=surflare` or `retired` in `/etc/surflare/mode.conf`. Editing that file alone does not migrate a running router: ordinary DNS repair refuses the other family's table.

Under `SESSION_MODE=retired`, startup and the main loop skip `surflare` binary verification, proxy adoption, ISP IP lookups, VPN connects, storm cooldowns, and proxy auto-upgrades. `_restore_tproxy` and `hotplug-nftables-20-surflare-lan-tproxy` swap `:10800` for a fail-closed IPv4 TCP `reject with tcp reset` anchor (`surflare-retired`) while preserving direct CN returns, bypass sets, Datagram Transport Layer Security (DTLS) exemptions, and Quick UDP Internet Connections (QUIC) and IPv6 resets.

`_ensure_retired_substrate` maintains `inet surflare` (`output` `type route` and `prerouting` `type filter priority mangle`) with `lo`, `0xff`, `fib daddr type local`, `@lan_ranges`, and `@cn_output` exemptions plus a router TCP `0x2` mark rule so Zoro DNS and probe egress work without an active Surflare session.

`surflare-bootlock` (`START=18`) arms `surflare_boot_lock` only when invoked through the early-boot rc.d entry point, records the boot identity and the original deadline, and never releases the guard on a timer: the deadline alarm only reports an unverified handoff. The watchdog releases the guard under the policy lock once its killswitch is armed and publishes a completion record in the same batch. In `SESSION_MODE=retired`, `stop_service()`, `cleanup()`, `deadman()`, and `--teardown` keep household firewall tables active.

Accepted failure mode: the guard has **no timeout release**. If the watchdog never reaches a
successful killswitch install, `surflare_boot_lock` stays armed for the rest of that boot and LAN
clients lose non-private forwarding. Router management (SSH/web UI, DHCP, DNS to the router) and the
two tailnet hosts are unaffected because the guard only hooks `forward`, so the box stays repairable
from inside the LAN. Recovery is `nft destroy table inet surflare_boot_lock` followed by fixing
whatever kept the watchdog from arming the killswitch. The deadline alarm's
`Boot handoff unverified; deadline missed` log line is the signal that this has happened; it reports
and never removes anything. A guard that is still present while the killswitch is already armed is
re-released by the watchdog's reconcile loop, which also republishes a lost completion record instead
of re-arming the guard.

If `/etc/surflare/mode.conf` has unrecognized syntax, cannot be read, is non-regular, or is a broken symlink, `_read_session_mode()` resolves `unknown`. Startup fails closed, while `--teardown`, `cleanup()`, `stop_service()`, `deadman()`, and hotplug scripts block destructive table removal and `:10800` loading (`--teardown-all` serves as explicit override). One-shot `--retire-session` requires an already installed `retired` selection and a verified DNS table before stopping the vendor processes or rebuilding policy. It acquires the instance lock and refuses while another watchdog instance is active. It neither changes the installed selection nor provides a shortcut around DNS migration.

For an ordinary full teardown in vendor mode, a missing DNS table needs no mode selection. An existing DNS table is removed only after its ownership is verified under the policy lock. A refused DNS step leaves that table intact but does not prevent removal of independent tables and routing rules; the command still returns nonzero. Retired and explicitly unknown session modes retain the early stop refusal described above. When bypass refresh acquires the policy lock but DNS validation refuses, it leaves the DNS table alone and still reconciles unrelated LAN and forwarding exception sets. A busy or unavailable policy lock defers the entire refresh attempt.

### Guarded DNS transition

The installed watchdog exposes `--dns-transition ACTION CLEARANCE`, where `ACTION` is `apply` (Surflare to retired), `rollback` (retired to Surflare), or `reconcile` (read back an outstanding attempt). This entry changes only DNS enforcement and the installed selection; it does not stop exits, remove temporary protection, or establish whole-router readiness.

Before invoking it as root on the router, the deployment owner must provide:

- A complete source mode pair and the same routing mode with the opposite destination session.
- Durable, settled `zoro-exit` off state and a temporary guard covering both forwarding and router output. Its only exceptions are loopback and LAN recovery traffic.
- A root-owned, mode-0700 `/etc/surflare/dns-transition` directory and a mode-0600 regular clearance file inside it. Symlinks and hard-linked files are refused. The clearance and the journal must have different names.
- Version-1 clearance bound to this target, boot and attempt: `attempt`, `boot_id`, `target`, `source`, `destination`, `source_mode_sha256`, `writer_sha256`, `helper_sha256`, `inputs`, `cleanup`, and `guard`. The `inputs` map names the selected `/etc/surflare-lan-tproxy.nft` and `/etc/surflare/bypass-macs.conf` with their SHA-256 digests. Dynamic DHCP leases are not frozen; existing IPv4 exceptions come from the kernel and IPv6 exceptions from permitted neighbours.

The `cleanup` object identifies its owner and attests `checked=true`, `launches_disabled=true`, `outstanding=0` and `inventory=[]`. The owner must first stop or disable every conflicting source of writes; the policy lock does not stop external jobs. `guard` identifies the guard table by `family` and `name`, and the entry checks its actual rules. No cleanup-clearance producer or complete migration procedure is shipped here. If these prerequisites cannot be established, stop before invoking the entry; do not copy a laboratory clearance into production.

For versioned bundle installations, the watchdog launches the helper from its pinned release. The helper requires the writer, helper and selected template to resolve to that same release, including a rollback snapshot. A concurrent release switch leaves the operation unverified rather than mixing generations. Direct file installations have no release to pin; the helper checks the installed files against the clearance digests instead. A failed direct-copy reinstall needs the [direct-file recovery procedure](../router/UPGRADE.md#recovering-an-incomplete-direct-file-reinstall), not bundle rollback. Clearance files retain their strict no-symlink checks in both layouts.

Exit `0` with `dns_transition=verified`, `protection=retained`, and `scope=dns-only` confirms this phase only. Exit `69` means the kernel write may have committed; preserve the clearance and journal, restore any changed prerequisite, and use `reconcile` with that same clearance instead of repeating the write. A prerequisite refusal returns nonzero without claiming completion; the shell wrapper can also refuse before the helper starts. A reverse cutover requires fresh direction-bound clearance. Guard removal and final forwarding/resolver checks belong to the separate whole-router migration.

## Related Documentation

- [Main Repository README](../README.md)
- [Architecture Diagrams Index](architecture/README.md)
- [Observability, DNS Guard, and Alerting](observability-and-recovery.md)
- [Operations, Atomic Deployment, and Constraints](operations-and-deployment.md)
- [Legacy Router Setup Notes](../router/README.md)
- [zoro-exit CLI Implementation](../router/zoro-exit)
- [Locked Write Inventory Gate](../scripts/check-nft-locked-writes.sh)
- [Zoro Uplink Alert Contract Test](../tests/test_zoro_uplink_alert.sh)
