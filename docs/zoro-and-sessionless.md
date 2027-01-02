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

### Early boot protection

Only the early boot link can create the first arm record. The boot service records the boot identity and deadline before installation.
The deadline alarm reports status. It never removes rules. A restart keeps the original deadline.

In standalone router mode, the watchdog releases the forwarding guard after the killswitch takes over.
The watchdog checks ownership again under the policy lock. It keeps the first completion time on a retry.
If a standalone release cannot verify the table, it reports failure and leaves the table intact.
After an interrupted release, it can publish a missing completion record without a second installation.

Dual router mode adds a local input filter at priority `-4` in the same transaction as the forwarding guard at `-200`.
Both chains belong to `inet surflare_boot_lock`. The input filter checks local destinations from `br-lan` only.
The filter does not block management, name resolution or DHCP (Dynamic Host Configuration Protocol) traffic.
It does not reject a transparent connection to a nonlocal destination.

- Reject direct stream connections to ports 7890 through 7892, 7895, 7896, 10800 and 10808.
- Reject datagrams to ports 7890 through 7892 and 10808.
- Reject both protocols on ports 17901 through 17929 and 18081 through 18083.

The links `S97dmit-xray` and `S98dual-policy` each require dual protection even before the first policy file exists.
A dual, migrating or unreadable policy also requires that protection. So does a rollback halt or a current migration marker.
A stale marker with a valid prior boot identity does not block a standalone boot.

The legacy watchdog cannot release a dual table or confirm the controller handoff.
Only the controller can verify the replacement protection and release the whole table.
The installer does not activate a dual controller. Do not enable the dual links on a standalone router.

On a repeated dual boot, the service checks both chains under the policy lock.
It can restore only the missing input chain if the remaining rules match the complete dual forwarding template.
It can create a missing table before handoff. It refuses an unknown table, an unreadable result or a controller handoff record.

A failed check is not proof of protection. Keep proxy listeners inaccessible until the controller verifies the rules.
If the guard remains active, clients can lose nonprivate forwarding. Check the boot log and the table from the local network.
Do not remove the guard to clear an alarm.

### Session mode and teardown

In `SESSION_MODE=retired`, `stop_service()`, `cleanup()`, `deadman()` and `--teardown` keep household firewall tables active.

If `/etc/surflare/mode.conf` has unrecognized syntax, cannot be read, is non-regular, or is a broken symlink, `_read_session_mode()` resolves `unknown`. Startup fails closed, while `--teardown`, `cleanup()`, `stop_service()`, `deadman()`, and hotplug scripts block destructive table removal and `:10800` loading (`--teardown-all` serves as explicit override). One-shot `--retire-session` requires an already installed `retired` selection and a verified DNS table before stopping the vendor processes or rebuilding policy. It acquires the instance lock and refuses while another watchdog instance is active. It neither changes the installed selection nor provides a shortcut around DNS migration.

For an ordinary full teardown in vendor mode, a missing DNS table needs no mode selection. An existing DNS table is removed only after its ownership is verified under the policy lock. A refused DNS step leaves that table intact but does not prevent removal of independent tables and routing rules; the command still returns nonzero. Retired and explicitly unknown session modes retain the early stop refusal described above. When bypass refresh acquires the policy lock but DNS validation refuses, it leaves the DNS table alone and still reconciles unrelated LAN and forwarding exception sets. A busy or unavailable policy lock defers the entire refresh attempt.

### Dual DNS configuration checks

The router helper can build and check a dual configuration. These functions do not start a resolver or change the installed selection.

- Pass a validated policy with expired overrides removed. The caller must hold the policy lock during readback.
- `render_dual` keeps the two account groups on their assigned local proxies.
- The general group and the `foreign` compatibility group use the same proxy. A committed diversion takes precedence over a manual selection.
- A health change alone does not change the DNS route. An ambiguous domain or a label without an exit stops generation.
- `read_dual_fragment` checks the include path, selected file and domain list. It does not treat an older activation as proof of enrollment.

The resolver reads the domain rules from `selected-exit.conf` (mode `0600`).
The copy in `dns-domain-groups.conf` (mode `0644`) sits beside the policy file. It is for comparison only.
Both files must belong to `root:root` and have one link. Keep domestic upstreams outside the default group.

The dual file adds one cache rule per account suffix before the domain list.
Each rule disables new cache entries and expired answers for that suffix. The comparison file still contains only the nameserver lines.

Repeated account queries cost an upstream lookup. Ordinary queries can reuse unexpired answers in memory.
The root rule blocks expired replies even before the resolver removes the entry.

Start with a clean resolver cache. The dual file disables persistence for the entire resolver.
Do not supply a separate cache file or enable persistence in the site configuration.
Check downstream caches separately.

Only the generated file can define the two proxies and their upstream groups.
Do not add a fallback group. A retry can send an account query through it.

Keep external upstreams out of the default group. Use only the domestic group or bootstrap servers shown in the site example.
Use plain domain names for site rules. Do not override an account suffix or any of its subdomains.
The dual reader rejects extra proxy definitions, conditional groups, client selectors and unsupported listener options.

The reader also rejects unknown directives, host files and lease files. Local records can answer account queries without the assigned proxy.
Before dual enrollment, check the generated configuration for lease imports.

The OpenWrt init script in this repository adds `dnsmasq-lease-file` by default. Set `resolve_local_hostnames` to `0` for the dual resolver.
Keep local hostname resolution separate from the account resolver.

The single-exit enrollment check does not enforce these dual restrictions.

A file match does not prove that a process loaded the configuration or sent a query through the intended exit.
The existing single-exit commands and the laptop service do not select dual operation.

### Separate DNS workers for the two exits

`ResolverRoutes` and `ResolverController` are library interfaces for dual operation in router rule mode.
They do not change the installed services, router global mode or laptop mode.
The combined file above is not a worker configuration.

Use one foreground SmartDNS process per exit. Give each worker its own private listener and only its own `fragment(name)`.
Keep domestic and local resolution separate. Do not let clients reach a worker directly.
The caller must validate the complete configuration and identify the process, listener and loaded fragment for each generation.

For non-domestic queries, call `begin` with the validated question name. The longest matching account suffix selects the fixed exit.
Other queries, including `foreign`, follow the published general route. An unavailable worker has no fallback.
Use `publish` for committed route changes. A change to a worker fragment requires replacement, not a route update.

Use the returned lookup for one `send` and one `reply`. The caller must match the answer to the original question and client.
Each callback must make one nonblocking write or raise an exception. Do not reenter the controller from a callback.
Wait for the answer outside the callback. A general route change cancels pending general lookups but leaves account lookups intact.

On isolation, close admission for that exit and enforce refusal in both directions. Keep the other worker running.
The caller must retire the exact child and its proxy connections. A closed socket alone does not discard queued DNS writes.
An exited child alone does not prove that the proxy released its side of the connection.

Keep protection active while you attach a new worker. Supply two consecutive successful identity observations for that child.
The second must confirm protection and service readiness. Finish the probe connections before release.
The controller checks both kernel TCP tables at attachment and release. It refuses a busy transport or an unreadable inventory.

### Manage the private resolver processes

Use [ResolverProcesses](../router/lib/primary_listeners.py) under the policy writer's lock.
Create one owner for both exits before you change admission. Give `owner.identify` to `ResolverController`.
`ResolverRoutes` rejects an account suffix that cannot fit in a DNS question.
The older combined file format does not enforce this check.

1. Verify the filters before you pass `protected=True`. Block direct client access to the private listeners.
2. Call `owner.start(name, protected=True)` and keep the returned child handle.
   Each foreground process reads its own sealed configuration from standard input.
   The private loopback ports are UDP `16053` for `zoro` and `16054` for `dmit`. Neither uses the public port `6053`.
3. Wait for the listener outside the controller callback. Check the child with `identify` before attachment.
   A successful start does not prove readiness. Do not adopt an existing process.
4. To replace a worker, close admission and verify the filters again. Allow reset packets but not application data.
   Call `owner.retire(controller, name, child, protected=True)` before you start the replacement.
   The owner checks both the socket identity and the process before it closes an established IPv4 loopback client connection.
   It does not close a proxy listener or a connection from another client.
5. Keep admission closed on error. Check the child and both connection endpoints before you retry.
   A busy proxy port prevents attachment even if the previous child exited. Never clear all connections on the port.

Check the target before activation. Use Python 3.9 or later and Linux 5.3 or later.
The owner requires a direct SmartDNS executable at `/usr/sbin/smartdns`, not a loader script.

The constructor checks `os.memfd_create`, file seals with `fcntl.F_ADD_SEALS`, and a socket for Linux diagnostics.
It checks `os.pidfd_open` and `signal.pidfd_send_signal` on its own process with signal zero.
If a check fails, the constructor raises `OSError`. Do not take over DNS.

The checks do not prove permission to stop a child or close a connection.
Verify complete process visibility, access to the child and support for `SOCK_DESTROY` on the target.
The caller still supplies the public listener, traffic filters and protected probes. The installer does not enable this interface.

### Forward non-domestic UDP questions

Use [ResolverEntry](../router/lib/smartdns_exit.py) behind the local forwarder in router rule mode.
Keep the public service on port `6053` and handle local and domestic names separately.
The entry does not create the listener, install a filter or handle TCP.

1. Restrict access to the local forwarder. Bind an unconnected, nonblocking UDP socket to a separate IPv4 loopback port.
2. Pass that socket to `ResolverEntry(listener, controller, address=owner.address)`.
   Use the same trusted owner for `address` and `controller` identification. Do not supply a separate port map.
3. Call `step(wait)` from one event loop. Specify the maximum wait in seconds. The default is zero.
   Keep the listener and its settings unchanged. Call `close()` before you close the listener.

The entry accepts one Internet question with an optional extension record. It discards malformed and unsupported queries.
Use ASCII names with letters, digits, hyphens or underscores in each label.

Each pending query uses its own socket to the selected worker. The entry checks the reply identifier, question and record boundaries.
It restores the client identifier and returns the reply to the original address and port.
The worker handles the answer content. A negative answer is a valid reply.

Each exit has a separate `limit` of 64 pending queries by default. Use an integer from 1 through 256.
The default `timeout` is five seconds from receipt. Use a positive value of at most 30 seconds.

The entry ignores mismatched replies. On refusal, overload or expiry, it attempts one server failure reply (`SERVFAIL`).
It does not repeat an uncertain client write or retry through the other worker.

An entry timeout does not cancel work inside SmartDNS. The worker can retry on its own exit after the client receives a failure.
To isolate an exit, revoke admission and retire that worker under protection as described above.
Closing the entry discards pending replies but leaves the listener and workers with their owners.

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

## Local proxy admission

These requirements apply to the proposed dual-exit router in rule mode.
They do not change the installed services or enable a migration.

Each account uses one authenticated entry for login, refresh, retries and reconnects.
A client must refuse a missing binding. It must not use another account or the default route.
Only an enrolled workload without an account can change exits automatically.

The router must apply one decision to each native port and its independent proxy port.
Check the client address before local acceptance. Reject an anonymous request and credentials for a different entry.
Keep the independent process alive when one exit fails.

- Ordinary loss: refuse new connections. Let active streams finish on the same route. Do not reuse idle connections.
  Apply this rule to local faults and uncertain health after admission. Do not reopen a previously closed path.
- Wrong exit identity: refuse both directions of existing and new connections for that exit.
  Keep other verified routes usable. Remove affected connections from the client pool.
- Expired evidence for one independent entry: close only that entry if the exit still qualifies.
- Global closure: refuse all managed entries and the residential entry. Keep the separate management path available.

For identity recovery, require two consecutive fresh observations of the expected address.
On the second observation, verify protection, listener ownership and service readiness.
Require current confirmation from the pool owner and check that no affected data socket remains.
Keep admission closed throughout the check. A failed check restarts the count.

Only a release callback that returns `True` confirms recovery. Every other result consumes both observations.

If failures overlap, enforce both sets of refusals before you release any of them.
Use a new authenticated connection on the original route. Never replay a request with an unknown outcome.

### Health decisions

The [health component](../router/lib/health_rounds.py) separates family observations from the decision for the whole exit.
After a restart, keep each quarantine and its scope. Set other families to `INITIALIZING`.
Discard previous counts. Keep the local fault flag and open incidents.

Use one confirmation threshold from the validated profile for the whole sequence.

Pass one fresh, authenticated and classified result per round to `FamilyHealth.advance`.
The caller must reject duplicates and stale results. Supply an inconclusive result for a missing round.
A failed or unknown local check takes precedence and sets the local fault flag.
A local fault or inconclusive result resets both counts. Neither confirms an exit failure.

- Cold start, confirmed loss or quarantine: require two consecutive good rounds and verified protection on the second.
  For quarantine of the whole exit, also verify the service and its listeners before release.
- Short failure after committed health: one good round restores health only during uninterrupted suspicion.
  An interruption during suspicion returns the family to `INITIALIZING`.
- During suspicion, refuse new account connections. Existing workload assignments can still apply without a local fault.
  If the diversion target fails, refuse both diverted workloads and services fixed to that target.
  After recovery use that target for both. Do not switch back automatically.

Use the proposed object only after the policy commit succeeds. Otherwise keep the previous object.
Store only the four fields from `record()` in each family record. Keep the suspicion history in memory.

For Zoro, use the family proposal and its `opening_scope`. The caller must also check the independent entry.
For DMIT, never publish two separate family results. Use one `DmitHealth` proposal.

#### DMIT recovery

Supply the committed IPv4 and IPv6 objects and a `frozenset` of open DMIT incident scopes.
Valid scopes are `ipv4` for primary loss, `exit` for identity quarantine and `family:ipv6` for a secondary mismatch.
Call `restart()` on restored records before use. Retain the whole object between successful commits in one process.

Call `advance` once per controller interval with both results and one local check.
Use consecutive positive interval numbers below `2**53`. Reject observations from a different boot before this call.

An old or duplicate interval returns `None`. A gap breaks both streaks. An omitted result means `inconclusive`.
Invalid pairs or classifications raise `ValueError`. Keep admission closed on invalid input.

Pass the independent entry result as `alias` and its final check as `at_publish`.
Use `match`, `identity_mismatch` or `unavailable`. A verified mismatch at either check overrides a local fault.

A verified primary mismatch or independent mismatch immediately closes both families. Keep the independent process alive.
Absence of proof alone closes only the independent entry. It cannot count as a primary success.

Before a protective start, verify refusal in both directions. Refuse SmartDNS traffic on the shared listener throughout exit quarantine.
Permit only authorized probes there. Verify service and socket ownership before probes and release.

A listener alone cannot authorize traffic. Pass `protected=True` only after all checks, including retirement of prior transports.

Require two fresh IPv4 successes. On the second, require protection and `service_ready=True`.
After an independent conflict or restart under exit quarantine, require fresh independent matches in both intervals and at release.
Restore IPv6 at the same time only if it succeeds in both intervals too.

Otherwise restore only IPv4 and keep IPv6 in family quarantine. Retain at most one current IPv6 success.
Require two consecutive IPv6 successes and protection to clear that restriction. Keep dual-family pins closed until both families qualify.
Never change the assigned exit or use a direct fallback.

Use only the aggregate `openings` and `recoveries` tuples. Commit both family records, the local flag and incident changes together.
An inherited IPv6 restriction creates no incident. A later IPv6 mismatch opens one unless it already exists.

Keep a previous IPv6 incident open until IPv6 recovers. Discard failed proposals and their events. Retain refusal on failure.
The caller owns immediate refusal, evidence checks, service control, persistence and alert delivery. The component performs none of these operations.

### Local controller boundary

The [admission worker](../router/lib/local_outlets.py) consumes a validated policy under the controller lock.
It does not run as a service. Call `close` before the first decision and after a failed write.
This arms the independent guard before the main write. Only the caller can remove that guard after verified recovery.
Check the committed rules, including their order, after each write.

Supply both approved pin identifiers with the native ports. Reject unassigned ports in the reserved range.

An unknown write result requires the independent guard and a new closed check. Never retry an uncertain release.

The caller authenticates the pool owner and the final receiver. A challenge alone cannot authenticate either one.
Use fresh listener identities that include the controller, service and configuration generations.
Require the exact port set and a new confirmation on each release attempt.

Invalidate the entry on reload, address change or evidence loss. Reconcile immediately and at each expiry.
Expire each independent result after two qualified probe intervals, measured locally from the challenge.

Call `reconcile(model, dmit=round_result)` even when the policy needs no write.
Pass the live `DmitHealth` result with the matching family records and local fault flag.
Keep the same object for a listener refresh in that interval. Never copy the result into the policy.
The caller must check the boot, owner and generation before each call.

A missing round, an older round or a second object for the same interval cannot authorize the independent entry.
The worker revokes its current and pending proofs. A disagreement with the current family records closes all local entries.

After revocation, require a newer round and a fresh listener confirmation. A match alone cannot open a port.
Use a new worker after a controller restart. Never reset the sequence on an existing worker.

The caller must enforce the same deadline during publication. A later check cannot prevent traffic during a delayed write.
The controller passes `deadlines` to the publisher as pairs of port and absolute local monotonic time in milliseconds.
This includes each independent entry that stays open. Never start a new interval when the write completes.

Before you expose an entry, verify independent expiry protection for both directions through the whole write.
An expired entry must refuse traffic even when the writer stalls. Return `True` only after verified readback within the deadline.
Do not activate this component without the full policy writer, authenticated adapters and an independent guard.

#### Independent entry expiry

The [proxy owner](../router/lib/outlet_writer.py) adds a refusal check for the three independent entries in router rule mode.
It does not grant access. The main policy still controls admission. Neither laptop mode nor router global mode uses this worker.

1. Hold the controller lock and call `close` with the main publisher. Keep the independent guard active.
2. Create one `OutletWriter` with that publisher, the same policy and the same monotonic clock.
   Its `nft` adapter must raise on failure or an unknown result. Bound each call outside the event loop.
3. Call `start()` once. The proxy owner creates a closed `inet proxy_egress_expiry` table. Never adopt an existing table.
   Only the proxy owner writes that table. Keep it separate from all policy and emergency batches.
4. Set the admission worker's `publish` to the writer itself. Serialize all changes. Verify both tables before guard removal.

The writer reserves 300 milliseconds for a new timer. Refresh results before that margin.
It subtracts 250 milliseconds from the remaining lifetime and starts each timer without a rule reference.
It rejects an insertion that takes 200 milliseconds or more. The other 50 milliseconds cover kernel timer rounding.
Qualify that bound and the timer format on the target kernel before use.

The writer verifies the new timers before it switches both directions in one transaction.
An unchanged deadline keeps its original timer. A renewal requires a live old timer.

After a gap or an owner change, close the affected entry. Retire its old connections before release.
For DMIT, require a newer live round too. Healthy entries keep their own deadlines.

Verify the rules after the switch and again after the main write. Check the time after the last reply.
On uncertainty, keep the guard active and discard the writer. Repeat closed acquisition before use.
The service owner must remove any old expiry table under verified protection before a new start.

### Dual primary startup

The [listener worker](../router/lib/primary_listeners.py) checks two router rule mode services before startup.
It does not change the single-exit service, laptop mode or router global mode.
The installer does not activate this worker or the [dual service template](../router/services/procd/dual-primary).

The dual release requires two regular copies of the template at the canonical paths below.
Do not replace the standalone service on a running router.

- `/etc/init.d/zoro-xray`: start link `S96zoro-xray` and interface `wan`.
- `/etc/init.d/dmit-xray`: start link `S97dmit-xray` and interface `lan`.

Run `enable` and `disable` only through the service files in `/etc/init.d/`.
The template rejects these actions through the links in `/etc/rc.d/`.

The links set the boot order. In dual mode, boot and reload exit before the service manager opens a definition.
This also applies when the controller lock is free.
An empty replacement can remove a live instance.

The worker calls start for each required primary to publish `instance1` and its interface trigger.
The controller must reconcile missing services. A trigger alone cannot start either primary.

The worker sets `DUAL_PRIMARY_START` to the chosen name for the start helper only.
This selector prevents accidental starts. It does not authenticate a privileged caller or prove that protection is active.
The controller must verify its caller and the protection rules.

Verify the installed units before use. Do not mix standalone and dual units.

The template rejects plain start, restart and trace. Stop and shutdown remain service manager operations.
After publication, the service manager can restart a failed instance. Verify its new identity before use.

Before a Zoro start, the controller must set `/etc/zoro-exit.requested` to the exact bytes `on\n`.
Use a regular file with one link, owner and group zero and mode `0644`.
The Zoro helper uses `/usr/bin/python3` to check this file.
The DMIT service does not read this file.

Use one `PrimaryListeners(policy)` object with the approved `LocalOutlets` inventory and one native pin per exit.
Keep its configuration unchanged. Do not reuse the object across controller restarts.

- `zoro-xray`: Use transparent port `7895`, loopback port `7890` and the Zoro native port.
- `dmit-xray`: Use transparent port `7896`, loopback port `7891` and the DMIT native port.

Bind each authenticated proxy only to the router address on the local network.
Remove port 7892 from both primary configurations. Leave the separate proxy service alone.

1. Hold the controller lock. Verify the refusal rules and keep traffic closed during startup.
   Verify the approved files, secrets and endpoints separately. Serialize calls in a bounded worker outside the event loop.
2. Call `start(name, protected=True)` for the required exit. Use `zoro` or `dmit`.
   The worker checks both files, runs both Xray configuration tests and checks current socket ownership.
   It requests `start` for only that service. It never requests a restart or a reload.
3. Track the returned process and reap its group within the service deadline.
   A zero exit status does not prove that the service started.
4. Call `verify(name)` for a fresh sample before probes and before release.
   Compare the returned bytes across the operation. Discard earlier evidence after a change.
   On any error, timeout or missing result, keep the affected route closed.

The sample identifies the configuration, process and listening sockets. It does not authorize traffic.
The worker needs a complete process view and both address families.
A port can have two listening sockets. A single socket can also have two holders.

Start from stopped services under protection. The worker cannot adopt an unknown configuration after a controller restart.
Do not stop a healthy service to satisfy this check. Use the separate maintenance procedure for a controlled handoff.
Check the final exit and address family separately. The listener check does not prove transparent delivery.

### Isolated verification

Use synthetic identities, independent proxy processes and private receivers.
Verify the destination and observed source of each marker, not just the local port.
Establish separate streams for each direction. Exchange data before quarantine.
Test the client first on one stream and the proxy first on the other.

Require zero new payload at the opposite endpoint and a reset or end of stream at the sender.
A timeout alone proves neither refusal nor retirement.
Test each direction with a silent connection. After the temporary filter stops, verify delivery of the original byte.

The private expiry tests use the proxy owner with real kernel timers.
Check new connections and both directions while the writer waits.
Keep one entry open while another reopens. Require refusal by each deadline.
When the first entry expires, the second must still carry data.

The tests simulate the initial age of each result. The other test adapters simulate the deadlines.
This does not install an expiry mechanism on the router.

Keep a third connection silent until recovery. Its previous session must not resume.
Verify that a healthy sibling stream still carries data. Test the emergency guard with the main table still open.

Repeat with only the return filter absent in a private copy.
The proxy-first case must detect the delivered byte. Restore the filter and repeat the test.

Run [the private launcher](../tests/run_xray_outlets.py) on a disposable Linux test host.
It needs a system Python with namespace support, Bubblewrap, Xray, nftables and the iproute2 tools.
Use the unified control group hierarchy (`cgroup v2`). Bind the test and limit its quota to one processor.
Limit memory to two gibibytes and the task count to 64. Disable swap for this group.

Run as an ordinary user with this command. Replace the example path with a trusted Xray executable.

```sh
timeout -k 5s 60s python3 -IBS tests/run_xray_outlets.py /path/to/xray
```

Run the primary service checks separately under the same limits:

```sh
timeout -k 5s 60s python3 -IBS tests/run_xray_outlets.py --primaries /path/to/xray
```

The primary suite needs BusyBox with the ash shell at `/usr/bin/busybox`.
It also uses `basename`, `readlink`, `ln`, `env`, `flock` and `tr` in `/usr/bin`.

These tests use real Xray processes and two private receivers.
The boot checks run the pinned OpenWrt shell scripts and record service definitions on a substitute bus.
The test starts both commands from these definitions. The bus reports the resulting process identifiers.
This does not test the service manager daemon or its restart behavior.

Run the separate early boot checks under the same limits:

```sh
timeout -k 5s 60s python3 -IBS tests/run_xray_outlets.py --boot /path/to/xray
```

The early boot suite uses these tools in `/usr/bin`:

- `busybox` with ash, `bash`, `awk`, `grep`, `stat`, `jq`, `flock` and `timeout`
- `cat`, `chmod`, `cmp`, `mkdir`, `mv`, `readlink` and `sleep`

It checks local port access before, during and after protection. It also checks recovery and watchdog ownership changes.
The management and name service checks exchange bytes. They do not validate the application protocols.

The launcher requires private namespaces, an empty firewall and no default route before it creates a test network.
It uses the system libraries in `/usr/lib64`. The two tunnel entries use local stand-ins.
A local receiver test cannot qualify client selection, public addresses, field timing or the installed router image.
Do not run fault tests on a production network.

## Related Documentation

- [Main Repository README](../README.md)
- [Architecture Diagrams Index](architecture/README.md)
- [Observability, DNS Guard, and Alerting](observability-and-recovery.md)
- [Operations, Atomic Deployment, and Constraints](operations-and-deployment.md)
- [Legacy Router Setup Notes](../router/README.md)
- [zoro-exit CLI Implementation](../router/zoro-exit)
- [Locked Write Inventory Gate](../scripts/check-nft-locked-writes.sh)
- [Zoro Uplink Alert Contract Test](../tests/test_zoro_uplink_alert.sh)
