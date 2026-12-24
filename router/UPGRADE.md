# Upgrading the router across a major version

A reboot keeps everything. A minor sysupgrade keeps what `/etc/sysupgrade.conf`
and `/lib/upgrade/keep.d/*` name. A major version jump is usually flashed clean,
and then every file this repository owns has to be put back deliberately. This
is the order that was verified on 2026-10-25, written down because the day of
the upgrade is the worst day to rediscover it.

## Before flashing

1. `scripts/surflare_upgrade_audit.sh` -- every installed file must read
   `kept`. Anything reading `WOULD-BE-LOST` disappears.
2. `scripts/capture_surflare_config.sh` -- snapshot the live config. The tree
   is the source of truth for the files it installs; it is not a backup of
   `/etc/config/network`, `/etc/config/sqm` or `/etc/smartdns`.
3. Note the current values so the comparison after the flash means something:

   ```sh
   . /etc/openwrt_release; echo "$DISTRIB_DESCRIPTION"
   uname -r
   cat /sys/class/net/eth0/queues/rx-0/rps_cpus
   sysctl -n net.core.netdev_max_backlog
   uci get network.@globals[0].packet_steering
   ```

## After flashing

1. `scripts/surflare_reinstall_router.sh` -- installs every file listed in
   `scripts/installed-files.list` at its destination with its mode, enables the
   router init scripts, restores the cron entries and the sysupgrade keep
   entries, applies the backlog and asserts the receive spread. `/usr/bin/zoro-exit`
   is a CLI and is not enabled at boot; its companion `/etc/init.d/zoro-xray`
   service is enrolled at `S96` and gates instance publication on the requested
   state, without waiting for WAN readiness. Requested `off` keeps the instance
   stopped. `install.sh` and `scripts/surflare_reinstall_router.sh` enroll the
   service unconditionally; the request gates instance publication, not boot-link
   creation. `/etc/zoro-n100-primary.json` and `/usr/local/bin/xray` are site
   payload and must be restored separately before `zoro-exit on`. The reinstall
   preserves every path in `scripts/zoro-keep-paths.list` -- the service script,
   the `S96` boot link, the requested-state file, the client config, the Xray
   binary and `/usr/bin/zoro-exit` -- in `/etc/sysupgrade.conf`, and
   `scripts/surflare_upgrade_audit.sh` checks the same inventory, which also
   carries `/etc/surflare/` because a bundle deploy turns `/etc/init.d/zoro-xray`
   into a symlink through it. After an upgrade confirm both links resolve
   (`test -e "$(readlink -f /etc/init.d/zoro-xray)"` and `test -e /etc/rc.d/S96zoro-xray`),
   since a present but dangling link satisfies the audit.
   An existing box keeps running the definition procd registered at boot until
   the service is re-registered. Two things have to be true before that is worth
   doing, and neither is checked by anything:
   - `/etc/zoro-exit.requested` must read `on`. The new unit gates instance
     publication on that file, so on a box whose old unit ran without it (the
     pre-change service was request-blind), `reload` publishes nothing
     and stops nothing (the already running old instance keeps serving until a
     restart or reboot), so a port check right after `reload` can look healthy
     and the box only drops to Surflare at the next restart or reboot. Read the file first; if it is absent, contains `off`, or is
     unreadable/corrupt (empty, partial, or a symlink), settle it before
     continuing: run `zoro-exit off` (replaces the record atomically) or, if
     the intended switch is `on`, `zoro-exit on --force`, and observe it
     succeed. With managed SmartDNS, plain `zoro-exit on` also refuses a record whose value is unknown (on unmanaged DNS it overwrites a corrupt regular file).
   - The instance name is not a concern: procd names the first instance of a
     service `instance1` even when the script does not, so `stop instance1`
     addresses the old instance too.
   Then re-register with `/etc/init.d/zoro-xray reload`, which republishes under
   the existing request without probing the uplink, or reboot. A `reload` that
   meets a running `off` (which holds the shared policy lock) publishes nothing
   and logs nothing, so run it again once the switch has settled. Do not use `off`
   then `on` for this: `on` probes the uplink, and after `off` the prior request is
   `off`, so a failed probe restores `off` and removes this attempt's forwarding
   and listener, leaving a box whose request is `off` and whose later boots
   publish nothing.
   Confirm with `zoro-exit status` (`mode=on`, `xray_listening=yes`, `order=ok`)
   and `netstat -ltn | grep 7895`. The `:10800` check in the health list below is
   the Surflare port and stays green whether or not Zoro is running.
2. `scripts/surflare_drift_check.sh` -- every file must read `match`.
3. `scripts/surflare_upgrade_audit.sh` -- the new box must keep them next time.
4. Health: `/etc/init.d/surflare-watchdog status`, `nft list tables`,
   `netstat -ltn | grep 10800`, `netstat -ltn | grep 7895`, `zoro-exit status`,
   egress country, `dmesg | grep -i error`. The `:10800` listener belongs to
   Surflare and answers whether or not Zoro is up, so it cannot stand in for the
   `:7895` check.

## Recovering an incomplete direct-file reinstall

The reinstall tool copies files in place; it does not create a bundle release,
backup or rollback snapshot. A copy or chmod failure exits nonzero before
service enrolment and restart, but files already copied remain changed.
Enrolment can also partially succeed, and a failed restart does not prove that
no service started. `--no-restart` skips only the watchdog restart, not
service enrolment, cron changes or the tuning commands.

Keep the failure output and identify the first `MISSING IN TREE` or `FAILED`
line. Restore the missing local payload or resolve the reported remote copy,
permission or service failure. From the same complete checkout, repeat the
reinstall with the same explicit `--remote` and `--mode`, adding `--no-restart`.
Proceed only when it exits zero and the drift check for that host and mode
reports every listed file as `match`. Until then, do not manually start or
restart the watchdog or treat the partial file set as usable. After those
checks, use the authorized restart and health checks for the installed session
mode; the legacy port-10800 check above applies to vendor mode only.

Bundle `--rollback` cannot undo direct file copies. Reverting a direct install
requires a complete known-good source version and the same reinstall/check
sequence; retain site-specific configuration separately as described above.

## Selected-exit SmartDNS enrollment

Installing the selected-exit helper does not change an existing resolver
configuration. Keep `/etc/smartdns` and its UCI settings as site data, not as
files to replace from this repository. The controller manages only
`/etc/smartdns/selected-exit.conf` and its runtime activation record.

Before enrollment, back up the actual UCI file, rendered root configuration
and complete include tree. Check that the root includes `custom.conf` exactly
once and that the custom file includes `selected-exit.conf` exactly once,
outside any query-rule group. Remove competing default upstreams from the
rendered and included files. Domestic and bootstrap upstreams must remain
excluded from the default group. Use `serve-expired no`; the template preserves
the domestic domain lists, local rules and nftset writers. Confirm the system
CA bundle is readable and parses as certificates. Symlinks and symlink chains
are accepted when their final target is a readable regular CA bundle; a missing
target or invalid certificate data is refused before changing the fragment.
The target need not live under `/etc/ssl`. Check the loaded SmartDNS version
and the local proxy listeners before activating the new configuration.

The explicit requested state selects the foreign resolver transport:

| Session mode | Requested state | Foreign upstreams |
| --- | --- | --- |
| surflare or retired | on | Cloudflare and Google DoH through Zoro SOCKS on 7890 |
| surflare | off or unset | The same DoH providers through Surflare diagnostic SOCKS on 10808 |
| retired | off or unset | No default foreign upstream; domestic and local rules remain |

An unset request stays unset. Unknown request or session values refuse a
managed transition, including forced off. There is no uplink-driven fallback.
Both providers share one proxy, so their transport can fail together; parallel
queries do not establish agreement between their answers. Fixed host IPs avoid
bootstrap recursion without disabling TLS server-name or certificate checks.

Explicit on/off activation restarts and verifies SmartDNS, flushes dnsmasq,
and binds the resulting configuration, CA and process instances to an
activation record. Off activates the replacement DNS path before deleting
Zoro routes or stopping Xray. A failed activation retains the listener and
reports failure. Ensure does not restart DNS; it reports a DNS handoff to the
watchdog's bounded recovery controller. A lost or changed activation record
requires verified activation, not a healthy-old-process shortcut. Invalid
configuration and exhausted recovery have separate alert cooldowns.

Last-good recovery excludes the generated fragment and derives it again from
the current request. An older snapshot that removes enrollment or restores
competing default upstreams is refused without rewriting the live files.
Verify actual LAN answers separately from an explicit remote-resolver probe;
a successful UDP transaction without a matching address answer is not a
successful resolution. Production enrollment and any associated restart still
require a separately authorized maintenance action.

## What a major jump changes that a minor one does not

- **The packet steering implementation.** With `packet_steering=0` the 24.10
  script takes a do-nothing branch and writes no queues, which is why our value
  survives interface events. A later version may write zeros unconditionally.
  The tell is the frequency of `re-asserted` lines:

  ```sh
  logread | grep -c 'rps-wan: re-asserted'
  ```

  A handful per day is a driver reset. One after every link event means the
  steering script now clears our value and the re-assert is doing all the work.
- **Interface names and queue counts.** RPS is addressed as
  `/sys/class/net/eth0/queues/rx-0`; a renamed port or a different queue layout
  makes the assert a silent no-op. It already exits quietly when the path is
  missing, so check the value, not the exit code.
- **Kernel and driver.** A new igc build may reset the queue attributes more or
  less often than 6.6.144 does. `/sys/class/net/eth0/carrier_changes` and the
  re-assert count together describe how often the setting is lost.
- **The binaries we ship.** `/usr/bin/surflare-proxy.real` is a static Go
  binary (`ldd` reports "Not a valid dynamic program"), so a musl or OpenSSL
  bump does not break it. `/usr/bin/surflare` and the scripts in
  `/usr/local/sbin` are shell, so a busybox change can.

## The one check that only this window provides

The receive spread has never been observed coming back on its own at boot: the
box has been up since 18 October and the hook was written on the 25th. The
first boot after the upgrade is the first chance to see it. Read
`/sys/class/net/eth0/queues/rx-0/rps_cpus` and
`logread | grep rps-wan` immediately after the box comes up, before the cron
entry can hide the answer.
