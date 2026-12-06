"""Exercise the shipped DNS writer and bypass refill with native packets."""

import fcntl
import json
import os
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

LAN = ("192.0.2.1", "2001:db8:1::1")
CLIENT = ("192.0.2.2", "2001:db8:1::2")
OTHER = ("192.0.2.3", "2001:db8:1::3")
UPLINK = ("198.51.100.1", "2001:db8:2::1")
WAN = ("198.51.100.2", "2001:db8:2::2")
LAN_REPLY = ("203.0.113.10", "2001:db8:3::10")
WAN_REPLY = ("203.0.113.20", "2001:db8:3::20")
CLIENT_MAC = "02:00:00:00:00:02"
MODE = Path("/etc/surflare/mode.conf")
LEASES = Path("/tmp/dhcp.leases")
BYPASS = Path("/etc/surflare/bypass-macs.conf")


def cmd(*args, check=True, data=None):
    result = subprocess.run(args, input=data, capture_output=True, text=True,
                            timeout=18, check=False)
    if check and result.returncode:
        raise RuntimeError(f"{args}: exit {result.returncode}: {result.stderr.strip()}")
    return result


def start(stack, *args):
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)

    def reap():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

    stack.callback(reap)
    return proc


def wait_for(proc, ready):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and proc.poll() is None:
        if ready():
            return
        time.sleep(0.03)
    raise RuntimeError(f"actor {proc.args!r} not ready, exit={proc.poll()}")


def namespace(stack):
    actor = start(stack, "unshare", "--net", "sleep", "120")
    ns_path = Path(f"/proc/{actor.pid}/ns/net")
    current = os.readlink("/proc/self/ns/net")
    wait_for(actor, lambda: os.readlink(ns_path) != current)
    return str(actor.pid)


def net(pid):
    return ("nsenter", "--net", "--target", pid)


def addresses(prefix, iface, pair):
    cmd(*prefix, "ip", "link", "set", iface, "up")
    cmd(*prefix, "ip", "addr", "add", f"{pair[0]}/24", "dev", iface)
    cmd(*prefix, "ip", "-6", "addr", "add", f"{pair[1]}/64", "dev", iface, "nodad")


def connect(pid, iface, at_router, at_peer, *, bridge=None, mac=None):
    peer = net(pid)
    cmd("ip", "link", "add", iface, "type", "veth", "peer", "name", "peer")
    cmd("ip", "link", "set", "peer", "netns", pid)
    if bridge:
        cmd("ip", "link", "set", iface, "master", bridge)
        cmd("ip", "link", "set", iface, "up")
    else:
        addresses((), iface, at_router)
    if mac:
        cmd(*peer, "ip", "link", "set", "peer", "address", mac)
    cmd(*peer, "ip", "link", "set", "lo", "up")
    addresses(peer, "peer", at_peer)
    for gateway in at_router:
        cmd(*peer, "ip", "route", "add", "default", "via", gateway, "dev", "peer")


def resolver(stack, prefix, label, addresses, replies):
    log = Path(f"/tmp/{label}.log")
    proc = start(
        stack, *prefix, "dnsmasq", "--no-daemon", "--no-hosts", "--no-resolv",
        "--bind-interfaces", "--user=root", "--group=root", "--log-queries",
        f"--log-facility={log}", f"--listen-address={','.join(addresses)}",
        *(f"--address=/dns-lab.invalid/{answer}" for answer in replies),
    )
    wait_for(proc, lambda: log.is_file() and "started," in log.read_text())
    return log


def probe(client, phase, targets, log, source, allowed, replies):
    passed = []
    for idx, family in enumerate((4, 6)):
        for transport in ("udp", "tcp"):
            for rr, answer in zip(("A", "AAAA"), replies, strict=True):
                label = f"{phase}-v{family}-{transport}-{rr.lower()}"
                question = f"{label}.dns-lab.invalid."
                reply = cmd(
                    *client, "/fixture-dig", "-r", f"-{family}", "-b", source[idx],
                    f"@{targets[idx]}", question, rr, "+short", "+time=1", "+tries=1",
                    "+tcp" if transport == "tcp" else "+notcp", check=False,
                )
                delivered = any(question[:-1] in line for line in log.read_text().splitlines())
                wanted = allowed if isinstance(allowed, bool) else allowed[idx]
                if wanted:
                    ok = reply.returncode == 0 and reply.stdout.strip() == answer and delivered
                else:
                    ok = reply.returncode == 9 and not delivered
                print(f"{'PASS' if ok else 'FAIL'}: {label}: rc={reply.returncode} "
                      f"receiver={delivered} expected_receiver={wanted}", flush=True)
                if not ok:
                    print(f"  dig: {reply.stdout.strip()} {reply.stderr.strip()}", flush=True)
                passed.append(ok)
    return all(passed)


def tables():
    result = json.loads(cmd("nft", "-j", "list", "tables").stdout)
    return {entry["table"]["family"] for entry in result["nftables"]
            if "table" in entry and entry["table"]["name"] == "dns_enforce"}


def dns_table(family):
    reply = cmd("nft", "-j", "list", "table", family, "dns_enforce", check=False)
    if reply.returncode:
        return None
    return json.loads(reply.stdout)


def run_watchdog(functions):
    return cmd(
        "bash", "-c", f'. /repo/surflare_watchdog.sh --source-only\n{functions}', check=False,
    )


def report(label, result):
    print(f"{'PASS' if result else 'FAIL'}: {label}", flush=True)
    return result


def select_mode(mode, session):
    MODE.write_text(f'MODE="{mode}"\nSESSION_MODE="{session}"\n', encoding="ascii")


def clear_dns_tables():
    for family in tables():
        cmd("nft", "delete", "table", family, "dns_enforce")


def writer_boundaries():
    checks = []
    clear_dns_tables()
    select_mode("rule", "retired")
    with Path("/var/lock/zoro-exit.lock").open("a") as holder:
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = run_watchdog("_ensure_dns_enforce")
        checks.append(report("contended writer returns an error without a table",
                             result.returncode != 0 and not tables()))
    for family in ("inet", "ip", "ip6"):
        clear_dns_tables()
        cmd("nft", "add", "table", family, "dns_enforce")
        cmd("nft", "add", "chain", family, "dns_enforce", "site_owned")
        before = dns_table(family)
        result = run_watchdog("_ensure_dns_enforce")
        checks.append(report(f"unowned {family} table is preserved and reported",
                             result.returncode != 0 and tables() == {family}
                             and dns_table(family) == before))
    for family in tables():
        cmd("nft", "delete", "table", family, "dns_enforce")
    for body in ('MODE=rule\n', 'SESSION_MODE=retired\n', 'MODE=rule\nSESSION_MODE=unknown\n',
                 'MODE=rule\nSESSION_MODE=surflare\nSESSION_MODE=retired\n'):
        MODE.write_text(body, encoding="ascii")
        result = run_watchdog("_ensure_dns_enforce")
        checks.append(report(f"bad selection {body.splitlines()!r} writes nothing",
                             result.returncode != 0 and not tables()))
        for family in tables():
            cmd("nft", "delete", "table", family, "dns_enforce")
    select_mode("rule", "surflare")
    result = run_watchdog("printf 'MODE=rule\\nSESSION_MODE=retired\\n' >\"$MODE_CONF\"\n"
                          "_ensure_dns_enforce")
    checks.append(report("changed selection does not use a stale daemon plan",
                         result.returncode != 0 and not tables()))
    for family in tables():
        cmd("nft", "delete", "table", family, "dns_enforce")
    return checks


def lifecycle_boundaries():
    checks = []
    watchdog = "/repo/surflare_watchdog.sh"
    # Unlike the empty sandbox /etc used above, an installed system can
    # supply names for the very same protocol numbers in nft JSON.
    Path("/etc/protocols").write_text("tcp 6 TCP\nudp 17 UDP\n", encoding="ascii")
    for mode, session, family in (("rule", "surflare", "ip"),
                                  ("global", "retired", "inet")):
        select_mode(mode, session)
        cmd("nft", "add", "table", "inet", "site_keep")
        install = run_watchdog("_ensure_dns_enforce")
        before = dns_table(family)
        installed = before is not None and tables() == {family}
        checks.append(report(f"{session} writer verifies its table with /etc/protocols",
                             install.returncode == 0 and installed))
        ensure = run_watchdog("_ensure_dns_enforce")
        checks.append(report(f"{session} repeated ensure retains the same DNS objects",
                             installed and ensure.returncode == 0 and dns_table(family) == before))
        if session == "retired":
            stop = cmd("bash", watchdog, "--teardown", check=False)
            checks.append(report("ordinary retired stop retains the installed DNS table",
                                 stop.returncode == 0 and dns_table(family) == before))
        uninstall = cmd("bash", watchdog, "--teardown-all", check=False)
        checks.append(report(f"full {session} teardown removes its DNS table and preserves site table",
                             uninstall.returncode == 0 and not tables()
                             and cmd("nft", "list", "table", "inet", "site_keep").returncode == 0))
        clear_dns_tables()
        cmd("nft", "delete", "table", "inet", "site_keep")

    select_mode("global", "retired")
    cmd("nft", "add", "table", "inet", "dns_enforce")
    cmd("nft", "add", "chain", "inet", "dns_enforce", "site_owned")
    before = dns_table("inet")
    marker = Path("/run/surflare_watchdog.storm_cool_until")
    marker.touch()
    retire = cmd("bash", watchdog, "--retire-session", check=False)
    checks.append(report("retire-session refuses DNS conflict before clearing the recovery marker",
                         retire.returncode != 0 and marker.exists()
                         and tables() == {"inet"} and dns_table("inet") == before))
    # A full teardown is explicit, but does not own an unrelated DNS table.
    select_mode("rule", "surflare")
    cmd("nft", "add", "table", "ip", "dns_enforce")
    cmd("nft", "add", "chain", "ip", "dns_enforce", "site_owned")
    cmd("nft", "add", "table", "inet", "killswitch")
    before = {family: dns_table(family) for family in ("ip", "inet")}
    uninstall = cmd("bash", watchdog, "--teardown-all", check=False)
    checks.append(report("full teardown preserves conflicting DNS and reports incomplete cleanup",
                         uninstall.returncode != 0 and tables() == set(before)
                         and all(dns_table(family) == snapshot for family, snapshot in before.items())
                         and cmd("nft", "list", "table", "inet", "killswitch",
                                 check=False).returncode != 0))

    clear_dns_tables()
    cmd("nft", "delete", "table", "inet", "killswitch", check=False)
    cmd("nft", "add", "table", "inet", "killswitch")
    cmd("nft", "add", "chain", "inet", "killswitch", "forward",
        "{ type filter hook forward priority 0; policy drop; }")
    MODE.write_text('MODE="rule"\n', encoding="ascii")
    stop = cmd("bash", watchdog, "--teardown", check=False)
    checks.append(report("ordinary stop with no DNS table cleans up despite missing session mode",
                         stop.returncode == 0 and not marker.exists()
                         and cmd("nft", "list", "table", "inet", "killswitch",
                                 check=False).returncode != 0))
    select_mode("rule", "surflare")
    install = run_watchdog("_ensure_dns_enforce")
    if install.returncode != 0:
        raise RuntimeError("could not prepare lock-contention control")
    before = dns_table("ip")
    cmd("nft", "add", "table", "inet", "killswitch")
    cmd("nft", "add", "table", "inet", "site_keep")
    for family in ((), ("-6",)):
        for _ in range(2):
            cmd("ip", *family, "rule", "add", "fwmark", "0x1", "lookup", "100")
    with Path("/var/lock/zoro-exit.lock").open("a") as holder:
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        started = time.monotonic()
        stop = cmd("bash", watchdog, "--teardown", check=False)
        checks.append(report("contended DNS step does not block independent teardown",
                             stop.returncode != 0 and time.monotonic() - started < 10
                             and dns_table("ip") == before
                             and cmd("nft", "list", "table", "inet", "killswitch",
                                     check=False).returncode != 0))
        for family in ((), ("-6",)):
            rows = json.loads(cmd("ip", *family, "-j", "rule", "show").stdout)
            checks.append(report(f"teardown drains independent routing rules {family}",
                                 not any(r.get("fwmark") == "0x1" for r in rows)))
        checks.append(report("contended cleanup keeps unrelated site tables",
                             cmd("nft", "list", "table", "inet", "site_keep").returncode == 0))
    retry = cmd("bash", watchdog, "--teardown", check=False)
    checks.append(report("teardown retry removes the previously locked DNS table",
                         retry.returncode == 0 and not tables()))
    with Path("/var/lock/zoro-exit.lock").open("a") as holder:
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        stop = cmd("bash", watchdog, "--teardown", check=False)
        checks.append(report("empty final inventory does not erase a refused DNS step",
                             stop.returncode != 0 and not tables()))
    cmd("nft", "delete", "table", "inet", "site_keep")
    return checks


def main():
    if os.readlink("/proc/self/ns/net") == os.environ["HOST_NET"]:
        raise RuntimeError("refusing to touch the host network namespace")
    links = json.loads(cmd("ip", "-j", "link", "show").stdout)
    if [link["ifname"] for link in links] != ["lo"] or cmd("ip", "route").stdout:
        raise RuntimeError("unexpected links or routes in the private namespace")
    MODE.parent.mkdir()
    Path("/var/lock").mkdir()
    Path("/etc/passwd").write_text("root:x:0:0:root:/:/bin/bash\n", encoding="ascii")
    Path("/etc/group").write_text("root:x:0:\n", encoding="ascii")
    Path("/etc/openwrt_release").write_text("DISTRIB_ID=OpenWrt\n", encoding="ascii")
    Path("/dev/kmsg").touch()
    cmd("ip", "link", "set", "lo", "up")
    cmd("ip", "link", "add", "br-lan", "type", "bridge")
    addresses((), "br-lan", LAN)
    for knob in ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"):
        Path(knob).write_text("1\n", encoding="ascii")

    checks = []
    with ExitStack() as stack:
        client_pid, other_pid, wan_pid = (namespace(stack) for _ in range(3))
        connect(client_pid, "lan0", LAN, CLIENT, bridge="br-lan", mac=CLIENT_MAC)
        connect(other_pid, "lan1", LAN, OTHER, bridge="br-lan")
        connect(wan_pid, "wan", UPLINK, WAN)
        client = net(client_pid)
        # Finish neighbor discovery before timing queries or taking receiver logs.
        for prefix in (client, net(other_pid), ()):
            for target in WAN:
                cmd(*prefix, "ping", "-n", "-c", "1", "-W", "4", target)
        lan_log = resolver(stack, (), "lan-dns", LAN, LAN_REPLY)
        wan_log = resolver(stack, net(wan_pid), "wan-dns", WAN, WAN_REPLY)
        if not probe(client, "no-policy", WAN, wan_log, CLIENT, True, WAN_REPLY):
            raise RuntimeError("external receiver control failed before policy installation")

        for mode, session, expected in (("rule", "surflare", "ip"), ("global", "retired", "inet")):
            select_mode(mode, session)
            clear_dns_tables()
            result = run_watchdog("_ensure_dns_enforce")
            checks.append(report(f"{session} writer returned zero: {result.stderr.strip()}", result.returncode == 0))
            checks.append(report(f"{session} selected {expected} only (got {sorted(tables())})", tables() == {expected}))
            checks.append(probe(client, f"{session}-local", LAN, lan_log, CLIENT, True, LAN_REPLY))
            checks.append(probe(client, f"{session}-external", WAN, wan_log, CLIENT,
                                (False, session == "surflare"), WAN_REPLY))

        cmd("nft", "-f", "/repo/router/global/surflare-lan-tproxy.nft")
        # Test the bypass source refill separately from the LAN proxy classifier.
        cmd("nft", "delete", "chain", "inet", "sw_lan_tproxy", "prerouting")
        BYPASS.write_text(f"{CLIENT_MAC}\n", encoding="ascii")
        LEASES.write_text(f"0 {CLIENT_MAC} {CLIENT[0]} dns-lab *\n", encoding="ascii")
        stable = time.time() - 5
        os.utime(LEASES, (stable, stable))
        cmd("ip", "-6", "neigh", "replace", CLIENT[1], "lladdr", CLIENT_MAC,
            "nud", "reachable", "dev", "br-lan")
        result = run_watchdog("_reconcile_bypass_ipv4 && _reconcile_bypass_ipv6")
        checks.append(report(f"retired bypass refill returned zero: {result.stderr.strip()}", result.returncode == 0))
        checks.append(probe(client, "retired-bypass", WAN, wan_log, CLIENT, True, WAN_REPLY))
        checks.append(probe(net(other_pid), "retired-unlisted", WAN, wan_log, OTHER,
                            False, WAN_REPLY))
        BYPASS.write_text("# No bypass devices\n", encoding="ascii")
        result = run_watchdog("_reconcile_bypass_ipv4 && _reconcile_bypass_ipv6")
        checks.append(report("retired bypass revocation completed", result.returncode == 0))
        checks.append(probe(client, "retired-revoked", WAN, wan_log, CLIENT, False, WAN_REPLY))
        checks.extend(writer_boundaries())
        checks.extend(lifecycle_boundaries())

    print(f"DNS policy results: {sum(checks)}/{len(checks)} groups passed", flush=True)
    return 0 if all(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
