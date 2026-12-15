"""Observe the shipping boot timer in a fresh, disconnected Linux network stack."""

import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
INPUTS = {
    "bootlock": ROOT / "router/services/procd/surflare-bootlock",
    "watchdog": ROOT / "surflare_watchdog.sh",
    "lab": HERE / "boot_handoff_lab.sh",
}
ARMS = {"vendor": True, "pre-remove": True, "pre-publish": False}
SYSTEM_PATH = "/usr/bin:/usr/sbin:/bin:/sbin"


def require(check, reason):
    if not check:
        raise ValueError(reason)


def sandbox(host_net):
    args = [
        shutil.which("bwrap", path=SYSTEM_PATH),
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--uid",
        "0",
        "--gid",
        "0",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "CAP_NET_ADMIN",
        "--ro-bind",
        "/usr",
        "/usr",
        "--tmpfs",
        "/usr/local",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]
    for name in ("bin", "sbin", "lib", "lib64"):
        path = Path("/") / name
        if path.is_symlink():
            args += ["--symlink", os.readlink(path), str(path)]
        elif path.is_dir():
            args += ["--ro-bind", str(path), str(path)]
    for path in ("/etc", "/tmp", "/run", "/var"):
        args += ["--tmpfs", path]
    for name, path in INPUTS.items():
        args += ["--ro-bind", str(path), "/cold/" + name]
    return args + [
        "--clearenv",
        "--setenv",
        "PATH",
        SYSTEM_PATH,
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "LC_ALL",
        "C",
        "--setenv",
        "HOST_NET",
        host_net,
        "--chdir",
        "/tmp",
        shutil.which("busybox", path=SYSTEM_PATH),
        "ash",
    ]


def run(argv, seconds):
    return subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=seconds,
        env={"PATH": SYSTEM_PATH, "LC_ALL": "C"},
    )


def summarize(arm, output, host_net):
    lines = output.splitlines()
    net = [s[4:] for s in lines if s.startswith("NET ")]
    require(
        len(net) == 1 and net[0].startswith("net:[") and net[0] != host_net,
        "private network namespace not witnessed",
    )
    readings = []
    for row in lines:
        if row.startswith("SAMPLE "):
            _, name, data = row.split(" ", 2)
            tables = {
                (item["table"]["family"], item["table"]["name"])
                for item in json.loads(data)["nftables"]
                if "table" in item
            }
            readings.append((name, ("inet", "surflare_boot_lock") in tables))
    require(
        [k for k, _ in readings] == ["fresh", "armed", "before", "after"],
        "missing or repeated guard readback",
    )
    guard = dict(readings)
    require(
        not guard["fresh"] and guard["armed"] and guard["before"] is ARMS[arm],
        f"guard did not reach requested starting state: {guard}",
    )
    def fields(tag, pattern):
        rows = [row for row in lines if row.startswith(tag + " ")]
        require(len(rows) == 1, f"missing or repeated {tag}")
        match = re.fullmatch(tag + " " + pattern, rows[0])
        require(match is not None, f"malformed {tag}")
        return lines.index(rows[0]), match.groups()

    _, arm_ticks = fields("ARM", r"(\d+) (\d+)")
    armed, deadline = map(int, arm_ticks)
    scheduled, (seconds, started) = fields("SCHEDULE", r"(1|0\.[0-9]{2}) (\d+)")
    slept, (stopped,) = fields("SLEPT", r"(\d+)")
    delay = 100 if seconds == "1" else int(seconds[2:])
    require(deadline - armed == 100, "original deadline must be one second")
    require(
        0 < delay <= 100 and armed <= int(started) and int(started) + delay >= deadline,
        "sleep does not cover the remaining original interval",
    )
    require(int(stopped) >= deadline, "real sleep ended before original deadline")
    for mark in ("WAKE", "EVENTS", "END-EVENTS"):
        require(lines.count(mark) == 1, f"missing or repeated {mark}")
    wake = lines.index("WAKE")
    require(
        scheduled < slept < wake
        < lines.index("EVENTS")
        < lines.index("END-EVENTS"),
        "timer wake or monitor out of order",
    )
    events = lines[lines.index("EVENTS") + 1 : lines.index("END-EVENTS")]
    left, right = "add table inet cold_begin", "add table inet cold_end"
    require(
        events.count(left) == events.count(right) == 1
        and events.index(left) < events.index(right),
        "kernel change monitor did not bracket the timer",
    )
    # nft monitor emits a generation notice for the observer's own sentinel.
    # Ignore only that metadata format, not unknown notifications or changes.
    window = events[events.index(left) + 1 : events.index(right)]
    writes = [
        line
        for line in window
        if line
        and not re.fullmatch(
            r"# new generation [0-9]+ by process [0-9]+ \([^()]*\)", line
        )
    ]
    logs = [s[4:] for s in lines[wake + 1 :] if s.startswith("LOG ")]
    require(
        logs == ["-t surflare-bootlock Boot handoff unverified; deadline missed"],
        "timer did not report the missing completion and missed deadline exactly once",
    )
    calls = [s[12:] for s in lines[wake + 1 :] if s.startswith("SERVICE_NFT ")]
    lock = [
        s.removeprefix("WATCHDOG release-lock ")
        for s in lines
        if s.startswith("WATCHDOG release-lock ")
    ]
    reapplied = None
    ipv = {}
    if arm != "vendor":
        statuses = [s[8:] for s in lines if s.startswith("REAPPLY ")]
        require(len(statuses) == 1, "missing watchdog reapply status")
        reapplied = int(statuses[0])
        for hook in ("forward", "output"):
            prefix = "RULES " + hook + " "
            dumps = [s[len(prefix) :] for s in lines if s.startswith(prefix)]
            require(len(dumps) == 1, "missing independent post-reapply " + hook)
            rules = json.loads(dumps[0])["nftables"]
            require(
                any(r.get("chain", {}).get("hook") == hook for r in rules),
                "no matching kernel hook in post-reapply listing",
            )
            # Evidence of selectors, not a determination of traffic protection.
            ipv[hook] = sorted(
                {
                    proto
                    for row in rules
                    for expr in row.get("rule", {}).get("expr", [])
                    if (
                        proto := expr.get("match", {})
                        .get("left", {})
                        .get("payload", {})
                        .get("protocol")
                    )
                    in ("ip", "ip6")
                }
            )
        boundary = "before-remove" if arm == "pre-remove" else "after-remove"
        require(
            lines.count("WATCHDOG stopped-" + boundary) == 1 and len(lock) == 1,
            "watchdog did not reach the requested release boundary",
        )
    return {
        "case": arm,
        "guard_before_timer": guard["before"],
        "guard_after_timer": guard["after"],
        "kernel_changes": writes,
        "timer_nft_calls": calls,
        "timer_reports": logs,
        "lock_at_watchdog_release": lock[0] if lock else None,
        "watchdog_reapply_exit": reapplied,
        "fixture_observed_family_selectors": ipv,
    }


def main():
    if not sys.platform.startswith("linux"):
        print("SKIP: private Linux nftables and user namespaces are required")
        return 2
    missing = [
        n
        for n in ("bwrap", "busybox", "nft", "bash", "stdbuf", "flock")
        if not shutil.which(n, path=SYSTEM_PATH)
    ]
    if missing:
        print("SKIP: offline timer needs " + ", ".join(missing))
        return 2
    host_net = os.readlink("/proc/self/ns/net")
    prefix = sandbox(host_net)
    # Do not fall back to the host firewall. An unrecognized error stays an error.
    probe = run(
        prefix
        + [
            "-ec",
            '[ "$(readlink /proc/self/ns/net)" != "$HOST_NET" ] && nft -j list tables',
        ],
        10,
    )
    if probe.returncode:
        if any(
            s in probe.stderr.lower()
            for s in (
                "operation not permitted",
                "no permissions to create new namespace",
            )
        ):
            print(
                "SKIP: private network namespace unavailable: " + probe.stderr.strip()
            )
            return 2
        print("ERROR: sandbox preflight: " + probe.stderr.strip())
        return 4
    print(
        "INPUTS "
        + json.dumps(
            {n: hashlib.sha256(p.read_bytes()).hexdigest() for n, p in INPUTS.items()}
        )
    )
    broken, violated = False, False
    for arm in ARMS:
        try:
            proc = run(prefix + ["/cold/lab", arm], 30)
            print(f"RAW {arm} (exit={proc.returncode})\n{proc.stdout}", end="")
            if proc.stderr:
                print(proc.stderr, file=sys.stderr, end="")
            require(
                proc.returncode == 0,
                f"lab exited {proc.returncode} before all readbacks",
            )
            result = summarize(arm, proc.stdout, host_net)
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as err:
            print(f"ERROR: {arm}: {err}")
            broken = True
            continue
        print("OBSERVED " + json.dumps(result, sort_keys=True))
        if (
            result["kernel_changes"]
            or result["guard_before_timer"] != result["guard_after_timer"]
        ):
            print(f"FAIL: {arm}: timer changed firewall policy")
            violated = True
        if arm != "vendor" and result["lock_at_watchdog_release"] != "busy":
            print(
                f"FAIL: {arm}: ownership lock {result['lock_at_watchdog_release']} at watchdog release"
            )
            violated = True
    if broken:
        return 4
    if violated:
        return 1
    print(
        "PASS: observed timer did not change nftables; watchdog release took place under lock"
    )
    print("Matching completion records and deadline recovery are separate checks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
