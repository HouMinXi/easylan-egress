#!/usr/bin/env python3
"""Exercise the WAN link-flap collector against a fake sysfs.

The collector's whole value is that it is correct on the one second a month it
matters, which is also the second no one watches it.  Each case here drives the
real script with a carrier file that flips underneath it; a stubbed carrier
reader would prove nothing, because reading that file is the thing being tested.
"""

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "router" / "surflare_flap_forensics.sh"
SHELL = shlex.split(os.environ.get("FLAP_TEST_SHELL", "/bin/sh"))
if not SHELL:
    raise ValueError("FLAP_TEST_SHELL must name an interpreter")

passed = 0
failed = 0


def ok(msg):
    global passed
    passed += 1
    print("PASS: " + msg)


def bad(msg):
    global failed
    failed += 1
    print("FAIL: " + msg)


class Rig:
    """A fake /sys/class/net tree plus a private state directory."""

    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="flap-lab-"))
        self.sysfs = self.tmp / "net"
        self.iface = self.sysfs / "eth0"
        (self.iface / "statistics").mkdir(parents=True)
        (self.iface / "speed").write_text("2500\n")
        for name in (
            "rx_errors",
            "rx_crc_errors",
            "rx_missed_errors",
            "rx_no_buffer_count",
        ):
            (self.iface / "statistics" / name).write_text("0\n")
        self.set_carrier(1)
        self.state = self.tmp / "state"
        self.stage = self.tmp / "stage"
        self.stage_parent = self.tmp

    def set_carrier(self, value):
        (self.iface / "carrier").write_text("%d\n" % value)

    def drop_carrier_file(self):
        (self.iface / "carrier").unlink()

    def env(self, **extra):
        env = dict(os.environ)
        env.update(
            {
                "SYSFS": str(self.sysfs),
                "IFACE": "eth0",
                "STATE_DIR": str(self.state),
                "STAGE_PARENT": str(self.stage_parent),
                "MAX_EPISODES": "40",
                "RETENTION_DAYS": "7",
                "MAX_INDEX_ROWS": "10000",
                "BURST_LIMIT": "20",
                "UP_SNAPSHOT_SECS": "60",
                "RUN_SECONDS": "0",
            }
        )
        env.update({k: str(v) for k, v in extra.items()})
        return env

    def run(self, seconds, **extra):
        return subprocess.run(
            [*SHELL, str(SCRIPT), "--foreground"],
            env=self.env(RUN_SECONDS=seconds, **extra),
            capture_output=True,
            text=True,
            timeout=seconds + 60,
        )

    def index(self):
        path = self.state / "index.tsv"
        if not path.exists():
            return []
        return [
            line.split("\t") for line in path.read_text().splitlines() if line.strip()
        ]

    def episodes(self):
        return sorted(p.name for p in self.state.glob("ep-*") if p.is_dir())

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def with_flaps(drops, total=8, lead=0.8, prep=None, **extra):
    """Run the collector while taking the carrier down for each entry in drops."""
    rig = Rig()
    if prep is not None:
        prep(rig)
    proc = subprocess.Popen(
        [*SHELL, str(SCRIPT), "--foreground"],
        env=rig.env(RUN_SECONDS=total, UP_SNAPSHOT_SECS=0, **extra),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    time.sleep(lead)
    for window in drops:
        rig.set_carrier(0)
        time.sleep(window)
        rig.set_carrier(1)
        time.sleep(0.6)
    out, _ = proc.communicate(timeout=total + 60)
    return rig, proc.returncode, out


def case_episode_is_recorded():
    rig, rc, out = with_flaps([2.0])
    try:
        rows = rig.index()
        if len(rows) != 1:
            bad(
                "one link drop must produce exactly one index row, got %d: %s"
                % (len(rows), out[-300:])
            )
            return
        start, when, duration, speed, kind = rows[0]
        if kind != "full":
            bad("a single drop must take a full snapshot, not %r" % kind)
            return
        if int(duration) < 1:
            bad("duration %ss is below the 2 s window the carrier was down" % duration)
            return
        dirs = rig.episodes()
        if dirs != ["ep-" + start]:
            bad("episode directory %s does not match the index row" % dirs)
            return
        inside = rig.state / dirs[0]
        missing = [
            n
            for n in ("before.txt", "down.txt", "after.txt", "meta.tsv")
            if not (inside / n).exists()
        ]
        if missing:
            bad("episode is missing %s" % missing)
            return
        before = (inside / "before.txt").read_text()
        during = (inside / "down.txt").read_text()
        after = (inside / "after.txt").read_text()
        if "carrier\t1" not in before:
            bad("before.txt was not taken while the link was healthy")
            return
        if "carrier\t0" not in during:
            bad("down.txt does not record the drop itself")
            return
        if "carrier\t1" not in after:
            bad("after.txt was not taken after recovery")
            return
        if "rx_missed_errors" not in after or "ethtool" not in after:
            bad("after snapshot is missing the NIC counter set")
            return
        ok("one link drop produces one episode bracketing the drop with counters")
    finally:
        rig.close()


def case_no_carrier_file_invents_nothing():
    rig = Rig()
    total = 6
    proc = subprocess.Popen(
        [*SHELL, str(SCRIPT), "--foreground"],
        env=rig.env(RUN_SECONDS=total, UP_SNAPSHOT_SECS=0),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        # The link has to be seen up first.  Deleting the file before the
        # collector starts cannot tell the two readings apart: whichever way a
        # missing file is read, the first sample is that reading, so there is no
        # transition to record either way.  The case that matters is a file that
        # disappears under a link that was up, which is what an interface
        # recreate looks like from here.
        time.sleep(1.0)
        rig.drop_carrier_file()
        time.sleep(2.0)
        rig.set_carrier(1)
        out, _ = proc.communicate(timeout=total + 60)
        if rig.index() or rig.episodes():
            bad(
                "a carrier file that vanishes under a live link must not invent an episode: index=%s episodes=%s"
                % (rig.index(), rig.episodes())
            )
            return
        ok("a missing carrier file does not invent a flap")
    finally:
        rig.close()


def case_burst_limit_downgrades_to_count_only():
    rig, rc, out = with_flaps([1.0, 1.0], total=10, BURST_LIMIT=1, MAX_EPISODES=10)
    try:
        rows = rig.index()
        if len(rows) != 2:
            bad(
                "two drops must both be counted, got %d rows: %s"
                % (len(rows), out[-300:])
            )
            return
        kinds = [r[4] for r in rows]
        if kinds != ["full", "count-only"]:
            bad("burst limit must downgrade the second drop, got %s" % kinds)
            return
        if len(rig.episodes()) != 1:
            bad(
                "a count-only episode must not leave a snapshot directory: %s"
                % rig.episodes()
            )
            return
        ok("a storm stays countable while only the first drop takes a full snapshot")
    finally:
        rig.close()


def case_max_episodes_prunes_oldest():
    def prep(rig):
        now = int(time.time())
        for age in (900, 600):
            old = rig.state / ("ep-%d" % (now - age))
            old.mkdir(parents=True)
            (old / "after.txt").write_text("old\n")

    rig, rc, out = with_flaps([1.5], total=6, prep=prep, MAX_EPISODES=1)
    try:
        dirs = rig.episodes()
        if len(dirs) != 1:
            bad(
                "MAX_EPISODES=1 must keep one snapshot directory, got %s: %s"
                % (dirs, out[-300:])
            )
            return
        if not rig.index():
            bad("the pruning case recorded no episode at all: %s" % out[-300:])
            return
        ok("MAX_EPISODES prunes the older snapshots and keeps the newest")
    finally:
        rig.close()


def case_retention_deletes_expired():
    stale_holder = {}

    def prep(rig):
        stale = rig.state / ("ep-%d" % (int(time.time()) - 3 * 86400))
        stale.mkdir(parents=True)
        (stale / "after.txt").write_text("stale\n")
        stale_holder["path"] = stale

    rig, rc, out = with_flaps(
        [1.5], total=6, prep=prep, RETENTION_DAYS=1, MAX_EPISODES=10
    )
    try:
        if stale_holder["path"].exists():
            bad("a snapshot older than RETENTION_DAYS survived pruning")
            return
        if not rig.episodes():
            bad("pruning removed the fresh episode too: %s" % out[-300:])
            return
        ok("snapshots older than RETENTION_DAYS are deleted, fresh ones kept")
    finally:
        rig.close()


def case_selftest_writes_and_exits_zero():
    rig = Rig()
    try:
        res = subprocess.run(
            [*SHELL, str(SCRIPT), "--selftest"],
            env=rig.env(),
            capture_output=True,
            text=True,
            timeout=60,
        )
        target = rig.state / "selftest.txt"
        if res.returncode != 0:
            bad("--selftest exited %d: %s" % (res.returncode, res.stdout[-300:]))
            return
        if not target.exists() or target.stat().st_size == 0:
            bad("--selftest wrote no snapshot")
            return
        ok("--selftest captures one snapshot and exits 0")
    finally:
        rig.close()


def case_rejects_unknown_argument():
    rig = Rig()
    try:
        res = subprocess.run(
            [*SHELL, str(SCRIPT), "--nonsense"],
            env=rig.env(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode == 0:
            bad("an unknown argument must not be accepted silently")
            return
        ok("an unknown argument is rejected")
    finally:
        rig.close()


def main():
    if not SCRIPT.is_file():
        print("FAIL: collector not found at %s" % SCRIPT)
        return 1
    for case in (
        case_episode_is_recorded,
        case_no_carrier_file_invents_nothing,
        case_burst_limit_downgrades_to_count_only,
        case_max_episodes_prunes_oldest,
        case_retention_deletes_expired,
        case_selftest_writes_and_exits_zero,
        case_rejects_unknown_argument,
    ):
        case()
    print("RESULT: %d passed, %d failed" % (passed, failed))
    if failed:
        return 1
    if passed != 7:
        print("FAIL: expected 7 cases, ran %d" % passed)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
