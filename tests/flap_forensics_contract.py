"""Required behavior of the WAN link-flap collector."""

import os
import stat
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from flap_forensics_lab import Rig, SCRIPT, SHELL


class FlapCollectorContractTest(unittest.TestCase):
    def test_down_evidence_is_persisted_while_link_stays_down(self):
        rig = Rig()
        proc = subprocess.Popen(
            [*SHELL, str(SCRIPT), "--foreground"],
            env=rig.env(UP_SNAPSHOT_SECS=0),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            time.sleep(0.8)
            rig.set_carrier(0)
            deadline = time.monotonic() + 12
            while not rig.index() and time.monotonic() < deadline:
                time.sleep(0.1)
            rows = rig.index()
            self.assertEqual(len(rows), 1, rows)
            self.assertEqual(rows[0][4], "down", rows)
            episode = rig.state / ("ep-" + rows[0][0])
            for name in ("before.txt", "down.txt", "meta.tsv"):
                self.assertTrue((episode / name).is_file(), name)
            self.assertFalse((episode / "after.txt").exists())
            proc.terminate()
            proc.wait(timeout=8)
            if proc.stdout is not None:
                proc.stdout.close()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=8)
            if proc.stdout is not None:
                proc.stdout.close()
            rig.close()

    def test_deadline_does_not_fabricate_recovery(self):
        rig = Rig()
        proc = subprocess.Popen(
            [*SHELL, str(SCRIPT), "--foreground"],
            env=rig.env(RUN_SECONDS=8, UP_SNAPSHOT_SECS=0),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            time.sleep(0.8)
            rig.set_carrier(0)
            deadline = time.monotonic() + 5
            while not rig.index() and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertEqual(len(rig.index()), 1)
            out, _ = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 0, out)
            rows = rig.index()
            self.assertEqual(rows[0][4], "down", rows)
            self.assertFalse((rig.state / ("ep-" + rows[0][0]) / "after.txt").exists())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=8)
            if proc.stdout is not None:
                proc.stdout.close()
            rig.close()

    def test_selftest_fails_when_the_snapshot_cannot_be_written(self):
        rig = Rig()
        rig.state.mkdir()
        (rig.state / "selftest.txt").mkdir()
        try:
            result = subprocess.run(
                [*SHELL, str(SCRIPT), "--selftest"],
                env=rig.env(),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertTrue((rig.state / "selftest.txt").is_dir())
            self.assertNotIn("OK: wrote", result.stdout)
        finally:
            rig.close()

    def test_private_staging_directory_does_not_follow_existing_symlink(self):
        rig = Rig()
        outside = rig.tmp / "outside"
        outside.mkdir()
        occupied = rig.stage_parent / "flap-forensics.occupied"
        occupied.symlink_to(outside, target_is_directory=True)
        proc = subprocess.Popen(
            [*SHELL, str(SCRIPT), "--foreground"],
            env=rig.env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            deadline = time.monotonic() + 5
            stages = []
            while time.monotonic() < deadline:
                stages = [
                    p
                    for p in rig.stage_parent.glob("flap-forensics.*")
                    if p != occupied
                ]
                if stages and (stages[0] / "before.txt").is_file():
                    break
                time.sleep(0.1)
            self.assertEqual(len(stages), 1)
            self.assertFalse(stages[0].is_symlink())
            self.assertEqual(stat.S_IMODE(stages[0].stat().st_mode), 0o700)
            self.assertTrue(occupied.is_symlink())
            self.assertEqual(list(outside.iterdir()), [])
        finally:
            proc.terminate()
            proc.communicate(timeout=8)
            rig.close()

    def test_retention_and_index_row_limit_are_independent_of_snapshot_limit(self):
        rig = Rig()
        now = int(time.time())
        rig.state.mkdir()
        for epoch, duration in ((now - 3 * 86400, 2), (now - 1000, 3), (now - 900, 4)):
            row = "%d\told\t%d\t2500\tfull\n" % (epoch, duration)
            with (rig.state / "index.tsv").open("a") as index:
                index.write(row)
            episode = rig.state / ("ep-%d" % epoch)
            episode.mkdir()
            (episode / "after.txt").write_text("old\n")
        try:
            result = rig.run(4, UP_SNAPSHOT_SECS=0, RETENTION_DAYS=1, MAX_EPISODES=1)
            self.assertEqual(result.returncode, 0, result.stdout)
            rows = rig.index()
            self.assertEqual([int(row[0]) for row in rows], [now - 1000, now - 900])
            self.assertEqual(rig.episodes(), ["ep-" + str(now - 900)])
            result = rig.run(2, RETENTION_DAYS=1, MAX_EPISODES=1, MAX_INDEX_ROWS=1)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual([int(row[0]) for row in rig.index()], [now - 900])
        finally:
            rig.close()

    def test_unreadable_carrier_does_not_complete_recovery(self):
        rig = Rig()
        proc = subprocess.Popen(
            [*SHELL, str(SCRIPT), "--foreground"],
            env=rig.env(UP_SNAPSHOT_SECS=0),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            time.sleep(0.8)
            rig.set_carrier(0)
            deadline = time.monotonic() + 5
            while not rig.index() and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertEqual(len(rig.index()), 1)
            rig.drop_carrier_file()
            time.sleep(0.8)
            rows = rig.index()
            self.assertEqual(len(rows), 1, rows)
            self.assertEqual(rows[0][4], "down", rows)
            episode = rig.state / ("ep-" + rows[0][0])
            self.assertFalse((episode / "after.txt").exists())
            rig.set_carrier(1)
            deadline = time.monotonic() + 5
            while rig.index()[0][4] != "full" and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertEqual(rig.index()[0][4], "full")
            self.assertIn("carrier\t1\n", (episode / "after.txt").read_text())
            self.assertEqual(len(rig.index()), 1)
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.communicate(timeout=8)
            rig.close()


class FlapFailureContractTest(unittest.TestCase):
    def start(self, rig, **env):
        proc = subprocess.Popen(
            [*SHELL, str(SCRIPT), "--foreground"],
            env=rig.env(**env),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.addCleanup(rig.close)
        self.addCleanup(self.stop, proc)
        self.wait(lambda: any(rig.tmp.glob("flap-forensics.*/before.txt")))
        return proc

    def stop(self, proc):
        if proc.poll() is None:
            proc.terminate()
        proc.communicate(timeout=8)

    def wait(self, predicate):
        deadline = time.monotonic() + 5
        while not predicate() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertTrue(predicate(), "collector did not reach the expected state")

    def test_index_write_failure_exits_nonzero(self):
        for burst_limit in (0, 20):
            with self.subTest(burst_limit=burst_limit):
                rig = Rig()
                proc = self.start(rig, BURST_LIMIT=burst_limit, RUN_SECONDS=4)
                rig.state.mkdir(exist_ok=True)
                (rig.state / "index.tsv").mkdir()
                rig.set_carrier(0)
                out, _ = proc.communicate(timeout=10)
                self.assertNotEqual(proc.returncode, 0, out)
                self.assertIn("cannot append", out)

    def test_count_only_storm_bounds_index_while_still_down(self):
        rig = Rig()
        now = int(time.time())
        rig.state.mkdir()
        with (rig.state / "index.tsv").open("w") as index:
            for age in (30, 20):
                index.write(f"{now - age}\told\t0\t2500\tcount-only\n")
        proc = self.start(rig, BURST_LIMIT=0, MAX_INDEX_ROWS=2)
        rig.set_carrier(0)
        self.wait(lambda: any(int(row[0]) > now - 10 for row in rig.index()))
        time.sleep(0.4)
        self.assertEqual(len(rig.index()), 2)
        self.assertEqual(rig.episodes(), [])
        self.assertIsNone(proc.poll())

    def test_recovery_metadata_write_failure_exits_nonzero(self):
        rig = Rig()
        proc = self.start(rig, RUN_SECONDS=4)
        rig.set_carrier(0)
        self.wait(lambda: bool(rig.index()))
        episode = rig.state / ("ep-" + rig.index()[0][0])
        (episode / "meta.tsv").unlink()
        (episode / "meta.tsv").mkdir()
        rig.set_carrier(1)
        out, _ = proc.communicate(timeout=10)
        self.assertNotEqual(proc.returncode, 0, out)

    def test_service_reports_missing_collector(self):
        unit = SCRIPT.parent / "services" / "procd" / "surflare-flap-forensics"
        result = subprocess.run(
            [
                *SHELL,
                "-c",
                '. "$1"; COLLECTOR=/nonexistent/flap-collector; start_service',
                "sh",
                str(unit),
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("collector", result.stderr)

    def test_service_passes_the_expected_foreground_parameters(self):
        rig = Rig()
        self.addCleanup(rig.close)
        unit = SCRIPT.parent / "services" / "procd" / "surflare-flap-forensics"
        collector = rig.tmp / "collector"
        collector.write_text("#!/bin/sh\nexit 0\n")
        collector.chmod(0o755)
        result = subprocess.run(
            [
                *SHELL,
                "-c",
                '. "$1"; COLLECTOR="$2"; '
                "procd_open_instance() { echo open; }; "
                'procd_set_param() { printf "param"; '
                'printf " <%s>" "$@"; echo; }; '
                "procd_close_instance() { echo close; }; start_service",
                "sh",
                str(unit),
                str(collector),
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            [
                "open",
                f"param <command> <{collector}> <--foreground>",
                "param <respawn> <3600> <5> <5>",
                "param <stdout> <1>",
                "param <stderr> <1>",
                "close",
            ],
        )

    def test_fixture_defaults_do_not_inherit_collector_settings(self):
        names = {
            "MAX_EPISODES": "40",
            "RETENTION_DAYS": "7",
            "MAX_INDEX_ROWS": "10000",
            "BURST_LIMIT": "20",
            "UP_SNAPSHOT_SECS": "60",
            "RUN_SECONDS": "0",
        }
        saved = {name: os.environ.get(name) for name in names}
        rig = Rig()
        self.addCleanup(rig.close)
        try:
            os.environ.update({name: "poisoned" for name in names})
            actual = rig.env()
            self.assertEqual({name: actual[name] for name in names}, names)
            self.assertEqual(rig.env(BURST_LIMIT=0)["BURST_LIMIT"], "0")
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    def run_functions(self, rig, body, **extra):
        """Load and initialize collector functions in a private fixture."""
        source = SCRIPT.read_text()
        prefix, marker, _ = source.partition('if [ "$MODE" = selftest ]; then')
        self.assertTrue(marker, "collector function boundary is missing")
        probe = rig.tmp / "functions.sh"
        probe.write_text(prefix + "\n" + body)
        return subprocess.run(
            [*SHELL, str(probe)],
            env=rig.env(**extra),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def test_same_second_drop_is_counted_without_overwriting_snapshot(self):
        """Keep a full snapshot intact after a later same-second drop."""
        rig = Rig()
        self.addCleanup(rig.close)
        result = self.run_functions(
            rig,
            """
prepare_stage || exit 2
printf original >"$BEFORE"
printf original-down >"$STAGE_DIR/down.txt"
epoch=$(now)
begin_episode "$epoch" || exit 3
finish_episode "$epoch" "$epoch" || exit 4
cp "$STATE_DIR/ep-$epoch/after.txt" "$STATE_DIR/original-after.txt"
cp "$STATE_DIR/ep-$epoch/meta.tsv" "$STATE_DIR/original-meta.tsv"
printf replacement >"$BEFORE"
printf replacement-down >"$STAGE_DIR/down.txt"
begin_episode "$epoch" || exit 5
finish_episode "$epoch" "$((epoch + 9))" || exit 6
""",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        rows = rig.index()
        self.assertEqual(len(rows), 2)
        first_start, _, first_duration, first_speed, first_kind = rows[0]
        second_start, _, second_duration, second_speed, second_kind = rows[1]
        self.assertEqual(first_start, second_start)
        self.assertEqual(
            (first_duration, first_speed, first_kind), ("0", "2500", "full")
        )
        self.assertEqual(
            (second_duration, second_speed, second_kind),
            ("0", "2500", "count-only"),
        )
        self.assertEqual(rig.episodes(), ["ep-" + first_start])
        episode = rig.state / ("ep-" + first_start)
        self.assertEqual((episode / "before.txt").read_text(), "original")
        self.assertEqual((episode / "down.txt").read_text(), "original-down")
        for name in ("after.txt", "meta.tsv"):
            self.assertEqual(
                (episode / name).read_bytes(),
                (rig.state / ("original-" + name)).read_bytes(),
            )

    def test_later_drop_after_collision_gets_a_full_snapshot(self):
        """A collision must not suppress the next distinct full episode."""
        rig = Rig()
        self.addCleanup(rig.close)
        epoch = int(time.time())
        result = self.run_functions(
            rig,
            """
prepare_stage || exit 2
printf original >"$BEFORE"
printf original-down >"$STAGE_DIR/down.txt"
begin_episode "$TEST_EPOCH" || exit 3
finish_episode "$TEST_EPOCH" "$TEST_EPOCH" || exit 4
cp "$STATE_DIR/ep-$TEST_EPOCH/after.txt" "$STATE_DIR/original-after.txt"
cp "$STATE_DIR/ep-$TEST_EPOCH/meta.tsv" "$STATE_DIR/original-meta.tsv"
printf collision >"$BEFORE"
printf collision-down >"$STAGE_DIR/down.txt"
begin_episode "$TEST_EPOCH" || exit 5
finish_episode "$TEST_EPOCH" "$((TEST_EPOCH + 9))" || exit 6
printf later >"$BEFORE"
printf later-down >"$STAGE_DIR/down.txt"
later=$((TEST_EPOCH + 1))
begin_episode "$later" || exit 7
finish_episode "$later" "$((later + 3))" || exit 8
""",
            TEST_EPOCH=epoch,
            BURST_LIMIT=20,
            MAX_EPISODES=40,
            MAX_INDEX_ROWS=10000,
            RETENTION_DAYS=7,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        rows = rig.index()
        self.assertEqual(len(rows), 3, rows)
        self.assertTrue(all(len(row) == 5 for row in rows), rows)
        self.assertEqual(
            [(row[0], row[2], row[3], row[4]) for row in rows],
            [
                (str(epoch), "0", "2500", "full"),
                (str(epoch), "0", "2500", "count-only"),
                (str(epoch + 1), "3", "2500", "full"),
            ],
        )
        episode_names = ["ep-" + str(epoch), "ep-" + str(epoch + 1)]
        self.assertEqual(rig.episodes(), episode_names)
        first = rig.state / ("ep-" + str(epoch))
        later = rig.state / ("ep-" + str(epoch + 1))
        for episode, before, down in (
            (first, "original", "original-down"),
            (later, "later", "later-down"),
        ):
            self.assertEqual((episode / "before.txt").read_text(), before)
            self.assertEqual((episode / "down.txt").read_text(), down)
            self.assertIn("carrier\t1\n", (episode / "after.txt").read_text())
        self.assertEqual(
            (later / "meta.tsv").read_text(),
            "duration_s\t3\nspeed\t2500\nstate\trecovered\n",
        )
        for name in ("after.txt", "meta.tsv"):
            self.assertEqual(
                (first / name).read_bytes(),
                (rig.state / ("original-" + name)).read_bytes(),
            )

    def test_zero_snapshot_limit_preserves_earlier_same_second_index_rows(self):
        """Recovery completes this drop, not earlier rows with the same epoch."""
        for previous_kind in ("full", "down", "count-only"):
            with self.subTest(previous_kind=previous_kind):
                rig = Rig()
                self.addCleanup(rig.close)
                epoch = int(time.time())
                result = self.run_functions(
                    rig,
                    """
prepare_stage || exit 2
if [ "$PREVIOUS_KIND" = count-only ]; then BURST_LIMIT=0; fi
printf first >"$BEFORE"
printf first-down >"$STAGE_DIR/down.txt"
begin_episode "$TEST_EPOCH" || exit 3
if [ "$PREVIOUS_KIND" = full ]; then
    finish_episode "$TEST_EPOCH" "$((TEST_EPOCH + 1))" || exit 4
fi
cp "$INDEX" "$STATE_DIR/first.saved" || exit 5
BURST_LIMIT=20
printf second >"$BEFORE"
printf second-down >"$STAGE_DIR/down.txt"
begin_episode "$TEST_EPOCH" || exit 6
finish_episode "$TEST_EPOCH" "$((TEST_EPOCH + 3))" || exit 7
""",
                    TEST_EPOCH=epoch,
                    PREVIOUS_KIND=previous_kind,
                    MAX_EPISODES=0,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                first = (rig.state / "first.saved").read_bytes()
                rows = rig.index()
                self.assertEqual(len(rows), 2, rows)
                self.assertTrue(all(len(row) == 5 for row in rows), rows)
                expected_duration = "1" if previous_kind == "full" else "0"
                saved = first.decode().rstrip("\n").split("\t")
                self.assertEqual(
                    (saved[0], saved[2], saved[3], saved[4]),
                    (str(epoch), expected_duration, "2500", previous_kind),
                )
                actual_first = (
                    (rig.state / "index.tsv").read_bytes().splitlines(True)[0]
                )
                self.assertEqual(actual_first, first)
                self.assertEqual(
                    (rows[1][0], rows[1][2], rows[1][3], rows[1][4]),
                    (str(epoch), "3", "2500", "full"),
                )
                self.assertEqual(rig.episodes(), [])

    def test_snapshot_count_limit_accepts_spaces_in_state_path(self):
        """Only numeric episode directories count toward the retention cap."""
        for limit in (0, 1, 2, 3):
            with self.subTest(limit=limit):
                rig = Rig()
                self.addCleanup(rig.close)
                rig.state = rig.tmp / "state with space"
                now = int(time.time())
                numeric = ["ep-" + str(now - age) for age in (60, 30)]
                other = ["ep-", "ep-abc", "ep-12x"]
                for name in numeric + other:
                    (rig.state / name).mkdir(parents=True)
                loose_file = rig.state / "ep-123"
                loose_file.write_text("keep")
                dangling = rig.state / "ep-456"
                dangling.symlink_to(rig.tmp / "missing")
                result = self.run_functions(rig, "prune\n", MAX_EPISODES=limit)
                self.assertEqual(
                    result.returncode,
                    0,
                    result.stdout + result.stderr,
                )
                expected = numeric[-limit:] if limit else []
                self.assertEqual(rig.episodes(), sorted(expected + other))
                self.assertEqual(loose_file.read_text(), "keep")
                self.assertTrue(dangling.is_symlink())

    def test_live_symlink_does_not_consume_snapshot_retention_limit(self):
        rig = Rig()
        self.addCleanup(rig.close)
        now = int(time.time())
        rig.state.mkdir()
        older = rig.state / ("ep-" + str(now - 120))
        newer = rig.state / ("ep-" + str(now - 60))
        older.mkdir()
        newer.mkdir()
        live = rig.tmp / "live"
        live.mkdir()
        (live / "keep").write_text("original")
        link = rig.state / ("ep-" + str(now - 30))
        link.symlink_to(live, target_is_directory=True)

        result = self.run_functions(rig, "prune\n", MAX_EPISODES=1)

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        entries = rig.state.glob("ep-*")
        real_episodes = sorted(
            p.name for p in entries if p.is_dir() and not p.is_symlink()
        )
        self.assertEqual(real_episodes, [newer.name])
        self.assertFalse(older.exists())
        self.assertTrue(link.is_symlink())
        self.assertEqual((live / "keep").read_text(), "original")

    def test_occupied_episode_symlink_is_count_only(self):
        """Existing and dangling episode links are never used for snapshots."""
        for exists in (False, True):
            with self.subTest(target_exists=exists):
                rig = Rig()
                self.addCleanup(rig.close)
                rig.state.mkdir()
                epoch = str(int(time.time()))
                target = rig.tmp / "outside"
                if exists:
                    target.mkdir()
                    (target / "keep").write_text("original")
                link = rig.state / ("ep-" + epoch)
                link.symlink_to(target, target_is_directory=True)
                result = self.run_functions(
                    rig,
                    """
prepare_stage || exit 2
printf replacement >"$BEFORE"
printf down >"$STAGE_DIR/down.txt"
begin_episode "$TEST_EPOCH" || exit 3
finish_episode "$TEST_EPOCH" "$TEST_EPOCH" || exit 4
""",
                    TEST_EPOCH=epoch,
                )
                self.assertEqual(
                    result.returncode,
                    0,
                    result.stdout + result.stderr,
                )
                rows = rig.index()
                self.assertEqual(len(rows), 1)
                start, _, duration, speed, kind = rows[0]
                self.assertEqual(
                    (start, duration, speed, kind),
                    (epoch, "0", "2500", "count-only"),
                )
                self.assertTrue(link.is_symlink())
                self.assertEqual(link.readlink(), target)
                self.assertEqual(
                    sorted(p.name for p in rig.state.iterdir()),
                    ["ep-" + epoch, "index.tsv"],
                )
                if exists:
                    self.assertEqual(
                        [p.name for p in target.iterdir()],
                        ["keep"],
                    )
                    self.assertEqual((target / "keep").read_text(), "original")
                else:
                    self.assertFalse(target.exists())

    def test_invalid_retention_parameters_fail_before_pruning(self):
        limits = {
            "MAX_EPISODES": 2147483647,
            "RETENTION_DAYS": 24855,
            "MAX_INDEX_ROWS": 2147483647,
            "BURST_LIMIT": 2147483647,
            "UP_SNAPSHOT_SECS": 2147483647,
            "RUN_SECONDS": 2147483647,
        }
        for name, maximum in limits.items():
            for value in ("invalid", "-1", "1+1", str(maximum + 1), "9" * 40):
                for mode in ("--foreground", "--selftest"):
                    with self.subTest(name=name, value=value, mode=mode):
                        rig = Rig()
                        self.addCleanup(rig.close)
                        rig.state.mkdir()
                        now = int(time.time())
                        index = rig.state / "index.tsv"
                        original = f"{now}\tkept\t3\t2500\tfull\n".encode()
                        index.write_bytes(original)
                        episode = rig.state / f"ep-{now}"
                        episode.mkdir()
                        (episode / "after.txt").write_text("keep\n")

                        result = subprocess.run(
                            [*SHELL, str(SCRIPT), mode],
                            env=rig.env(**{name: value}),
                            capture_output=True,
                            text=True,
                            timeout=5,
                            check=False,
                        )

                        rc = result.returncode
                        self.assertNotEqual(rc, 0, result.stdout)
                        self.assertIn("invalid " + name + "=", result.stderr)
                        self.assertNotIn("OK: wrote", result.stdout)
                        self.assertEqual(index.read_bytes(), original)
                        after = (episode / "after.txt").read_text()
                        self.assertEqual(after, "keep\n")
                        self.assertFalse((rig.state / "selftest.txt").exists())
                        stages = list(rig.tmp.glob("flap-forensics.*"))
                        self.assertEqual(stages, [])

    def test_invalid_runtime_limit_is_rejected_before_clock_access(self):
        rig = Rig()
        self.addCleanup(rig.close)
        bin_dir = rig.tmp / "bin"
        bin_dir.mkdir()
        date = bin_dir / "date"
        date.write_text(
            '#!/bin/sh\nprintf called >>"$STAGE_PARENT/clock-called"\n'
            'exec /bin/date "$@"\n'
        )
        date.chmod(0o755)
        result = subprocess.run(
            [*SHELL, str(SCRIPT), "--foreground"],
            env=rig.env(
                RUN_SECONDS="2147483648",
                PATH=str(bin_dir) + ":" + os.environ.get("PATH", ""),
            ),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("invalid RUN_SECONDS=", result.stderr)
        self.assertFalse((rig.tmp / "clock-called").exists())
        self.assertFalse(rig.state.exists())

    def test_padded_decimal_limits_work_in_foreground(self):
        rig = Rig()
        self.addCleanup(rig.close)
        result = subprocess.run(
            [*SHELL, str(SCRIPT), "--foreground"],
            env=rig.env(RUN_SECONDS="0001", RETENTION_DAYS="0008"),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("arithmetic", result.stderr)

    def test_failed_burst_count_never_creates_a_full_episode(self):
        for output, status in (("", 23), ("", 0), ("unknown", 0)):
            with self.subTest(output=output, status=status):
                rig = Rig()
                self.addCleanup(rig.close)
                rig.state.mkdir()
                epoch = str(int(time.time()))
                original = f"{epoch}\told\t0\t2500\tcount-only\n"
                index = rig.state / "index.tsv"
                index.write_text(original)
                result = self.run_functions(
                    rig,
                    "prepare_stage || exit 2\n"
                    'awk() { printf "%s" "$COUNT_OUTPUT"; '
                    'return "$COUNT_STATUS"; }\n'
                    'begin_episode "$TEST_EPOCH"\n',
                    COUNT_OUTPUT=output,
                    COUNT_STATUS=status,
                    TEST_EPOCH=epoch,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("cannot count", result.stderr)
                self.assertEqual(rig.episodes(), [])
                self.assertEqual(index.read_text(), original)

    def test_numeric_limits_accept_zero_maximum_and_decimal_padding(self):
        limits = {
            "MAX_EPISODES": 2147483647,
            "RETENTION_DAYS": 24855,
            "MAX_INDEX_ROWS": 2147483647,
            "BURST_LIMIT": 2147483647,
            "UP_SNAPSHOT_SECS": 2147483647,
            "RUN_SECONDS": 2147483647,
        }
        cases = [
            (name, value, expected)
            for name, maximum in limits.items()
            for value, expected in (
                ("0", "0"),
                ("0008", "8"),
                (str(maximum), str(maximum)),
            )
        ]
        for name, value, expected in cases:
            with self.subTest(name=name, value=value):
                rig = Rig()
                self.addCleanup(rig.close)
                result = self.run_functions(
                    rig,
                    f'validate_limits || exit 1\nprintf "%s\\n" "${name}"\n',
                    **{name: value},
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)

    def test_zero_snapshot_limit_does_not_stop_recovery(self):
        rig = Rig()
        proc = self.start(rig, MAX_EPISODES=0, RUN_SECONDS=4)
        rig.set_carrier(0)
        self.wait(lambda: bool(rig.index()))
        rig.set_carrier(1)
        out, _ = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 0, out)
        self.assertEqual(len(rig.index()), 1)
        self.assertEqual(rig.index()[0][4], "full")
        self.assertEqual(rig.episodes(), [])

    def test_drop_after_recovery_before_next_poll_is_recorded(self):
        rig = Rig()
        self.addCleanup(rig.close)
        bin_dir = rig.tmp / "bin"
        bin_dir.mkdir()
        mv = bin_dir / "mv"
        mv.write_text(
            """#!/bin/sh
if [ "$2" = "$STATE_DIR/index.tsv" ] &&
    [ ! -e "$STATE_DIR/second-drop-fired" ] &&
    /bin/awk -F '\\t' '
        $5 == "full" { n++ }
        END { exit (n == 1 ? 0 : 1) }
    ' "$STATE_DIR/index.tsv"
then
    : >"$STATE_DIR/second-drop-fired"
    /bin/sleep 1
    printf '0\\n' >"$SYSFS/$IFACE/carrier"
    : >"$STATE_DIR/second-drop-pending"
fi
/bin/mv "$@" || exit $?
"""
        )
        mv.chmod(0o755)
        sleep = bin_dir / "sleep"
        sleep.write_text(
            """#!/bin/sh
if [ -e "$STATE_DIR/second-drop-pending" ]; then
    if [ ! -e "$STATE_DIR/second-drop-seen" ]; then
        : >"$STATE_DIR/second-drop-seen"
        exec /bin/sleep 1
    fi
    rm -f "$STATE_DIR/second-drop-pending"
    printf '1\\n' >"$SYSFS/$IFACE/carrier"
    exit 0
fi
exec /bin/sleep "$@"
"""
        )
        sleep.chmod(0o755)
        proc = subprocess.Popen(
            [*SHELL, str(SCRIPT), "--foreground"],
            env=rig.env(
                PATH=str(bin_dir) + ":" + os.environ.get("PATH", ""),
                RUN_SECONDS=5,
                UP_SNAPSHOT_SECS=0,
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.addCleanup(self.stop, proc)

        self.wait(lambda: any(rig.tmp.glob("flap-forensics.*/before.txt")))
        rig.set_carrier(0)
        self.wait(lambda: bool(rig.index()))
        rig.set_carrier(1)
        self.wait(lambda: (rig.state / "second-drop-pending").exists())
        self.wait(lambda: len(rig.index()) == 2)
        out, _ = proc.communicate(timeout=15)

        self.assertEqual(proc.returncode, 0, out)
        rows = rig.index()
        self.assertEqual(len(rows), 2, rows)
        self.assertEqual([row[4] for row in rows], ["full", "full"], rows)
        self.assertNotEqual(rows[0][0], rows[1][0], rows)
        for row in rows:
            episode = rig.state / ("ep-" + row[0])
            for name in ("before.txt", "down.txt", "after.txt", "meta.tsv"):
                self.assertTrue((episode / name).is_file(), (row, name))

    def test_private_stage_is_removed_on_stop(self):
        rig = Rig()
        proc = self.start(rig)
        proc.terminate()
        proc.communicate(timeout=8)
        self.assertEqual(list(rig.tmp.glob("flap-forensics.*")), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
