"""Check recorded handoff observations. Examples are fixtures, not router results.

An input file holds one independent boot per case. Events are [tick, kind, value]
triples in capture order on one arm's clock. The test's JSON is not an on-device
record format. Use --examples for known answers or --check FILE to check a capture.
"""

import argparse
import json
import sys
import unittest
from copy import deepcopy
from pathlib import Path


# Case names fix the stimulus and known answers, not the output of the timer.
COMPLETED = {
    "before": (99, "on-time"),
    "boundary": (100, "on-time"),
    "late": (103, "late"),
}
INTERRUPTED = {"pre-remove": True, "pre-publish": False}
CASES = (*COMPLETED, *INTERRUPTED, "unreadable", "stale")
PATHS = ("lan4", "lan6", "router4", "router6")
DEADLINE = 100
WAKE = 110


class BadTrace(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise BadTrace(reason)


class Trace:
    def __init__(self, events):
        self.rows = events
        last = -1
        for tick, kind, _ in events:
            need(
                type(tick) is int and tick >= last >= -1 and tick >= 0,
                "arming clock order",
            )
            need(isinstance(kind, str), "event kind")
            last = tick

    def at(self, kind):
        rows = [(i, t, v) for i, (t, k, v) in enumerate(self.rows) if k == kind]
        need(len(rows) == 1, f"expected one {kind}; got {len(rows)}")
        return rows[0]

    def order(self, *kinds):
        indices = [self.at(k)[0] for k in kinds]
        need(indices == sorted(indices), "event order: " + " < ".join(kinds))

    def value(self, kind):
        return self.at(kind)[2]

    def time(self, kind):
        return self.at(kind)[1]

    def between(self, begin, end):
        return self.rows[self.at(begin)[0] + 1 : self.at(end)[0]]


def check_recovery(trace, arm, original_lock):
    trace.order(
        "guard.after",
        "recover.lock",
        "recover.check",
        "recover.context",
        "recover.guard-absent",
        "recover.publish",
        "recover.unlock",
        "history.after",
    )
    need(
        trace.value("recover.lock") == trace.value("recover.unlock") == original_lock,
        "recovery ownership lock",
    )
    original_check = trace.value("recover.check")
    need(
        original_check in ([arm, DEADLINE, "scheduled"], [arm, DEADLINE, "ran"]),
        "original check for this arm",
    )
    context = trace.value("current.context")
    need(trace.value("recover.context") == context, "current mode/request/transition")
    trace.order(
        "recover.lock", "current.context", "recover.context", "recover.guard-absent"
    )
    for path in PATHS:
        kind = "recover.read." + path
        trace.order("recover.context", kind, "recover.guard-absent")
        need(trace.value(kind) == [context, "effective"], f"fresh effective {path}")
    need(trace.value("recover.guard-absent") is True, "fresh recovery release readback")
    need(
        trace.value("recover.publish") == [arm, trace.time("recover.guard-absent")],
        "record fresh recovery release time",
    )
    need(
        trace.value("history.after") == [arm, DEADLINE, True],
        "keep original deadline and fault",
    )


def check_boot(case, boot):
    tr = Trace(boot["events"])
    arm, deadline = tr.value("arm")
    need(
        isinstance(arm, str) and bool(arm) and deadline == DEADLINE,
        "original arm and deadline",
    )
    tr.order(
        "arm",
        "original.schedule",
        "guard.before",
        "monitor.begin",
        "timer.read",
        "timer.report",
        "monitor.end",
        "guard.after",
    )
    need(tr.value("original.schedule") == [arm, deadline], "original check scheduled")
    need(
        tr.time("timer.read") == WAKE and tr.time("deadline.sample") == deadline,
        "original deadline and check clock",
    )
    tr.order("original.schedule", "deadline.sample", "guard.before")
    need(
        tr.value("monitor.begin") == tr.value("monitor.end") == arm,
        "write monitor for this arm",
    )
    for _, kind, _ in tr.between("monitor.begin", "monitor.end"):
        need(kind != "policy.write", "policy write during check")
    record = tr.value("timer.read")
    present = tr.value("guard.before")
    need(
        type(present) is bool and tr.value("guard.after") is present,
        "independent guard observations",
    )
    if case in INTERRUPTED:
        need(present is INTERRUPTED[case], "independent guard observations")
    elif case in COMPLETED:
        need(not present, "independent guard observations")
    if case in COMPLETED:
        released, verdict = COMPLETED[case]
        tr.order(
            "original.schedule",
            "replacement.ready",
            "release.readback",
            "record.publish",
            "guard.before",
        )
        need(tr.value("replacement.ready") == "effective", "replacement readback")
        need(
            tr.time("release.readback") == released
            and tr.value("release.readback") is True,
            "successful release readback",
        )
        if case == "late":
            tr.order("replacement.ready", "deadline.sample", "release.readback")
            need(
                tr.time("replacement.ready") < deadline
                and tr.value("deadline.sample") is True,
                "guard crosses deadline under verified replacement",
            )
        need(
            tr.value("record.publish") == [arm, released],
            "record uses observed release time",
        )
        need(record == tr.value("record.publish"), "matching published record read")
        fault = released > DEADLINE
    else:
        released, verdict, fault = None, "unverified", True
        if case in INTERRUPTED:
            tr.order(
                "original.schedule",
                "handoff.lock",
                "handoff.interrupt",
                "handoff.guard",
                "guard.before",
            )
            need(tr.value("handoff.guard") is present, "guard at interruption")
            need(tr.value("handoff.interrupt") == case, "interruption boundary")
            need(
                record == "unpublished"
                and not any(k == "record.publish" for _, k, _ in tr.rows),
                "no published completion at interruption",
            )
            check_recovery(tr, arm, tr.value("handoff.lock"))
        elif case == "unreadable":
            need(record == "unreadable", "unreadable record not usable")
        elif case == "stale":
            need(
                isinstance(record, list) and len(record) == 2 and record[0] != arm,
                "record belongs to another arm",
            )
        else:
            raise BadTrace("unknown case")
    # No current-policy or guard claim is licensed by an initial handoff record.
    need(
        tr.value("timer.report") == [verdict, released, fault],
        "timer outcome, completion time and fault",
    )
    return arm


def check_bundle(bundle):
    need(isinstance(bundle, dict) and set(bundle) == set(CASES), "case inventory")
    arms = [check_boot(case, bundle[case]) for case in CASES]
    need(len(set(arms)) == len(CASES), "separate cold arms")


def example(case):
    arm = "boot-" + case
    events = []

    def add(tick, kind, value):
        events.append([tick, kind, value])

    add(0, "arm", [arm, 100])
    add(1, "original.schedule", [arm, 100])
    guard = case == "pre-remove"
    # Reports are explicit known answers, not produced by a replacement timer.
    reports = {
        "before": ["on-time", 99, False],
        "boundary": ["on-time", 100, False],
        "late": ["late", 103, True],
    }
    if case in reports:
        release = reports[case][1]
        add(90, "replacement.ready", "effective")
        add(release, "release.readback", True)
        record = [arm, release]
        add(release + 1, "record.publish", list(record))
    else:
        record = {"stale": ["previous-cold-arm", 99], "unreadable": "unreadable"}.get(
            case, "unpublished"
        )
        if case in INTERRUPTED:
            add(90, "handoff.lock", "owner-lock")
            add(98, "handoff.interrupt", case)
            add(98, "handoff.guard", guard)
    add(100, "deadline.sample", case == "late" or guard)
    add(109, "guard.before", guard)
    add(110, "monitor.begin", arm)
    add(110, "timer.read", record)
    add(110, "timer.report", reports.get(case, ["unverified", None, True]))
    add(110, "monitor.end", arm)
    add(111, "guard.after", guard)
    if case in INTERRUPTED:
        context = ["retired", "on", "repair"]
        add(112, "recover.lock", "owner-lock")
        add(113, "recover.check", [arm, 100, "ran"])
        add(114, "current.context", context.copy())
        add(114, "recover.context", context.copy())
        for path in PATHS:
            add(115, "recover.read." + path, [context.copy(), "effective"])
        add(120, "recover.guard-absent", True)
        add(121, "recover.publish", [arm, 120])
        add(122, "recover.unlock", "owner-lock")
        add(123, "history.after", [arm, 100, True])
    return {"events": sorted(events, key=lambda row: row[0])}


def examples():
    return {case: example(case) for case in CASES}


class HandoffChecks(unittest.TestCase):
    def test_known_answers(self):
        check_bundle(examples())

    def bad(self, case, kind, value, reason):
        data = examples()
        rows = data[case]["events"]
        rows[Trace(rows).at(kind)[0]][2] = deepcopy(value)
        with self.assertRaisesRegex(BadTrace, reason):
            check_bundle(data)

    def test_late_fault_does_not_excuse_an_early_timestamp(self):
        self.bad(
            "late",
            "record.publish",
            ["boot-late", 90],
            "record uses observed release time",
        )

    def test_unusable_record_says_nothing_about_current_guard(self):
        for case in ("unreadable", "stale"):
            for present in (True, False):
                with self.subTest(case=case, present=present):
                    boot = example(case)
                    for row in boot["events"]:
                        if row[1] in ("deadline.sample", "guard.before", "guard.after"):
                            row[2] = present
                    check_boot(case, boot)

    def test_interruption_is_witnessed_on_the_correct_side_of_release(self):
        for case in INTERRUPTED:
            with self.subTest(case=case):
                boot = example(case)
                boot["events"] = [r for r in boot["events"] if r[1] != "handoff.guard"]
                with self.assertRaisesRegex(BadTrace, "handoff.guard"):
                    check_boot(case, boot)

    def test_boundary_is_not_late(self):
        self.bad("boundary", "timer.report", ["late", 100, True], "timer outcome")

    def test_late_is_verified_even_if_timer_wakes_later(self):
        self.bad("late", "timer.report", ["unverified", None, True], "timer outcome")
        self.bad("late", "timer.report", ["late", 103, False], "timer outcome")

    def test_missing_record_does_not_prove_guard_or_protection(self):
        for case in (*INTERRUPTED, "unreadable", "stale"):
            with self.subTest(case=case):
                self.bad(
                    case,
                    "timer.report",
                    ["unverified", None, True, "protected"],
                    "timer outcome",
                )

    def test_guard_observed_separately_on_either_side_of_check(self):
        for case, expected in INTERRUPTED.items():
            for observation in ("guard.before", "guard.after"):
                with self.subTest(case=case, observation=observation):
                    self.bad(
                        case,
                        observation,
                        not expected,
                        "independent guard observations",
                    )

    def test_write_and_restore_is_still_a_write(self):
        data = examples()
        rows = data["pre-remove"]["events"]
        i = Trace(rows).at("timer.report")[0]
        rows[i:i] = [
            [110, "policy.write", "temporary"],
            [110, "policy.write", "restore"],
        ]
        with self.assertRaisesRegex(BadTrace, "policy write during check"):
            check_bundle(data)

    def test_other_check_or_lock_cannot_authorize_recovery(self):
        for case in INTERRUPTED:
            with self.subTest(case=case):
                self.bad(
                    case,
                    "recover.check",
                    ["previous-cold-arm", 100, "ran"],
                    "original check",
                )
                self.bad(case, "recover.lock", "other-lock", "ownership lock")

    def test_all_four_fresh_readbacks_are_required(self):
        for case in INTERRUPTED:
            for path in PATHS:
                with self.subTest(case=case, path=path):
                    self.bad(
                        case,
                        "recover.read." + path,
                        [[], "effective"],
                        "fresh effective",
                    )

    def test_recovery_does_not_backdate_reset_or_erase(self):
        for case in INTERRUPTED:
            arm = "boot-" + case
            with self.subTest(case=case):
                self.bad(case, "recover.publish", [arm, 98], "record fresh recovery")
                self.bad(
                    case, "history.after", [arm, 123, True], "keep original deadline"
                )
                self.bad(
                    case, "history.after", [arm, 100, False], "keep original deadline"
                )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--examples", action="store_true")
    mode.add_argument("--check", type=Path, metavar="FILE")
    args = cli.parse_args()
    if args.examples:
        print(json.dumps(examples(), indent=2))
    elif args.check is not None:
        try:
            check_bundle(json.loads(args.check.read_bytes()))
        except (OSError, KeyError, ValueError, TypeError) as exc:
            sys.exit(f"FAIL: {exc}")
        print(
            "PASS: handoff observations match; source and capture provenance checked separately"
        )
    else:
        unittest.main(argv=[sys.argv[0]], verbosity=2)
