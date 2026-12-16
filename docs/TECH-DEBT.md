# Technical debt register

Written 2026-12-15 from a measured review of this repository. Numbers below come
from commands run that day, not from memory. Surflare itself is retired to cold
standby until June 2027, so Surflare-only logic is explicitly out of the
investment list; Zoro and DMIT are live and share this code and this test base.

## P0 -- do first

### 1. Host-side Zoro and DMIT assets are not in the repository

The DMIT delivery (`stage_dmit.py`, `my.cnf`, `acceptance.sh`, deployment log)
lived only under scratch. `/etc/zoro-n100-primary.json`, `/etc/smartdns/custom.conf`
and the Zoro xray config live only on the hosts. A reinstall loses them.
Secrets stay in `pass`; only templates and scripts belong here.

### 2. Twelve worktrees hold branches already merged into master

Measured with `git merge-base --is-ancestor <branch> master` per worktree.
Also unmerged: `feat/socks-diag-inbound`, `fix/flap-review-baseline-20261206`
(WIP), `fix/pr8-closeout`, `fix/retired-policy`, `fix/zoro-quota-month-select`.
Each unmerged branch needs a decision: merge, close, or keep with a reason.

### 3. A hung test costs the whole run's evidence

Measured 2026-12-15: `SHFMT=... timeout -k 10s 900s bash scripts/run-tests.sh`
returned **124** and left a **0-byte** log. Results are written to a temp file
and per-test logs to a temp dir, both deleted by `cleanup()`, and the summary is
only printed after every test has run, so a timeout leaves nothing to diagnose.
The signal handler also kills only the current wrapper PID, not its children.

Required behaviour: a result line per test as it finishes, logs kept after the
run whatever the exit, and the whole test process group killed on a signal.

## P1 -- next time the area is touched

4. `surflare_watchdog.sh` is 12,723 lines with 207 functions. Tests can only
   reach what `source` can see: functions after line 5605 and the main-loop
   functions defined inside `while` are unreachable that way. Split by leaf
   extraction, Zoro/DMIT first; do not rewrite it in one pass.
5. `.planning/specs/2026-10-09-self-hosted-tunnel-spec.md` is 363 lines with 24
   amendment sections. The body said DMIT was not yet bought after it was
   delivered. Rewrite the body as current architecture plus change history
   instead of appending more amendments.

## P2 -- background

7. shfmt baseline exempts 12,673 lines across 116 files, 16.8% of the 75,529
   tracked shell/python lines. Shrink it file by file when a file is touched.
8. 22 TODO/FIXME/deprecated markers in the main script, undecided.
9. `.planning/` holds 3.8 GB of evidence with no retention rule.

## Verified good

- N100 `/usr/local/sbin/surflare_watchdog.sh` and `/usr/bin/zoro-exit` md5 match
  the repository copies exactly; no drift on those two.

## Status 2026-12-16

- P0-1 done: `d68b84f` on `feat/exit-assets` (`deploy/dmit`, `deploy/zoro`), independent review CLEAN.
- P0-3 done: `c999120` on `fix/test-suite-incremental-evidence`, independent review CLEAN.
- P1-6 done on `fix/smartdns-vendored-copy`: the stale vendored script and its
  install-time copy block are removed. The recovery lab reads the frozen fixture
  at `tests/fixtures/smartdns-init`, and the health check accepts both the 2023
  in-function guard and the 2025 call-site guard.
- P0-2 partial: four clean merged worktrees removed. Seven merged worktrees still hold uncommitted files and need an owner decision before removal: `feat/boot-handoff-tests`, `fix/deploy-private-stage-audit`, `fix/zoro-443-hardening`, `fix/zoro-no-fallback`, `feat/zoro-only-design`, `fix/zoro-probe-closeout-20261207`, `fix/zoro-probe-evidence`.
