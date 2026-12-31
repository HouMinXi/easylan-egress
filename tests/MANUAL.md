# Tests that are not part of the suite

`scripts/run-tests.sh` runs `tests/test_*.sh`. Anything else here is run by hand,
and this file is the reason it is not an oversight: a harness nobody runs looks
like coverage until someone asks which assertion it protects.

These three checks need a router or a specific checkout. The isolated proxy tests below need a separate host setup.

| File | Why it is manual | How to run it |
|---|---|---|
| `ded-exit-inject.sh` | needs `jq` and a captured sing-box config to inject into; the default fixture is committed but a real config is the useful input | `tests/ded-exit-inject.sh [captured-config.json]` on the router |
| `probe_rca_test.sh` | needs root and the live router: it captures routing diagnostics, not assertions on code | `sudo bash tests/probe_rca_test.sh` on the router |
| `range_writer_lab.py --merge-check` | needs git 2.40 or newer for `merge-tree --merge-base` (older git fails at `merge-tree` with exit 1), the sibling worktrees under `.worktrees/` that only exist on the machine that assembled the merge, and no active machine-local git state (non-comment patterns in `.git/info/{exclude,attributes,sparse-checkout,grafts}` or `shallow`, or `filter.*`, `include`/`includeIf`, `core.worktree`, or `core.bare=true` in local git config; git default comment-only templates are accepted); missing worktrees, unreadable repository/scratch workspace, or active local state prints `SKIP:` and exits 2 | `python3 tests/range_writer_lab.py --merge-check --out-dir <dir>` on a clean checkout with those worktrees. On this repository (whose `.git/info/exclude` carries local patterns), pass `--allow-local-state` to proceed: it prints `WARN:` naming the active state, records `machine_local_state` in the archive, and marks the `PASS` line |

Everything else that used to be here was moved into the suite once it turned
out to be self-contained: `run_smoke_tests.sh` (now
`test_cross_validate_smoke.sh`), `tui-picker-loop.sh` (now
`test_tui_picker_loop.sh`), `inject_tproxy_self_dial_guard.sh` (now
`test_tproxy_self_dial_injections.sh`) and `midnight_wrap_inject.sh` (now
`test_midnight_wrap_inject.sh`, which reports SKIP without root).

`tests/test_suite_isolation.sh` checks that every `tests/*.sh` outside the
`test_*` naming is named in this file, so a new manual harness has to be
declared rather than silently escaping the suite.

The Python labs are reached the same way, each through its own `test_*.sh` wrapper:
`smartdns_recovery_lab.py`, `first_fault_alert_lab.py`, `easylan_client_monitoring_lab.py`
(through `test_easylan_client_monitoring_netns.sh`), `range_writer_exit_codes_lab.py`
(through `test_range_writer_exit_codes.sh`, which stubs the two modes and needs no
worktrees, netns or root) and `range_writer_eol_lab.py` (through
`test_range_writer_eol.sh`, which needs git and proves the checkout pin with a
counterfactual). The rest of `range_writer_lab.py` goes through
`test_range_writer_netns.sh`; only its `--merge-check` mode is manual, and
`test_suite_isolation.sh` cannot police that because it only inspects `tests/*.sh`.

Three files carry the `test_` prefix but are Python, so the suite never picks them up
and the isolation check skips them: `test_bridge_dedup.py`, `test_probe_relays.py` and
`test_ripe_fetch_wait.py`. They are listed here so they are not mistaken for coverage.

## Local proxy admission

The default suite runs `test_diversion.py` and `test_health_rounds.py` through their shell wrappers.
It does not run `xray_outlets.py`. That lab needs a trusted Xray binary and private network namespaces.

Follow the [isolated verification instructions](../docs/zoro-and-sessionless.md#isolated-verification) on a disposable test host.
Use `tests/run_xray_outlets.py` from the repository root. Do not start the test module directly.
The separate `--primaries` option runs `xray_primaries.py` under the same isolation checks.

It also checks the opt-in dual service with the pinned OpenWrt shell fixture and a substitute service bus.
It does not install or restart a host service.

Use `--boot` separately to run `xray_boot_guard.py` in the private network.
It checks the startup firewall and the legacy handoff with real proxy listeners.
This test does not start the controller or a host service.

## DNS native mutation adapter

`test_dns_transition_mutation.py` exposes the same eighty-eight namespace cases as
`test_dns_transition_entry.sh` to pytest and the native mutmut engine. It is an
opt-in measurement path, not an additional eighty-eight cases in `scripts/run-tests.sh`.
`test_dns_mutation_contract.py` checks the adapter's invalid-case and unavailable-lab
handling. Run both explicitly with the qualified interpreter:

```sh
python -I -B -m pytest -p no:cacheprovider -q \
    tests/test_dns_mutation_contract.py tests/test_dns_transition_mutation.py
```

The qualified environment uses Python 3.14, pytest 9.2.0 and mutmut 3.8.1 in a
virtual environment outside `/usr` and `/usr/local`. Native mode uses
`DNS_MUTATION_PYTHON` as an opt-in flag, mirrors that active interpreter into the
private lab and forwards child hits into the native collector. The caller owns
`DNS_MUTATION_LOG_ROOT`; it must be a fresh private evidence directory. A missing
lab dependency or unavailable namespace aborts pytest with exit 2, not a mutation
kill. The engine's exit label alone is not acceptance: join its original full key,
stats-to-node mapping and the matching behavioral assertion receipt. Keep broad
mutation sweeps separate from the ordinary shell suite; neither command above
claims a whole-module mutation score.
