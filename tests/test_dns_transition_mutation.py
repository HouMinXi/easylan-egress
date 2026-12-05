"""Expose the existing namespace cases to native Python mutation runners."""

import hashlib
import json
import os
import shlex
import subprocess
import sys
import traceback
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CASES = (
    'basic', 'stale-boot', 'stale-input', 'requested-on', 'pending-off',
    'unowned-table', 'mixed-families', 'guard-bypass', 'guard-unscoped',
    'cleanup-running', 'busy', 'reject', 'post-read', 'clearance-loss', 'packets',
    'bundle', 'bundle-all', 'bundle-mixed', 'bundle-flip',
    'lease-churn', 'lease-reconcile', 'symlink-clearance',
)


@pytest.mark.parametrize('case', CASES)
@pytest.mark.parametrize('session', ('surflare', 'retired'))
@pytest.mark.parametrize('mode', ('rule', 'global'))
def test_installed_dns_transition(mode, session, case, tmp_path, request):
    mutation = 'DNS_MUTATION_PYTHON' in os.environ
    selector = ''
    if mutation:
        from mutmut.mutation.trampoline import get_mutant_under_test

        selector = get_mutant_under_test()
    receipt_dir = tmp_path / 'child-hits'
    receipt_dir.mkdir()
    env = dict(os.environ)
    if mutation:
        launcher = tmp_path / 'python3'
        launcher.write_text(
            '#!/bin/sh\nexec ' + shlex.quote(sys.executable)
            + ' -I -B /repo/tests/fixtures/dns_mutation_child.py "$@"\n'
        )
        launcher.chmod(0o755)
        env.update(DNS_MUTATION_PYTHON=sys.executable,
                   DNS_MUTATION_LAUNCHER=str(launcher),
                   DNS_MUTATION_RECEIPTS=str(receipt_dir),
                   MUTANT_UNDER_TEST=selector)
    outcome = 'passed'
    detail = ''
    receipts = []
    result = None
    try:
        result = subprocess.run(
            ['bash', str(ROOT / 'tests/test_dns_transition_entry.sh'),
             mode, session, case], cwd=ROOT, env=env, capture_output=True,
            text=True, timeout=45, check=False,
        )
        receipts = [json.loads(p.read_text()) for p in sorted(receipt_dir.glob('*.json'))]
        if result.returncode == 2 and result.stdout.startswith('SKIP:'):
            pytest.exit('DNS transition lab unavailable: ' + result.stdout.strip(), returncode=2)
        assert result.returncode == 0, result.stdout + result.stderr
        assert f'CASE: {mode}/{session}/{case}' in result.stdout
        assert 'RESULT: one DNS transition case completed' in result.stdout
        if case == 'stale-boot':
            assert 'reason=clearance belongs to another boot or target' in result.stdout
        # A busy lock refuses before the Python coordinator is launched.
        if mutation and case != 'busy':
            assert receipts, 'the installed child produced no mutation evidence'
        expected = hashlib.sha256((ROOT / 'router/lib/dns_transition.py').read_bytes()).hexdigest()
        for receipt in receipts:
            assert receipt['selector'] == selector
            assert receipt['source_sha256'] == expected
            assert receipt['module'] == 'router.lib.dns_transition'
            assert receipt['executable'] == sys.executable
        if selector == 'stats':
            from mutmut.stats import record_trampoline_hit

            for hit in {hit for receipt in receipts for hit in receipt['hits']}:
                record_trampoline_hit(hit)
    except pytest.exit.Exception:
        outcome = 'blocked'
        detail = traceback.format_exc()
        raise
    except BaseException:
        outcome = 'failed'
        detail = traceback.format_exc()
        raise
    finally:
        evidence_root = os.environ.get('DNS_MUTATION_LOG_ROOT')
        if evidence_root:
            record = {
                'selector': selector, 'nodeid': request.node.nodeid,
                'outcome': outcome, 'traceback': detail, 'receipts': receipts,
                'command_exit': result.returncode if result else None,
                'stdout': result.stdout if result else '',
                'stderr': result.stderr if result else '',
            }
            path = Path(evidence_root) / (uuid.uuid4().hex + '.json')
            with path.open('x') as stream:
                json.dump(record, stream, indent=2)
                stream.write('\n')
