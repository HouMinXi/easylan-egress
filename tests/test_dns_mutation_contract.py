"""Regression checks for the opt-in DNS mutation adapter itself."""

import json
import re
import runpy
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = runpy.run_path(str(ROOT / 'tests/test_dns_transition_mutation.py'))


def test_case_matrix_matches_shell_entry():
    script = (ROOT / 'tests/test_dns_transition_entry.sh').read_text()
    loop = re.search(r'for case in (.*); do', script)
    assert loop is not None
    cases = shlex.split(loop[1])
    direct = re.findall(r'run_case "\$mode" "\$session" ([a-z-]+)', script)
    shell_cases = cases + direct
    assert len(shell_cases) == len(set(shell_cases))
    assert len(ADAPTER['CASES']) == len(set(ADAPTER['CASES']))
    assert set(shell_cases) == set(ADAPTER['CASES'])


def test_unknown_case_is_rejected():
    result = subprocess.run(
        ['bash', str(ROOT / 'tests/test_dns_transition_entry.sh'),
         'rule', 'surflare', 'stale-booot'],
        cwd=ROOT, capture_output=True, text=True, check=False, timeout=45,
    )
    if result.returncode == 2 and result.stdout.startswith('SKIP:'):
        pytest.exit('DNS transition lab unavailable: ' + result.stdout.strip(), returncode=2)
    assert result.returncode != 0, result.stdout + result.stderr
    assert 'unknown DNS transition case' in result.stdout + result.stderr
    assert 'predecessor installed by real DNS writer' not in result.stdout
    assert 'RESULT: one DNS transition case completed' not in result.stdout


@pytest.mark.parametrize('subject', ('adapter', 'unknown-case'))
def test_unavailable_lab_aborts_measurement(tmp_path, monkeypatch, subject):
    tools = tmp_path / 'tools'
    tools.mkdir()
    for name in ('bash', 'dirname'):
        target = shutil.which(name)
        assert target is not None
        (tools / name).symlink_to(target)
    evidence = tmp_path / 'evidence'
    evidence.mkdir()
    monkeypatch.setenv('PATH', str(tools))
    monkeypatch.delenv('DNS_MUTATION_PYTHON', raising=False)
    monkeypatch.setenv('DNS_MUTATION_LOG_ROOT', str(evidence))
    request = SimpleNamespace(node=SimpleNamespace(nodeid='unavailable-lab'))
    with pytest.raises(pytest.exit.Exception) as stopped:
        if subject == 'unknown-case':
            test_unknown_case_is_rejected()
        else:
            ADAPTER['test_installed_dns_transition'](
                'rule', 'surflare', 'basic', tmp_path, request)
    assert stopped.value.returncode == 2
    if subject == 'unknown-case':
        assert 'lab unavailable' in str(stopped.value)
        return
    records = [json.loads(p.read_text()) for p in evidence.glob('*.json')]
    assert len(records) == 1
    assert records[0]['outcome'] == 'blocked'
    assert records[0]['command_exit'] == 2
    assert 'SKIP: DNS transition lab requires bwrap' in records[0]['stdout']
    assert 'AssertionError' not in records[0]['traceback']


def test_child_reports_observed_module(tmp_path, monkeypatch):
    import mutmut.configuration

    child = runpy.run_path(str(ROOT / 'tests/fixtures/dns_mutation_child.py'))
    target = tmp_path / 'installed.py'
    target.write_text('def main():\n    return 0\n')
    evidence = tmp_path / 'evidence'
    evidence.mkdir()
    monkeypatch.setenv('DNS_MUTATION_RECEIPTS', str(evidence))
    monkeypatch.setattr(sys, 'argv', [
        'child', '-I', '-B', '/usr/local/lib/surflare/dns_transition.py',
    ])
    monkeypatch.setattr(child['os'], 'chdir', lambda path: None)
    monkeypatch.setattr(mutmut.configuration, 'config', lambda: None)
    actual_run = runpy.run_path
    monkeypatch.setattr(
        child['runpy'], 'run_path',
        lambda path, run_name: actual_run(str(target), run_name='observed.fixture'),
    )
    original_read = Path.read_bytes
    monkeypatch.setattr(
        Path, 'read_bytes',
        lambda path: original_read(target) if str(path) ==
        '/usr/local/lib/surflare/dns_transition.py' else original_read(path),
    )
    assert child['main']() == 0
    records = [json.loads(p.read_text()) for p in evidence.glob('*.json')]
    assert len(records) == 1
    assert records[0]['module'] == 'observed.fixture'
