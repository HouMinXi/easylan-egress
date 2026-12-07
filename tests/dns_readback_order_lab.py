"""Keep DNS ownership independent of declaration-kind listing order."""

import contextlib
import copy
import io
import json
import os
import runpy
import subprocess
from itertools import permutations, zip_longest
from pathlib import Path

ROOT = Path('/repo')
WD = ROOT / 'surflare_watchdog.sh'
HELPER = ROOT / 'router/lib/dns_transition.py'
HANDLE = 73
SCHEMA_ERROR = 'DNS table ownership or schema differs'
HANDLE_ERROR = 'DNS table has no native handle'


def command(*args, data=None):
    """Run a setup command; never count setup errors as validator refusal."""
    reply = subprocess.run(args, input=data, capture_output=True, text=True,
                           timeout=12, check=False)
    if reply.returncode:
        raise RuntimeError(f'{args!r}: {reply.returncode}: {reply.stderr}')
    return reply.stdout


def shell(body, *args):
    """Call the shipped watchdog without entering its daemon loop."""
    return command('bash', '-c', '. "$1" --source-only || exit 70\n' + body,
                   'dns-readback', str(WD), *args)


def declaration_view(schema, kinds):
    """Regroup kinds without altering bodies or their within-kind order."""
    return [copy.deepcopy(row)
            for kind in kinds for row in schema if kind in row]


def object_body(rows, kind):
    """Select a fixture object without relying on the fixture row order."""
    return [row[kind] for row in rows if kind in row][0]


def with_handles(schema):
    """Add synthetic native identities without changing policy content."""
    rows = copy.deepcopy(schema)
    for index, row in enumerate(rows):
        value = next(iter(row.values()))
        value['handle'] = HANDLE if 'table' in row else 100 + index
    return rows


def mutations(schema):
    """Change one policy property per negative, not kind listing order."""
    rows = copy.deepcopy(schema)
    object_body(rows, 'table')['comment'] = 'foreign owner'
    yield 'table-owner', rows
    rows = copy.deepcopy(schema)
    object_body(rows, 'chain')['prio'] = -169
    yield 'chain-priority', rows
    rows = copy.deepcopy(schema)
    object_body(rows, 'set')['type'] = 'ether_addr'
    yield 'set-type', rows
    rows = copy.deepcopy(schema)
    object_body(rows, 'set')['elem'] = ['192.0.2.2']
    yield 'unexpected-members-in-terse-readback', rows
    for kind in ('table', 'chain', 'set', 'rule'):
        rows = copy.deepcopy(schema)
        rows.append({kind: copy.deepcopy(object_body(rows, kind))})
        yield 'duplicate-' + kind, rows
    rows = copy.deepcopy(schema)
    rows.append({'object': {
        'family': object_body(schema, 'table')['family'],
        'table': 'dns_enforce', 'name': 'foreign',
    }})
    yield 'unknown-object', rows
    rows = copy.deepcopy(schema)
    indices = [index for index, row in enumerate(rows) if 'rule' in row]
    rows[indices[0]], rows[indices[-1]] = rows[indices[-1]], rows[indices[0]]
    yield 'rule-order', rows
    rows = copy.deepcopy(schema)
    rows.pop(indices[0])
    yield 'missing-rule', rows
    yield 'missing-table', [row for row in schema if 'table' not in row]
    rows = copy.deepcopy(schema)
    expr = object_body(rows, 'rule')['expr']
    if len(expr) < 2 or expr[0] == expr[-1]:
        raise RuntimeError('expression-order fixture would not change policy')
    expr[0], expr[-1] = expr[-1], expr[0]
    yield 'expression-order', rows
    rows = copy.deepcopy(schema)
    rows[indices[-1]]['rule']['expr'][-1] = {'accept': None}
    yield 'rule-verdict', rows
    yield 'schema-without-table', [row for row in schema if 'table' not in row]
    indices = [index for index, row in enumerate(schema) if 'set' in row]
    if len(indices) > 1:
        rows = copy.deepcopy(schema)
        rows[indices[0]], rows[indices[1]] = rows[indices[1]], rows[indices[0]]
        yield 'same-kind-order', rows


def views(schema, raw):
    """List native, cross-kind and independently corrupted readbacks."""
    native = [row for row in json.loads(raw)['nftables']
              if 'metainfo' not in row]
    yield 'native', native, object_body(native, 'table')['handle'], None
    for kinds in permutations(('table', 'chain', 'set', 'rule')):
        rows = with_handles(declaration_view(schema, kinds))
        yield '-'.join(kinds), rows, HANDLE, None
    rules = [row for row in schema if 'rule' in row]
    other = [row for row in schema if 'rule' not in row]
    rows = [row for pair in zip_longest(rules, other)
            for row in pair if row is not None]
    yield 'interleaved', with_handles(rows), HANDLE, None
    for label, rows in mutations(schema):
        error = (HANDLE_ERROR if label == 'schema-without-table'
                 else SCHEMA_ERROR)
        yield label, with_handles(rows), None, error
    rows = with_handles(schema)
    object_body(rows, 'table')['handle'] = 1
    yield 'minimum-handle', rows, 1, None
    for handle in (0, -1, 1.5, True, '73', None):
        rows = with_handles(schema)
        object_body(rows, 'table')['handle'] = handle
        yield f'invalid-handle-{handle!r}', rows, None, HANDLE_ERROR
    rows = with_handles(schema)
    del object_body(rows, 'table')['handle']
    yield 'missing-handle', rows, None, HANDLE_ERROR


def install_shim():
    """Replay the terse read command and record each fake nft invocation."""
    shim = Path('/tmp/tools')
    shim.mkdir()
    marker = Path('/tmp/nft-invocations')
    marker.write_text('', encoding='ascii')
    fake_nft = shim / 'nft'
    script = '\n'.join((
        '#!/bin/sh',
        'printf x >> /tmp/nft-invocations',
        '[ "$#" -eq 7 ] || exit 64',
        '[ "$1" = -j ] && [ "$2" = -t ] && [ "$3" = -p ] || exit 64',
        '[ "$4" = list ] && [ "$5" = table ] || exit 64',
        '[ "$6" = "$DNS_FAMILY" ] && [ "$7" = dns_enforce ] || exit 64',
        'exec /usr/bin/cat /tmp/readback.json',
    ))
    fake_nft.write_text(script + '\n', encoding='ascii')
    fake_nft.chmod(0o755)
    return str(shim) + ':' + os.environ['PATH'], marker


def python_accepts(namespace, family, schema, handle, error, marker, label):
    """Require both the intended result and a call through fake nft."""
    before = marker.stat().st_size
    expected = ('refused', error) if error is not None else ('handle', handle)
    try:
        observed = namespace['table'](family, copy.deepcopy(schema))
    except namespace['Refused'] as exc:
        outcome = ('refused', str(exc))
        accepted = error is not None and str(exc) == error
    except Exception as exc:
        outcome = ('exception', type(exc).__name__, str(exc))
        accepted = False
    else:
        outcome = ('handle', type(observed).__name__, observed)
        accepted = (error is None and isinstance(observed, int)
                    and not isinstance(observed, bool) and observed == handle)
    calls = marker.stat().st_size - before
    ok = accepted and calls == 1
    if not ok:
        print(f'DIAGNOSTIC: {label}/python expected={expected!r} '
              f'observed={outcome!r} calls={calls}')
    return ok


def shell_accepts(family, schema, handle, error, env, marker, label):
    """Require the jq verdict and a call through fake nft."""
    before = marker.stat().st_size
    result = subprocess.run(
        ['bash', '-c', '. "$1" --source-only || exit 70\n'
         '_dns_enforce_handle "$2" "$3"',
         'dns-readback', str(WD), family, json.dumps(schema)],
        env=env, capture_output=True, text=True, timeout=12, check=False,
    )
    calls = marker.stat().st_size - before
    expected = (4, '', '') if error is not None else (0, str(handle) + '\n', '')
    observed = (result.returncode, result.stdout, result.stderr)
    ok = calls == 1 and observed == expected
    if not ok:
        print(f'DIAGNOSTIC: {label}/shell expected={expected!r} '
              f'observed={observed!r} calls={calls}')
    return ok


def check_family(namespace, family, path, marker):
    """Run each view through the shipped Python and jq subprocess paths."""
    schema = json.loads(shell('_dns_enforce_schema "$2"', family))
    command('nft', '-j', '-f', '-', data=json.dumps({
        'nftables': [{'add': row} for row in schema],
    }))
    raw = command('nft', '-j', '-t', '-p', 'list', 'table',
                  family, 'dns_enforce')
    env = {**os.environ, 'PATH': path, 'DNS_FAMILY': family}
    namespace['table'].__globals__['ENV'] = env
    results = []
    for label, rows, handle, error in views(schema, raw):
        policy_schema = schema
        if label == 'schema-without-table':
            policy_schema = [row for row in schema if 'table' not in row]
        Path('/tmp/readback.json').write_text(json.dumps({
            'nftables': [{'metainfo': {'json_schema_version': 1}}, *rows],
        }), encoding='ascii')
        case = f'{family}/{label}'
        results.append((case + '/python', python_accepts(
            namespace, family, policy_schema, handle, error, marker, case)))
        results.append((case + '/shell', shell_accepts(
            family, policy_schema, handle, error, env, marker, case)))
    results.extend(check_diagnostics(namespace, family, schema, env, marker))
    command('nft', 'delete', 'table', family, 'dns_enforce')
    return results


def check_diagnostics(namespace, family, schema, env, marker):
    """Pin expected and observed evidence for ordinary validator failures."""
    valid = with_handles(schema)
    invalid = copy.deepcopy(valid)
    object_body(invalid, 'table')['comment'] = 'foreign owner'
    scenarios = (
        ('unexpected-acceptance', valid, None, SCHEMA_ERROR,
         ('handle', 'int', HANDLE), (0, '73\n', '')),
        ('wrong-refusal', invalid, None, HANDLE_ERROR,
         ('refused', SCHEMA_ERROR), (4, '', '')),
        ('unexpected-refusal', invalid, HANDLE, None,
         ('refused', SCHEMA_ERROR), (4, '', '')),
        ('wrong-handle', valid, HANDLE + 1, None,
         ('handle', 'int', HANDLE), (0, '73\n', '')),
    )
    results = []
    for name, rows, handle, error, py_observed, sh_observed in scenarios:
        Path('/tmp/readback.json').write_text(json.dumps({
            'nftables': [{'metainfo': {'json_schema_version': 1}}, *rows],
        }), encoding='ascii')
        label = f'{family}/diagnostic-{name}'
        py_output = io.StringIO()
        with contextlib.redirect_stdout(py_output):
            py_ok = python_accepts(namespace, family, schema, handle, error,
                                   marker, label)
        sh_output = io.StringIO()
        with contextlib.redirect_stdout(sh_output):
            sh_ok = shell_accepts(family, schema, handle, error, env, marker,
                                 label)
        py_expected = ('refused', error) if error is not None else (
            'handle', handle)
        sh_expected = (4, '', '') if error is not None else (
            0, str(handle) + '\n', '')
        outcomes = [('python', py_ok, py_output, py_expected, py_observed)]
        # jq exposes one refusal status, not separate refusal messages.
        if name != 'wrong-refusal':
            outcomes.append(('shell', sh_ok, sh_output, sh_expected,
                             sh_observed))
        for language, ok, output, expected, observed in outcomes:
            diagnostic = (f'DIAGNOSTIC: {label}/{language} '
                          f'expected={expected!r} observed={observed!r} '
                          'calls=1\n')
            results.append((f'{label}/{language}',
                            not ok and output.getvalue() == diagnostic))
    return results


def main():
    """Require the wrapper's private namespaces before creating any policy."""
    if (Path.cwd() != Path('/tmp') or os.getuid() != 0
            or os.readlink('/proc/self/ns/net') == os.environ['HOST_NET']):
        raise RuntimeError('private filesystem and network namespace required')
    namespace = runpy.run_path(str(HELPER))
    path, marker = install_shim()
    results = []
    for family in ('ip', 'inet'):
        results.extend(check_family(namespace, family, path, marker))
    for label, ok in results:
        print(('PASS: ' if ok else 'FAIL: ') + label, flush=True)
    passed = sum(ok for _, ok in results)
    print(f'RESULT: {passed}/{len(results)} DNS readback checks passed',
          flush=True)
    return 1 if passed != len(results) else 0


if __name__ == '__main__':
    raise SystemExit(main())
