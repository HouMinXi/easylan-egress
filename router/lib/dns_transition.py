"""Run the DNS phase of an explicit guarded session transition.

The watchdog owns the lock, schemas and nft write. This module owns the
current-attempt journal and reconciliation. It never releases protection.
"""

import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

WD = Path('/usr/local/sbin/surflare_watchdog.sh')
MODE = Path('/etc/surflare/mode.conf')
ROOT = Path('/etc/surflare/dns-transition')
LOCK = Path('/var/lock/zoro-exit.lock')
REQUEST = Path('/etc/zoro-exit.requested')
PENDING_OFF = Path('/etc/zoro-exit.pending-off')
TEMPLATE = Path('/etc/surflare-lan-tproxy.nft')
BYPASS = Path('/etc/surflare/bypass-macs.conf')
INSTALLED_SELF = Path('/usr/local/lib/surflare/dns_transition.py')
SELF = Path(__file__).absolute()
FAMILY = {'surflare': 'ip', 'retired': 'inet'}
ENV = {key: value for key, value in os.environ.items()
       if key in ('PATH', 'LC_ALL', 'LANG')}


class Refused(Exception):
    """A prerequisite or native readback cannot support a change."""


def require(ok, message):
    if not ok:
        raise Refused(message)


def secure_bytes(path, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and info.st_nlink == 1 and not info.st_mode & 0o022,
                'untrusted input file')
        require(not private or stat.S_IMODE(info.st_mode) == 0o600,
                'attempt files must have mode 600')
        data = stream.read(1024 * 1024 + 1)
        require(len(data) <= 1024 * 1024, 'input file is too large')
        return data


def code_paths():
    """Use the running release, never independently follow three live links."""
    if SELF == INSTALLED_SELF:
        return {WD: WD, TEMPLATE: TEMPLATE, INSTALLED_SELF: SELF}
    root = SELF.parents[4]
    releases = Path('/etc/surflare/releases')
    rollback = root.name == 'prev' and root.parent.name.startswith('rollback-')
    require((root.parent == releases or
             (rollback and root.parent.parent == Path('/etc/surflare')))
            and SELF == root / str(INSTALLED_SELF).lstrip('/')
            and root.resolve(strict=True) == root,
            'helper is not in a pinned installed release')
    marker = secure_bytes(root / '.bundle-release').decode('ascii').strip()
    require(bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}', marker)),
            'invalid installed release marker')
    paths = {path: root / str(path).lstrip('/')
             for path in (WD, TEMPLATE, INSTALLED_SELF)}
    require(all(path.resolve(strict=True) == pinned for path, pinned in paths.items()),
            'active bundle changed or contains mixed generations')
    return paths


def sha(path):
    return hashlib.sha256(secure_bytes(path)).hexdigest()


def save(path, value, *, mode=0o600):
    """Publish one journal/mode generation, including its directory entry."""
    data = value if isinstance(value, bytes) else (
        json.dumps(value, sort_keys=True, indent=2) + '\n').encode('ascii')
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def run(*args, data=None, held=False):
    reply = subprocess.run(args, input=data, text=True, capture_output=True,
                           env=ENV, timeout=12, pass_fds=(8,) if held else (),
                           check=False)
    require(reply.returncode == 0,
            f'command {Path(args[0]).name} failed ({reply.returncode}): '
            + reply.stderr.strip()[:240])
    return reply.stdout


def shell(body, *args, held=False, data=None):
    return run('/bin/bash', '-c', '. "$1" --source-only || exit 70\n' + body,
               'dns-transition', str(code_paths()[WD]), *args, held=held, data=data)


def nft(*args, terse=False):
    flags = ('-j', '-t', '-p') if terse else ('-j', '-a', '-p')
    blob = json.loads(run('nft', *flags, *args))
    require(isinstance(blob.get('nftables'), list), 'invalid native nft response')
    return [x for x in blob['nftables'] if 'metainfo' not in x]


def families():
    return [r['table']['family'] for r in nft('list', 'tables')
            if r.get('table', {}).get('name') == 'dns_enforce']


def table(family, schema):
    rows = nft('list', 'table', family, 'dns_enforce', terse=True)
    clean = [{kind: {k: v for k, v in obj.items() if k != 'handle'}
              for kind, obj in row.items()} for row in rows]

    def ordered_groups(items):
        groups = {}
        for row in items:
            kind = tuple(sorted(row))
            groups.setdefault(kind, []).append(row)
        return groups

    # Grouping ignores cross-kind ordering but preserves each group's sequence.
    require(ordered_groups(clean) == ordered_groups(schema),
            'DNS table ownership or schema differs')
    handle = next((row['table'].get('handle') for row in rows
                   if 'table' in row), None)
    require(type(handle) is int and handle > 0, 'DNS table has no native handle')
    return handle


def members(family):
    rows = nft('list', 'table', family, 'dns_enforce')
    result = {}
    for row in rows:
        item = row.get('set')
        if not item:
            continue
        name = item['name']
        expected = {'vpn_bypass': 4, 'vpn_bypass6': 6}.get(name)
        require(expected is not None, 'foreign set in DNS table')
        entries = item.get('elem', [])
        require(all(isinstance(x, str) for x in entries), 'non-address DNS member')
        require(all(ipaddress.ip_address(x).version == expected for x in entries),
                'wrong address family in DNS exception')
        result[name] = sorted(set(entries))
    return result


def verify_guard(value):
    require(isinstance(value, dict) and set(value) == {'family', 'name'}
            and value['family'] == 'inet'
            and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,47}', value['name']),
            'invalid temporary guard identity')
    rows = nft('list', 'table', 'inet', value['name'])
    require(len([r for r in rows if 'table' in r]) == 1,
            'temporary protection table is missing')
    chains = [r['chain'] for r in rows if 'chain' in r]
    require(len(chains) == 2 and {c.get('hook') for c in chains} == {'forward', 'output'}
            and all(c.get('type') == 'filter' and c.get('policy') == 'drop'
                    and type(c.get('prio')) is int and c['prio'] <= -200 for c in chains),
            'temporary protection must cover forwarding and output in both families')
    expected = [('forward', 'br-lan'), ('output', 'lo'), ('output', 'br-lan')]
    actual = []
    names = {c['name']: c['hook'] for c in chains}
    for row in rows:
        rule = row.get('rule')
        if rule is None:
            continue
        expr = rule.get('expr')
        require(isinstance(expr, list) and len(expr) == 2
                and expr[1] == {'accept': None}
                and set(expr[0]) == {'match'}, 'unknown temporary guard exception')
        match = expr[0]['match']
        require(match.get('op') == '=='
                and match.get('left') == {'meta': {'key': 'oifname'}}
                and isinstance(match.get('right'), str), 'unscoped guard exception')
        actual.append((names.get(rule['chain']), match['right']))
    require(sorted(actual) == sorted(expected),
            'guard must retain only local loopback and LAN recovery permissions')
    return rows


def validate(clear, raw, journal=None, *, clearance_path):
    require(secure_bytes(clearance_path, private=True) == raw,
            'current cleanup clearance was lost or changed')
    require(clear.get('helper_sha256') == sha(SELF), 'executing coordinator identity changed')
    require(clear.get('version') == 1 and type(clear.get('version')) is int,
            'unsupported clearance version')
    attempt = clear.get('attempt')
    require(isinstance(attempt, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', attempt),
            'invalid attempt identity')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    require(clear.get('boot_id') == boot and clear.get('target') == os.uname().nodename,
            'clearance belongs to another boot or target')
    source, target = clear.get('source', {}), clear.get('destination', {})
    require(set(source) == set(target) == {'mode', 'session'}
            and source['mode'] == target['mode'] and source['mode'] in ('rule', 'global')
            and {source['session'], target['session']} == set(FAMILY),
            'only the two explicit session directions are supported')
    paths = code_paths()
    require(clear.get('writer_sha256') == sha(paths[WD]), 'executing writer identity changed')
    # Exception members are captured from the kernel, not from DHCP leases.
    # Unrelated lease renewal must not strand a committed family replacement.
    require(set(clear.get('inputs', {})) == {str(TEMPLATE), str(BYPASS)}
            and all(sha(paths.get(Path(p), Path(p))) == h for p, h in clear['inputs'].items()),
            'selected policy input changed')
    cleanup = clear.get('cleanup', {})
    require(isinstance(cleanup.get('owner'), str) and bool(cleanup['owner'])
            and cleanup.get('checked') is True and cleanup.get('launches_disabled') is True
            and type(cleanup.get('outstanding')) is int and cleanup['outstanding'] == 0
            and cleanup.get('inventory') == [],
            'this entry requires a checked-empty cleanup inventory and owner clearance')
    require(secure_bytes(REQUEST) == b'off\n' and not os.path.lexists(PENDING_OFF),
            'requested off must be durable and settled')
    selection = shell('_read_session_mode "$MODE_CONF" policy').strip()
    choices = {f"{source['mode']} {source['session']}"}
    if journal is not None:
        choices.add(f"{target['mode']} {target['session']}")
        require(journal.get('clearance_sha256') == hashlib.sha256(raw).hexdigest()
                and journal.get('clearance') == clear, 'attempt clearance changed')
    require(selection in choices, 'installed selection is unknown or changed')
    source_bytes = secure_bytes(MODE)
    if selection == f"{source['mode']} {source['session']}":
        require(hashlib.sha256(source_bytes).hexdigest() == clear.get('source_mode_sha256'),
                'predecessor mode bytes changed')
    else:
        require(journal is not None and source_bytes == destination_mode(clear),
                'installed target mode differs from this attempt')
    guard = verify_guard(clear.get('guard'))
    return source_bytes, guard


def destination_mode(clear):
    return ('MODE="{mode}"\nSESSION_MODE="{session}"\n'.format(
        **clear['destination'])).encode('ascii')


def verify_lock():
    require(os.getuid() == 0, 'root is required')
    info = os.fstat(8)
    current = LOCK.stat()
    require((info.st_dev, info.st_ino) == (current.st_dev, current.st_ino),
            'not the existing policy lock')
    # The caller must own fd 8. A second open witnesses contention, not
    # which descriptor holds the lock; only the watchdog launches this entry.
    with LOCK.open('rb') as second:
        try:
            fcntl.flock(second, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
    raise Refused('policy lock is not held')


def execute(action, clearance_path, schemas):
    verify_lock()
    info = ROOT.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
            and not info.st_mode & 0o077, 'attempt directory must be private and root-owned')
    require(clearance_path.parent == ROOT, 'clearance must be in the attempt directory')
    raw = secure_bytes(clearance_path, private=True)
    clear = json.loads(raw)
    require(isinstance(clear, dict), 'clearance must be an object')
    attempt = clear.get('attempt')
    require(isinstance(attempt, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', attempt),
            'invalid attempt identity')
    path = ROOT / (attempt + '.json')
    require(path != clearance_path, 'clearance and journal must be distinct')
    exists = os.path.lexists(path)
    journal = json.loads(secure_bytes(path, private=True)) if exists else None
    old_mode, guard = validate(clear, raw, journal, clearance_path=clearance_path)
    require(action != 'reconcile' or exists, 'no recorded attempt to reconcile')
    if not exists:
        require(action == ('apply' if clear['destination']['session'] == 'retired' else 'rollback'),
                'explicit direction does not match the operation')
    for other in ROOT.glob('*.json'):
        if other in (path, clearance_path):
            continue
        prior = json.loads(secure_bytes(other, private=True))
        require(prior.get('phase') == 'verified', 'another DNS attempt is outstanding')
    old = FAMILY[clear['source']['session']]
    new = FAMILY[clear['destination']['session']]
    if journal is None:
        require(families() == [old], 'expected exactly the predecessor DNS family')
        old_handle = table(old, schemas[old])
        previous = members(old)
        wanted = {'vpn_bypass': previous['vpn_bypass']}
        if new == 'inet':
            result = shell('macs=$(_bypass_macs "$2") || exit 1\n'
                           '_bypass_ipv6_neighbours "$macs"', str(BYPASS))
            wanted['vpn_bypass6'] = sorted({row.split()[0] for row in result.splitlines()
                                          if row.endswith(' 1')})
        journal = {'version': 1, 'phase': 'prepared', 'clearance': clear,
                   'clearance_sha256': hashlib.sha256(raw).hexdigest(),
                   'predecessor_mode': base64.b64encode(old_mode).decode('ascii'),
                   'predecessor_handle': old_handle, 'predecessor_members': previous,
                   'members': wanted}
        validate(clear, raw, clearance_path=clearance_path)
        require(table(old, schemas[old]) == old_handle and members(old) == previous,
                'DNS predecessor changed during preparation')
        save(path, journal)
    else:
        require(journal.get('phase') in ('prepared', 'submitted', 'verified'),
                'unknown attempt phase')
    present = families()
    if present == [old]:
        require(action != 'reconcile' and journal['phase'] == 'prepared',
                'reconciliation found no committed replacement; explicit retry required')
        require(table(old, schemas[old]) == journal['predecessor_handle']
                and members(old) == journal['predecessor_members'],
                'predecessor table generation or exceptions changed')
        validate(clear, raw, journal, clearance_path=clearance_path)
        commands = [{'delete': {'table': {'family': old, 'handle': journal['predecessor_handle']}}},
                    {'create': schemas[new][0]}, *({'add': obj} for obj in schemas[new][1:])]
        for name, elements in journal['members'].items():
            if elements:
                commands.append({'add': {'element': {'family': new, 'table': 'dns_enforce',
                                                     'name': name, 'elem': elements}}})
        try:
            shell('_dns_transition_batch', held=True, data=json.dumps({'nftables': commands}))
        except (Refused, subprocess.TimeoutExpired):
            print('dns_transition=unverified\nphase=write-outcome-unknown')
            return 69
        journal['phase'] = 'submitted'
    else:
        require(present == [new], 'conflicting DNS tables are preserved')
    try:
        if journal['phase'] == 'submitted':
            save(path, journal)
        validate(clear, raw, journal, clearance_path=clearance_path)
        require(families() == [new], 'selected DNS table not confirmed')
        table(new, schemas[new])
        require(members(new) == journal['members'], 'DNS exception readback differs')
        require(verify_guard(clear['guard']) == guard, 'temporary guard changed')
        if secure_bytes(MODE) != destination_mode(clear):
            save(MODE, destination_mode(clear), mode=0o644)
        require(secure_bytes(MODE) == destination_mode(clear), 'installed mode readback failed')
        if journal['phase'] != 'verified':
            journal['phase'] = 'verified'
            save(path, journal)
    except (OSError, Refused, ValueError, subprocess.TimeoutExpired):
        print('dns_transition=unverified\nphase=post-submit-reconciliation')
        return 69
    print('dns_transition=verified\nprotection=retained\nscope=dns-only')
    return 0


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action', choices=('apply', 'rollback', 'reconcile'))
    cli.add_argument('clearance', type=Path)
    options = cli.parse_args()
    try:
        schemas = json.load(sys.stdin)
        require(set(schemas) == {'ip', 'inet'}, 'watchdog schemas are missing')
        return execute(options.action, options.clearance, schemas)
    except (OSError, Refused, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        print('dns_transition=refused\nreason=' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
