"""Qualify the installed DNS transition CLI in a private kernel namespace."""

import ast
import hashlib
import json
import os
import runpy
import shutil
import sys
from pathlib import Path

F = runpy.run_path('/repo/tests/fixtures/retired_dns_enforcement.py')
CMD = F['cmd']
WD = Path('/usr/local/sbin/surflare_watchdog.sh')
MODE = F['MODE']
TEMPLATE = Path('/etc/surflare-lan-tproxy.nft')
ROOT = Path('/etc/surflare/dns-transition')
CLEAR = ROOT / 'clearance.json'


def require(value, message):
    if not value:
        raise AssertionError(message)
    print('PASS: ' + message, flush=True)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rules():
    return json.loads(CMD('nft', '-j', '-a', '-p', 'list', 'ruleset').stdout)


def install(mode, session, *, packets=False):
    Path('/usr/local/sbin').mkdir(parents=True, exist_ok=True)
    Path('/usr/local/lib/surflare').mkdir(parents=True, exist_ok=True)
    ROOT.mkdir(parents=True, exist_ok=True)
    ROOT.chmod(0o700)
    WD.write_bytes(Path('/repo/surflare_watchdog.sh').read_bytes())
    helper = Path('/repo/router/lib/dns_transition.py')
    if helper.is_file():
        shutil.copyfile(helper, '/usr/local/lib/surflare/dns_transition.py')
    F['select_mode'](mode, session)
    TEMPLATE.write_bytes(Path(f'/repo/router/{mode}/surflare-lan-tproxy.nft').read_bytes())
    F['BYPASS'].write_text(F['CLIENT_MAC'] + '\n', encoding='ascii')
    F['LEASES'].write_text(f"0 {F['CLIENT_MAC']} {F['CLIENT'][0]} client *\n", encoding='ascii')
    Path('/etc/openwrt_release').write_text('OpenWrt\n', encoding='ascii')
    Path('/dev/kmsg').touch(exist_ok=True)
    Path('/var/lock').mkdir(parents=True, exist_ok=True)
    Path('/etc/zoro-exit.requested').write_text('off\n', encoding='ascii')
    Path('/etc/zoro-exit.pending-off').unlink(missing_ok=True)
    if packets:
        Path('/etc/passwd').write_text('root:x:0:0:root:/:/bin/bash\n', encoding='ascii')
        Path('/etc/group').write_text('root:x:0:\n', encoding='ascii')
        # Fixed, isolated lab addresses do not need link-local duplicate detection.
        CMD('sysctl', '-q', '-w', 'net.ipv6.conf.default.accept_dad=0')
        CMD('ip', 'link', 'set', 'lo', 'up')
        CMD('ip', 'link', 'add', 'br-lan', 'type', 'bridge')
        F['addresses']((), 'br-lan', F['LAN'])
        for knob in ('/proc/sys/net/ipv4/ip_forward',
                     '/proc/sys/net/ipv6/conf/all/forwarding'):
            Path(knob).write_text('1\n', encoding='ascii')
    else:
        CMD('ip', 'link', 'add', 'br-lan', 'type', 'dummy')
        CMD('ip', 'link', 'set', 'br-lan', 'up')
    CMD('ip', '-6', 'neigh', 'replace', F['CLIENT'][1], 'lladdr', F['CLIENT_MAC'],
        'nud', 'reachable', 'dev', 'br-lan')
    F['clear_dns_tables']()
    result = F['run_watchdog']('_ensure_dns_enforce')
    require(result.returncode == 0, 'predecessor installed by real DNS writer')
    definitions = ast.parse(helper.read_bytes())
    mapping = next(node.value for node in definitions.body if isinstance(node, ast.Assign)
                   and any(isinstance(name, ast.Name) and name.id == 'FAMILY'
                           for name in node.targets))
    family = 'ip' if session == 'surflare' else 'inet'
    selected = F['run_watchdog']('_dns_enforce_family')
    require(selected.returncode == 0 and selected.stdout.strip() == family
            and ast.literal_eval(mapping)[session] == selected.stdout.strip(),
            'helper family mapping matches the installed watchdog family')
    CMD('nft', 'add', 'element', family, 'dns_enforce', 'vpn_bypass',
        '{', F['CLIENT'][0], '}')
    if family == 'inet':
        CMD('nft', 'add', 'element', family, 'dns_enforce', 'vpn_bypass6',
            '{', F['CLIENT'][1], '}')
    CMD('nft', '-f', '-', data='''
        table inet migration_guard {
            chain forward {
                type filter hook forward priority -250; policy drop;
                oifname "br-lan" accept
            }
            chain output {
                type filter hook output priority -250; policy drop;
                oifname "lo" accept
                oifname "br-lan" accept
            }
        }
        table inet site_control {
            chain keep {
                counter comment "preserve site"
            }
        }
    ''')
    return family


def install_bundle(mode, *, all_files=False):
    """Exercise the deploy script with only its remote transport substituted."""
    tools = Path('/tmp/bundle-transport')
    tools.mkdir()
    for name, body in {
        'ssh': '#!/bin/sh\n[ "$1" != -n ] || shift\nshift\nexec /bin/sh -c "$1"\n',
        'scp': '#!/bin/sh\nexec /bin/cp "$1" "${2#*:}"\n',
    }.items():
        path = tools / name
        path.write_text(body, encoding='ascii')
        path.chmod(0o755)
    helper = Path('/usr/local/lib/surflare/dns_transition.py')
    box = Path('/tmp/router-box')
    seeded = box / str(WD).lstrip('/')
    seeded.parent.mkdir(parents=True)
    shutil.copyfile(WD, seeded)
    args = ['/bin/bash', '/repo/scripts/surflare_deploy.sh',
            '--no-restart', '--mode', mode, '--remote', 'offline-fixture']
    if all_files:
        args.append('--all')
    import subprocess

    result = subprocess.run(
        args, env={**os.environ, 'SSH_CMD': str(tools / 'ssh'),
                   'SCP_CMD': str(tools / 'scp'), 'DEPLOY_WAIT': '1',
                   'KEEP_CMD': "printf '%s\\n' /usr/ /etc/",
                   'REMOTE_ROOT': str(box), 'DEPLOY_CONFIRM_TIMEOUT': '2'},
        capture_output=True, text=True, timeout=18, check=False,
    )
    require(result.returncode == 0, 'real bundle installation completes: ' + result.stderr)
    require((box / str(helper).lstrip('/')).is_file(), 'default bundle contains the DNS helper')
    # Copy the deployed layout unchanged into the private lab's active paths.
    # Site-owned state stays outside the release tree.
    for path in (WD, helper, TEMPLATE):
        path.unlink()
    for directory in ('etc', 'usr/local'):
        shutil.copytree(box / directory, Path('/') / directory,
                        dirs_exist_ok=True, symlinks=True)
    release = Path('/etc/surflare/current').resolve(strict=True)
    for target, source in ((WD, Path('/repo/surflare_watchdog.sh')),
                           (helper, Path('/repo/router/lib/dns_transition.py')),
                           (TEMPLATE, Path(f'/repo/router/{mode}/surflare-lan-tproxy.nft'))):
        require(target.is_symlink() and target.resolve() == release / str(target).lstrip('/'),
                'installed identity belongs to one atomic release: ' + str(target))
        require(digest(target) == digest(source), 'bundle bytes match source: ' + str(target))


def bundle_source_pin():
    """Switch the live link between selecting and spawning the shell writer."""
    link = Path('/etc/surflare/current')
    previous = link.resolve(strict=True)
    helper = previous / 'usr/local/lib/surflare/dns_transition.py'
    shell = runpy.run_path(str(helper))['shell']
    namespace = shell.__globals__
    selected = shell('_dns_enforce_family').strip()
    present = json.loads(shell('_dns_enforce_families "$(nft -j list tables)"'))
    require(sorted(namespace['families']()) == sorted(present) == [selected],
            'helper and shell select the same native DNS table families')
    original_run = namespace['run']
    successor = Path('/etc/surflare/releases/source-pin-successor')
    shutil.copytree(previous, successor)

    def switch_then_run(*args, **kwargs):
        staged = link.with_name('current.new')
        staged.symlink_to('releases/source-pin-successor')
        os.replace(staged, link)
        return original_run(*args, **kwargs)

    namespace['run'] = switch_then_run
    try:
        observed = shell('printf "%s" "$BUNDLE_SELF_ROOT"')
    finally:
        namespace['run'] = original_run
    require(observed == str(previous), 'shell executes the selected release after a live link switch')
    require(link.resolve() == successor, 'the competing release switch actually occurred')
    try:
        shell('printf unexpected')
    except namespace['Refused']:
        pass
    else:
        raise AssertionError('a new shell call accepted the changed generation')
    staged = link.with_name('current.new')
    staged.symlink_to(previous)
    os.replace(staged, link)
    require(shell('printf "%s" "$BUNDLE_SELF_ROOT"') == str(previous),
            'restoring the selected release restores shell admission')


def clearance(mode, source, target, attempt):
    value = {
        'version': 1,
        'attempt': attempt,
        'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'target': os.uname().nodename,
        'source': {'mode': mode, 'session': source},
        'destination': {'mode': mode, 'session': target},
        'source_mode_sha256': digest(MODE),
        'writer_sha256': digest(WD),
        'helper_sha256': digest(Path('/usr/local/lib/surflare/dns_transition.py')),
        'inputs': {str(p): digest(p) for p in (TEMPLATE, F['BYPASS'])},
        'guard': {'family': 'inet', 'name': 'migration_guard'},
        'cleanup': {'owner': 'local-isolated-test', 'checked': True,
                    'launches_disabled': True, 'outstanding': 0, 'inventory': []},
    }
    CLEAR.write_text(json.dumps(value, sort_keys=True) + '\n', encoding='ascii')
    CLEAR.chmod(0o600)
    return value


def entry(action='apply', *, env=None):
    import subprocess

    trace = Path('/tmp/dns-entry-exec.trace')
    argv = ['strace', '-f', '-e', 'trace=execve', '-o', str(trace),
            '/bin/bash', str(WD), '--dns-transition', action, str(CLEAR)]
    result = subprocess.run(argv, env=os.environ if env is None else env,
                            capture_output=True, text=True, timeout=25,
                            check=False)
    print(json.dumps({'action': action, 'rc': result.returncode,
                      'stdout': result.stdout, 'stderr': result.stderr}), flush=True)
    return result


def submissions():
    return sum('execve(' in line and '/nft"' in line and '"-f", "-"' in line
               and '= 0' in line
               for line in Path('/tmp/dns-entry-exec.trace').read_text().splitlines())


def before_mode(raw):
    data = json.loads(raw)['source']
    return ('MODE="{mode}"\nSESSION_MODE="{session}"\n'.format(**data)).encode('ascii')


def edit_clearance(key, value):
    data = json.loads(CLEAR.read_bytes())
    data[key] = value
    CLEAR.write_text(json.dumps(data, sort_keys=True) + '\n', encoding='ascii')


def mismatched_template():
    copy = Path('/etc/template-copy.nft')
    copy.write_bytes(TEMPLATE.read_bytes())
    TEMPLATE.unlink()
    TEMPLATE.symlink_to(copy)


def linked_clearance():
    copy = ROOT / 'clearance-copy'
    CLEAR.rename(copy)
    CLEAR.symlink_to(copy)


def nft_seam(case):
    bindir = Path('/tmp/nft-seam')
    bindir.mkdir()
    body = '''#!/usr/bin/python3
import json, os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
mark = Path('/tmp/nft-submitted')
case = CASE
if '-f' in args and '-j' in args:
    data = sys.stdin.read()
    if case == 'reject':
        blob = json.loads(data)
        blob['nftables'].append(next(x for x in blob['nftables'] if 'create' in x))
        data = json.dumps(blob)
    result = subprocess.run(['/usr/bin/nft', *args], input=data, text=True)
    if result.returncode == 0:
        mark.write_text('committed')
        if case == 'clearance-loss':
            Path('/etc/surflare/dns-transition/clearance.json').unlink()
        if case == 'lease-churn':
            with Path('/tmp/dhcp.leases').open('a') as stream:
                stream.write('0 02:00:00:00:00:99 192.0.2.99 visitor *\\n')
        if case == 'bundle-flip':
            link = Path('/etc/surflare/current')
            previous = os.readlink(link)
            Path('/tmp/previous-release').write_text(previous)
            import shutil
            successor = Path('/etc/surflare/releases/identical-successor')
            shutil.copytree(link.resolve(), successor)
            staged = link.with_name('current.new')
            staged.symlink_to('releases/identical-successor')
            os.replace(staged, link)
    raise SystemExit(result.returncode)
if mark.exists() and case == 'post-read':
    print('injected post-commit read unavailable', file=sys.stderr)
    raise SystemExit(69)
os.execv('/usr/bin/nft', ['/usr/bin/nft', *args])
'''.replace('CASE', repr(case))
    script = bindir / 'nft'
    script.write_text(body, encoding='ascii')
    script.chmod(0o755)
    return {**os.environ, 'PATH': f'{bindir}:' + os.environ['PATH']}


def packet_checks(mode, source):
    from contextlib import ExitStack

    target = 'retired' if source == 'surflare' else 'surflare'
    with ExitStack() as stack:
        client_pid, other_pid, wan_pid = (F['namespace'](stack) for _ in range(3))
        F['connect'](client_pid, 'lan0', F['LAN'], F['CLIENT'],
                     bridge='br-lan', mac=F['CLIENT_MAC'])
        F['connect'](other_pid, 'lan1', F['LAN'], F['OTHER'], bridge='br-lan')
        F['connect'](wan_pid, 'wan', F['UPLINK'], F['WAN'])
        client, ordinary = F['net'](client_pid), F['net'](other_pid)
        # Resolve neighbors before enabling the temporary transition guard.
        # The permission below is a lab reachability control, not part of the CLI.
        CMD('nft', 'delete', 'table', 'inet', 'migration_guard')
        for origin in (client, ordinary, ()):
            for address in F['WAN']:
                CMD(*origin, 'ping', '-n', '-c', '1', '-W', '4', address)
        lan_log = F['resolver'](stack, (), 'lan-dns', F['LAN'], F['LAN_REPLY'])
        wan_log = F['resolver'](stack, F['net'](wan_pid), 'wan-dns', F['WAN'], F['WAN_REPLY'])
        require(F['probe'](client, 'entry-predecessor-bypass', F['WAN'], wan_log,
                           F['CLIENT'], True, F['WAN_REPLY']),
                'predecessor bypass queries reach the external receiver')
        require(F['probe'](ordinary, 'entry-predecessor-local', F['LAN'], lan_log,
                           F['OTHER'], True, F['LAN_REPLY']),
                'predecessor local DNS answers are received')
        CMD('nft', '-f', '-', data='''
            table inet migration_guard {
                chain forward {
                    type filter hook forward priority -250; policy drop;
                    oifname "br-lan" accept
                }
                chain output {
                    type filter hook output priority -250; policy drop;
                    oifname "lo" accept
                    oifname "br-lan" accept
                }
            }
        ''')
        clearance(mode, source, target, 'packet-entry')
        before = rules()
        reply = entry('apply' if target == 'retired' else 'rollback')
        require(reply.returncode == 0 and 'dns_transition=verified' in reply.stdout,
                'native packet arm executes the installed transition entry')
        require(submissions() == 1, 'packet transition uses exactly one native DNS batch')
        after = rules()
        require(site_objects(before) == site_objects(after),
                'packet arm retains the complete temporary guard and site objects')
        new = 'inet' if target == 'retired' else 'ip'
        live = F['dns_table'](new)['nftables']
        actual = {item['set']['name']: item['set'].get('elem', [])
                  for item in live if 'set' in item}
        expected = {'vpn_bypass': [F['CLIENT'][0]]}
        if new == 'inet':
            expected['vpn_bypass6'] = [F['CLIENT'][1]]
        require(actual == expected, 'transition preserves exact selected DNS exception members')
        # Only the fixture withdraws its guard to measure the replacement on its own.
        CMD('nft', 'delete', 'table', 'inet', 'migration_guard')
        require(F['probe'](ordinary, 'entry-target-local', F['LAN'], lan_log,
                           F['OTHER'], True, F['LAN_REPLY']),
                'transitioned local DNS answers work without temporary protection')
        require(F['probe'](client, 'entry-target-bypass', F['WAN'], wan_log,
                           F['CLIENT'], True, F['WAN_REPLY']),
                'transitioned authorized bypass reaches the external receiver')
        require(F['probe'](ordinary, 'entry-target-unlisted', F['WAN'], wan_log,
                           F['OTHER'], (False, target == 'surflare'), F['WAN_REPLY']),
                'transitioned ordinary DNS enforces the selected family policy')
    return 0


def site_objects(blob):
    return [r for r in blob['nftables'] if not any(
        isinstance(v, dict) and v.get('table', v.get('name')) == 'dns_enforce'
        for v in r.values())]


def main():
    require(os.getuid() == 0 and Path.cwd() == Path('/tmp')
            and os.readlink('/proc/self/ns/net') != os.environ['HOST_NET'],
            'lab has a private network and filesystem')
    mode, source, case = (sys.argv[1:] or ['rule', 'surflare', 'basic'])
    if case not in (
        'basic', 'packets', 'stale-boot', 'stale-input', 'requested-on', 'pending-off',
        'unowned-table', 'mixed-families', 'guard-bypass', 'guard-unscoped',
        'cleanup-running', 'busy', 'reject', 'post-read', 'clearance-loss',
        'bundle', 'bundle-all', 'bundle-mixed', 'bundle-flip',
        'lease-churn', 'lease-reconcile', 'symlink-clearance',
    ):
        raise ValueError('unknown DNS transition case: ' + case)
    target = 'retired' if source == 'surflare' else 'surflare'
    old = install(mode, source, packets=case == 'packets')
    if case.startswith('bundle'):
        install_bundle(mode, all_files=case == 'bundle-all')
    if case == 'packets':
        return packet_checks(mode, source)
    before = rules()
    clearance(mode, source, target, f'{mode}-{source}-entry')
    action = 'apply' if target == 'retired' else 'rollback'
    saved = CLEAR.read_bytes()
    refusal = {
        'stale-boot': lambda: edit_clearance('boot_id', 'different-boot'),
        'stale-input': lambda: TEMPLATE.write_bytes(TEMPLATE.read_bytes() + b'\n'),
        'requested-on': lambda: Path('/etc/zoro-exit.requested').write_text('on\n'),
        'pending-off': lambda: Path('/etc/zoro-exit.pending-off').write_text('pending\n'),
        'unowned-table': lambda: CMD('nft', 'add', 'chain', old, 'dns_enforce', 'site'),
        'mixed-families': lambda: CMD('nft', 'add', 'table', 'inet' if old == 'ip' else 'ip',
                                      'dns_enforce'),
        'guard-bypass': lambda: CMD('nft', 'add', 'rule', 'inet', 'migration_guard',
                                    'forward', 'oifname', 'lo', 'accept'),
        'guard-unscoped': lambda: CMD('nft', 'add', 'rule', 'inet', 'migration_guard',
                                      'forward', 'accept'),
        'cleanup-running': lambda: edit_clearance('cleanup', {
            'owner': 'local-test', 'checked': True, 'launches_disabled': True,
            'outstanding': 1, 'inventory': []}),
        'bundle-mixed': mismatched_template,
        'symlink-clearance': linked_clearance,
    }
    if case in refusal:
        refusal[case]()
        before = rules()
        old_mode = MODE.read_bytes()
        reply = entry(action)
        require(reply.returncode != 0 and 'dns_transition=refused' in reply.stderr,
                case + ' is refused explicitly')
        require(submissions() == 0, case + ' submits no native batch')
        require(rules() == before and MODE.read_bytes() == old_mode,
                case + ' changes neither policy nor installed mode')
        require(not (ROOT / f'{mode}-{source}-entry.json').exists(),
                case + ' creates no outstanding attempt')
        return 0
    if case == 'busy':
        import fcntl
        with Path('/var/lock/zoro-exit.lock').open('a') as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            reply = entry(action)
        require(reply.returncode == 75 and rules() == before,
                'busy lock refuses before any policy change')
        require(submissions() == 0, 'busy lock submits no native batch')
        return 0
    seam = None
    if case in ('reject', 'post-read', 'clearance-loss', 'lease-churn',
                'lease-reconcile', 'bundle-flip'):
        seam = nft_seam('post-read' if case == 'lease-reconcile' else case)
    reply = entry(action, env=seam)
    if case == 'reject':
        require(reply.returncode == 69 and rules() == before,
                'native rejected batch retains the entire predecessor')
        require(MODE.read_bytes() == before_mode(saved), 'rejection preserves installed mode')
        reply = entry(action)
    elif case in ('post-read', 'clearance-loss', 'lease-reconcile', 'bundle-flip'):
        require(reply.returncode == 69 and F['tables']() == {'inet' if old == 'ip' else 'ip'},
                case + ' reports committed but unverified')
        require(MODE.read_bytes() == before_mode(saved), 'unverified commit cannot publish target mode')
        if case == 'clearance-loss':
            CLEAR.write_bytes(saved)
            CLEAR.chmod(0o600)
        if case == 'lease-reconcile':
            with F['LEASES'].open('a') as stream:
                stream.write('0 02:00:00:00:00:99 192.0.2.99 visitor *\n')
        if case == 'bundle-flip':
            require(site_objects(rules()) == site_objects(before),
                    'release flip cannot remove protection')
            link = Path('/etc/surflare/current')
            link.unlink()
            link.symlink_to(Path('/tmp/previous-release').read_text())
        committed = rules()
        reply = entry('reconcile')
        require(submissions() == 0, 'post-commit reconciliation sends no native batch')
        require(rules() == committed, 'post-commit reconciliation submits no replacement')
    require(reply.returncode == 0 and 'dns_transition=verified' in reply.stdout,
            'installed CLI completes an explicitly authorized guarded DNS phase')
    new = 'inet' if old == 'ip' else 'ip'
    require(F['tables']() == {new}, 'only selected DNS family remains')
    require(MODE.read_text() == f'MODE="{mode}"\nSESSION_MODE="{target}"\n',
            'installed mode was changed by the product entry')
    after = rules()
    require(site_objects(before) == site_objects(after),
            'guard and unrelated site objects are unchanged')
    again = entry('reconcile')
    require(submissions() == 0, 'verified reconciliation sends no native batch')
    require(again.returncode == 0 and rules() == after,
            'reconciliation does not replace a previously committed table')
    require('ready=' not in reply.stdout and 'ready=' not in again.stdout,
            'DNS verification never publishes whole-stack readiness')
    if case == 'bundle':
        original_helper = Path('/repo/router/lib/dns_transition.py')
        require(digest(original_helper) == digest(Path('/usr/local/lib/surflare/dns_transition.py')),
                'the shell-boundary probe uses the installed candidate helper')
        bundle_source_pin()
    return 0


if __name__ == '__main__':
    status = main()
    if status == 0:
        print('CASE: ' + '/'.join(sys.argv[1:]), flush=True)
        print('RESULT: DNS transition entry assertions completed', flush=True)
    raise SystemExit(status)
