"""Check early LAN access before the dual controller takes ownership."""

from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import runpy
import secrets
import select
import socket
import subprocess
import unittest
import uuid


STATE = Path('/run/surflare-bootlock')
STORE = Path('/etc/dual-policy')
SERVICE = Path('/etc/init.d/surflare-bootlock')
BOOT = Path('/etc/rc.d/S18surflare-bootlock')
TABLE = 'surflare_boot_lock'


class BootGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = cls.enterClassContext(ExitStack())
        cls.client = lab['make_lan'](stack)
        command('ip', 'link', 'set', 'lo', 'up')
        SERVICE.parent.mkdir()
        SERVICE.symlink_to('/lab/surflare-bootlock')
        BOOT.parent.mkdir()
        BOOT.symlink_to(SERVICE)
        STORE.mkdir(mode=0o700)
        Path('/etc/openwrt_release').touch()
        cls.fixture = lab['Outlets']()
        cls.fixture.client = cls.client
        cls.ports = {port: name for name, port in lab['ALIASES'].items()}
        cls.fixture.receivers = {}
        for name in cls.ports.values():
            listener = stack.enter_context(socket.socket())
            listener.bind((lab['PEERS'][name], 0))
            listener.listen(8)
            cls.fixture.receivers[name] = listener
        cls.fixture.users = {p: {'user': f'test-{p}', 'pass': secrets.token_hex(24)} for p in cls.ports}
        proc = lab['launch'](stack, cls.ports, cls.fixture.users, cls.fixture.receivers)
        cls.fixture.instances = [(proc, set(cls.ports))]
        cls.owners = {p: cls.fixture.stamp(p) for p in cls.ports}

    def setUp(self):
        self.assertEqual(lab['namespaces'](), globals()['private_ns'])
        command('nft', 'destroy', 'table', 'inet', TABLE)
        for path in [STORE / 'rollback-halted', STORE / 'migration-fence', STORE / 'policy.json',
                     BOOT.parent / 'S98dual-policy', BOOT.parent / 'S97dmit-xray',
                     STATE / 'complete', STATE / 'checked']:
            path.unlink(missing_ok=True)
        command('nft', 'destroy', 'table', 'inet', 'killswitch')
        (STORE / 'policy.json').write_text('{"mode":"dual"}')
        (STORE / 'policy.json').chmod(0o600)
        STATE.mkdir(mode=0o700, exist_ok=True)
        identity = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        tick = int(command('busybox', 'ash', '-c', '. "$1"; _boot_ticks', '_', str(SERVICE)))
        arm = STATE / 'arm'
        arm.write_text(f'{identity} {tick} {tick + 12000}\n')
        arm.chmod(0o600)
        self.restore = f'_boot_restore_missing_guard {STATE} {identity}'

    def service(self, action, *, expect=0):
        # The caller supplies the same policy lock as boot() and the watchdog.
        script = r'''. /etc/init.d/surflare-bootlock || exit 90
logger() { printf '%s\n' "$*" >&2; }
exec 8>>/var/lock/zoro-exit.lock
flock -n 8 || exit 91
'''
        Path('/var/lock').mkdir(exist_ok=True)
        result = subprocess.run(['busybox', 'ash', '-c', script + action], timeout=6,
                                capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertNotIn('not found', result.stderr)
        self.assertEqual(result.returncode, expect, (action, result.stderr))

    def aliases(self, blocked):
        for port, receiver in self.ports.items():
            with self.subTest(port=port, blocked=blocked), ExitStack() as stack:
                self.assertEqual(self.owners[port], self.fixture.stamp(port))
                if blocked:
                    with self.assertRaises(ConnectionRefusedError, msg='early proxy admitted'):
                        self.fixture.dial(stack, port)
                else:
                    try:
                        self.fixture.stream(stack, port, receiver)
                    except ConnectionRefusedError as error:
                        self.fail(f'expected reachable proxy: {error}')
        self.assertFalse(select.select(list(self.fixture.receivers.values()), [], [], 0.05)[0])
        self.assertEqual(self.owners, {p: self.fixture.stamp(p) for p in self.ports})

    def snapshot(self):
        return json.loads(command('nft', '-j', 'list', 'table', 'inet', TABLE))['nftables']

    def drop_input(self):
        command('nft', '-f', '-', data=f'flush chain inet {TABLE} early_input\n'
                f'delete chain inet {TABLE} early_input\n')

    def test_descriptor_closes_during_observation(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        process = SimpleNamespace(pid=os.getpid(), poll=lambda: None)
        observer = lab['Outlets']()
        readlink = os.readlink
        for scan in ('stamp', 'listeners'):
            with self.subTest(scan=scan), socket.socket() as listener, socket.socket() as transient:
                listener.bind((lab['LAN'], 0))
                listener.listen(1)
                port = listener.getsockname()[1]
                inode = os.fstat(listener.fileno()).st_ino
                expected = f'{process.pid}:{inode}:{port}'.encode()
                observer.instances = [(process, {port})]
                target = Path(f'/proc/{process.pid}/fd/{transient.fileno()}')

                def close_before_read(path):
                    if path == target:
                        transient.close()
                    return readlink(path)

                with patch.object(os, 'readlink', close_before_read):
                    try:
                        if scan == 'stamp':
                            self.assertEqual(observer.stamp(port), expected)
                        else:
                            self.assertIn(port, lab['listeners'](process))
                    except FileNotFoundError as error:
                        self.fail(f'transient close lost a live listener: {error}')
                self.assertEqual(transient.fileno(), -1, 'close not observed')
                listener.close()
                self.assertNotIn(port, lab['listeners'](process))
                with self.assertRaises(ValueError):
                    observer.stamp(port)

    def test_input_lost(self):
        self.service('_boot_install_guard first')
        self.aliases(True)
        forward = [r for r in self.snapshot() if r.get('rule', {}).get('chain') == 'forward']
        self.assertTrue(forward)
        self.drop_input()
        self.aliases(False)
        self.service(self.restore)
        self.aliases(True)
        self.assertEqual(forward, [r for r in self.snapshot() if r.get('rule', {}).get('chain') == 'forward'])
        self.assertFalse((STATE / 'complete').exists())

    def fresh_install(self):
        command('nft', 'destroy', 'table', 'inet', TABLE)
        self.service('_boot_install_guard first')

    def test_failed_readback(self):
        for stage in ('first', 'missing', 'existing', 'repair'):
            with self.subTest(stage=stage):
                command('nft', 'destroy', 'table', 'inet', TABLE)
                if stage in ('existing', 'repair'):
                    self.service('_boot_install_guard first')
                if stage == 'repair':
                    self.drop_input()
                # Fail the read *after* the write, or the first read if no write is due.
                hook = r'''
written=no
nft() {
    if [ "$1" = -f ]; then
        written=yes
    elif [ "$*" = '-y list table inet surflare_boot_lock' ] &&
         { [ "$written" = yes ] || [ "$stage" = existing ]; }; then
        echo readback >>/run/read-failed
        return 42
    fi
    command nft "$@"
}
'''
                failure = Path('/run/read-failed')
                failure.unlink(missing_ok=True)
                action = '_boot_install_guard first' if stage == 'first' else self.restore
                self.service(f'stage={stage}\n' + hook + action, expect=1)
                self.assertTrue(failure.exists(), 'intended read not reached')
                self.assertEqual(failure.read_text(), 'readback\n')
                self.aliases(True)
                self.assertFalse((STATE / 'complete').exists())

    def test_changed_guard(self):
        for change in ('flush chain inet {t} early_input',
                       'insert rule inet {t} early_input accept',
                       'insert rule inet {t} forward accept',
                       'flush chain inet {t} forward',
                       'add chain inet {t} foreign'):
            with self.subTest(change=change):
                self.fresh_install()
                command('nft', '-f', '-', data=change.format(t=TABLE) + '\n')
                before = self.snapshot()
                self.service(self.restore, expect=1)
                self.assertEqual(self.snapshot(), before, 'unexpected table replaced')
                self.assertFalse((STATE / 'complete').exists())

    def test_missing_table_with_legacy_firewall(self):
        command('nft', '-f', '-', data='table inet killswitch {\n'
                'chain forward { reject; }\nchain output { reject; }\n}\n')
        self.service(self.restore)
        self.aliases(True)
        self.assertIn(f'table inet {TABLE}', command('nft', 'list', 'tables').splitlines(),
                      'boot guard not restored')
        before = self.snapshot()
        self.service(self.restore)
        self.assertEqual(before, self.snapshot(), 'healthy guard replaced')

    def test_forward_without_owner(self):
        policy = STORE / 'policy.json'
        policy.unlink()
        self.service('_boot_install_guard first')
        before = self.snapshot()
        policy.write_text('{"mode":"dual"}')
        policy.chmod(0o600)
        self.service(self.restore, expect=1)
        self.assertEqual(before, self.snapshot(), 'unknown owner replaced')

    def test_completion_is_not_dual_authority(self):
        # An old watchdog record cannot prove dual startup or stop rearming.
        arm = (STATE / 'arm').read_text().split()
        complete = STATE / 'complete'
        complete.write_text(' '.join([*arm, arm[1]]) + '\n')
        complete.chmod(0o600)
        self.service(self.restore)
        self.aliases(True)
        self.assertEqual(complete.read_text().split(), [*arm, arm[1]])

    def test_uncertain_handoff(self):
        # Only the controller can interpret its own release receipt.
        path = Path('/run/dual-policy/boot-handoff.json')
        path.parent.mkdir(exist_ok=True)
        path.symlink_to('/absent')
        self.addCleanup(path.unlink)
        self.service(self.restore, expect=1)
        self.assertEqual(command('nft', 'list', 'tables'), '', 'unexpected rearm after handoff')

    def test_creation_race(self):
        for operation in ('missing dual', 'first'):
            with self.subTest(operation=operation):
                command('nft', 'destroy', 'table', 'inet', TABLE)
                command('nft', 'add', 'table', 'inet', TABLE)
                before = self.snapshot()
                self.service('_boot_install_guard ' + operation, expect=1)
                self.assertEqual(before, self.snapshot(), 'competing table replaced')

    def test_repeat_boot(self):
        self.service('_boot_install_guard first')
        arm = (STATE / 'arm').read_bytes()
        (STATE / 'checked').write_bytes(arm)
        (STATE / 'checked').chmod(0o600)
        self.drop_input()
        self.service('exec 8>&-; boot')
        self.aliases(True)
        self.assertEqual((STATE / 'arm').read_bytes(), arm)
        self.assertEqual((STATE / 'checked').read_bytes(), arm)
        self.assertFalse((STATE / 'complete').exists())

    def test_guard_ownership(self):
        policy = STORE / 'policy.json'
        for mode in ('migrating', 'unknown', 'dual'):
            with self.subTest(mode=mode):
                policy.write_text(json.dumps(dict(mode=mode)))
                self.fresh_install()
                self.aliases(True)
        policy.write_text('{"mode":"legacy"}')
        for name in ('migration-fence', 'rollback-halted'):
            with self.subTest(name=name):
                marker = STORE / name
                marker.write_text(json.dumps({'boot_id': self.restore.split()[-1]}))
                self.fresh_install()
                self.aliases(True)
                marker.unlink()
        marker = STORE / 'migration-fence'
        marker.write_text(json.dumps({'boot_id': str(uuid.uuid4())}))
        self.fresh_install()
        self.aliases(False)
        marker.unlink()
        for kind in ('symlink', 'hardlink', 'pipe', 'invalid', 'duplicate'):
            with self.subTest(kind=kind):
                target = STORE / 'test-legacy'
                policy.unlink(missing_ok=True)
                target.write_text('{"mode":"legacy"}')
                target.chmod(0o600)
                if kind == 'symlink':
                    policy.symlink_to(target)
                elif kind == 'hardlink':
                    os.link(target, policy)
                elif kind == 'pipe':
                    os.mkfifo(policy)
                else:
                    policy.write_text('[' if kind == 'invalid' else '{"mode":"dual","mode":"legacy"}')
                    policy.chmod(0o600)
                self.fresh_install()
                self.aliases(True)
                target.unlink()

    def test_legacy_and_first_install(self):
        policy = STORE / 'policy.json'
        policy.write_text('{"mode":"legacy"}')
        self.fresh_install()
        self.aliases(False)
        (STORE / 'rollback-halted').symlink_to('/absent')
        self.fresh_install()
        self.aliases(True)
        (STORE / 'rollback-halted').unlink()
        policy.unlink()
        self.fresh_install()
        self.aliases(False)
        for name in ('S98dual-policy', 'S97dmit-xray'):
            with self.subTest(name=name):
                link = BOOT.parent / name
                link.symlink_to('/absent')
                self.fresh_install()
                self.aliases(True)
                link.unlink()

    def watchdog(self, action, *, expect=0):
        script = r'''
. /lab/surflare_watchdog.sh --source-only || exit 90
[ "$PLATFORM" = router ] || exit 91
log() { printf '%s\n' "$*"; }
'''
        result = subprocess.run(['bash', '-c', script + action], timeout=7,
                                capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode, expect, (action, result.stderr))
        self.assertEqual(result.stderr, '', action)
        self.assertNotIn('Boot lock removed', result.stdout)

    def test_alarm_ignores_legacy_completion_in_dual(self):
        arm = (STATE / 'arm').read_text().split()
        complete = STATE / 'complete'
        complete.write_text(' '.join([*arm, arm[1]]) + '\n')
        complete.chmod(0o600)
        self.service('logger() { echo "$*" >/run/verdict; }; '
                     f'_boot_report {STATE} ' + ' '.join(arm))
        self.assertIn('unverified', Path('/run/verdict').read_text())
        (STORE / 'policy.json').write_text('{"mode":"legacy"}')
        self.service('logger() { echo "$*" >/run/verdict; }; '
                     f'_boot_report {STATE} ' + ' '.join(arm))
        self.assertIn('verified on time', Path('/run/verdict').read_text())

    def test_untrusted_legacy_record(self):
        policy = STORE / 'policy.json'
        policy.write_text('{"mode":"legacy","value":NaN}')
        self.fresh_install()
        self.aliases(True)
        policy.write_text('{"mode":"legacy"}')
        STORE.chmod(0o777)
        self.addCleanup(STORE.chmod, 0o700)
        self.fresh_install()
        self.aliases(True)

    def test_unknown_legacy_guard(self):
        (STORE / 'policy.json').write_text('{"mode":"legacy"}')
        self.fresh_install()
        command('nft', 'insert', 'rule', 'inet', TABLE, 'forward', 'accept')
        before = self.snapshot()
        self.service(self.restore, expect=1)
        self.watchdog('_release_boot_guard', expect=1)
        self.assertFalse((STATE / 'complete').exists(), 'unverified legacy completion')
        self.assertEqual(before, self.snapshot(), 'unknown table removed')
        self.service('_boot_install_guard first', expect=1)
        self.assertEqual(before, self.snapshot(), 'unexpected legacy replacement')

    def test_missing_or_unreadable_inventory(self):
        for text in ('', '{}', '{"nftables":[{"unrelated":true}]}',
                     '{"nftables":[]}', '{"nftables":[{"metainfo":null}]}'):
            with self.subTest(text=text):
                command('nft', 'destroy', 'table', 'inet', TABLE)
                self.service("nft() { if [ \"$*\" = '-j list tables inet' ]; then "
                             f"echo '{text}'; else command nft \"$@\"; fi; }}; "
                             + self.restore, expect=1)
                self.assertEqual(command('nft', 'list', 'tables'), '', 'unknown inventory')

    def test_watchdog_release(self):
        for action in ('_release_boot_guard', '_boot_release_locked 8>>/var/lock/zoro-exit.lock',
                       '_reconcile_cold_guard', 'exec 8</dev/null; _release_boot_guard'):
            with self.subTest(action=action):
                self.fresh_install()
                (STATE / 'complete').unlink(missing_ok=True)
                before = self.snapshot()
                self.watchdog('nft_apply_locked() { exit 92; }; nft() { exit 93; }; '
                              'flock() { exit 94; }; ' + action)
                self.assertEqual(before, self.snapshot(), 'watchdog changed controller table')
                self.assertFalse((STATE / 'complete').exists())

    def test_watchdog_handoff(self):
        self.fresh_install()
        self.watchdog('_release_boot_guard')
        self.aliases(True)
        self.assertFalse((STATE / 'complete').exists(), 'dual completion published')
        (STORE / 'policy.json').write_text('{"mode":"legacy"}')
        (STORE / 'rollback-halted').touch()
        self.watchdog('_release_boot_guard')
        self.aliases(True)
        self.assertFalse((STATE / 'complete').exists(), 'halt ignored')
        (STORE / 'rollback-halted').unlink()
        self.fresh_install()
        self.watchdog('_release_boot_guard')
        self.assertEqual(command('nft', 'list', 'tables'), '')
        before = (STATE / 'complete').read_bytes()
        self.assertEqual(before.split()[:3], (STATE / 'arm').read_bytes().split())
        self.watchdog('_release_boot_guard')
        self.assertEqual((STATE / 'complete').read_bytes(), before)

    def test_legacy_cannot_claim_dual_table(self):
        self.fresh_install()
        (STORE / 'policy.json').write_text('{"mode":"legacy"}')
        before = self.snapshot()
        self.watchdog('_release_boot_guard', expect=1)
        self.assertFalse((STATE / 'complete').exists(), 'unverified owner transfer')
        self.assertEqual(before, self.snapshot(), 'dual guard removed by legacy')
        self.aliases(True)

    def test_reconcile_ownership_change(self):
        self.fresh_install()
        policy = STORE / 'policy.json'
        policy.write_text('{"mode":"legacy"}')
        # A separate writer changes ownership before the locked worker runs.
        (STATE / 'checked').write_bytes((STATE / 'arm').read_bytes())
        (STATE / 'checked').chmod(0o600)
        self.drop_input()
        before = self.snapshot()
        self.watchdog(r'''
flock() {
    printf '%s\n' '{"mode":"dual"}' >/etc/dual-policy/policy.json
    command flock "$@"
}
_reconcile_cold_guard
''')
        self.assertEqual(json.loads(policy.read_text()), {'mode': 'dual'})
        self.assertEqual(before, self.snapshot(), 'watchdog repaired the controller table')
        self.assertFalse((STATE / 'complete').exists())

    def test_lock_owner_change(self):
        policy = STORE / 'policy.json'
        # An old forwarding table still passes the legacy content check.
        # Only the ownership check under the lock can stop that release.
        for owner in ('dual', 'legacy'):
            with self.subTest(table=owner):
                policy.write_text(json.dumps({'mode': owner}))
                self.fresh_install()
                before = self.snapshot()
                policy.write_text('{"mode":"legacy"}')
                self.watchdog(r'''
flock() {
    printf '%s\n' '{"mode":"dual"}' >/etc/dual-policy/policy.json
    command flock "$@"
}
_release_boot_guard
''')
                self.assertEqual(json.loads(policy.read_text()), {'mode': 'dual'})
                self.assertFalse((STATE / 'complete').exists(), 'owner not rechecked under lock')
                self.assertEqual(before, self.snapshot(), 'guard removed after owner change')
                if owner == 'dual':
                    self.aliases(True)

    def datagram_sources(self, family, ports):
        # A burst to one client can exhaust the ICMP error budget. Keep
        # the same private address per port for the open and closed arms.
        with lab['network'](self.client):
            addresses = json.loads(command('ip', '-j', 'addr', 'show', 'dev', 'eth0'))
            name = 'inet' if family == socket.AF_INET else 'inet6'
            info = next(a for a in addresses[0]['addr_info']
                        if a['family'] == name and a['scope'] == 'global')
            net = ipaddress.ip_network((info['local'], info['prefixlen']), strict=False)
            sources = {}
            for index, port in enumerate(sorted(ports), start=100):
                address = str(net[index])
                command('ip', 'addr', 'add', f'{address}/{net.prefixlen}', 'dev', 'eth0', 'nodad')
                sources[port] = address
            return sources

    def check_port(self, listener, reject, source):
        family, kind = listener.family, listener.type
        dest = listener.getsockname()[:2]
        with ExitStack() as stack:
            with lab['network'](self.client):
                client = stack.enter_context(socket.socket(family, kind))
                client.settimeout(1)
                if source is not None:
                    client.bind((source, 0))
            if reject:
                if kind == socket.SOCK_STREAM:
                    try:
                        client.connect(dest)
                    except ConnectionRefusedError:
                        pass
                    else:
                        listener.accept()[0].close()
                        self.fail('early TCP admitted')
                else:
                    client.connect(dest)
                    client.send(b'!')
                    # Observe both endpoints. Consume an unexpected datagram here
                    # so it cannot be mistaken for a reply in the next round.
                    ready, _, _ = select.select([client, listener], [], [], 1)
                    if listener in ready:
                        self.assertEqual(listener.recv(1), b'!')
                        self.fail('early UDP admitted')
                    self.assertIn(client, ready, 'no explicit UDP refusal')
                    with self.assertRaises(ConnectionRefusedError):
                        client.recv(1)
                self.assertFalse(select.select([listener], [], [], 0)[0], 'early data delivered')
                return
            client.connect(dest)
            client.sendall(b'a')
            if kind == socket.SOCK_STREAM:
                peer = stack.enter_context(listener.accept()[0])
                peer.settimeout(1)
                self.assertEqual(peer.recv(1), b'a')
                peer.sendall(b'b')
            else:
                value, source = listener.recvfrom(1)
                self.assertEqual(value, b'a')
                listener.sendto(b'b', source)
            self.assertEqual(client.recv(1), b'b')
            if kind == socket.SOCK_STREAM:
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(peer.recv(1), b'')
                peer.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(1), b'')

    def test_port_coverage(self):
        # The Xray process already owns the three IPv4 stream sockets.
        pins = set(range(17901, 17930)) | set(self.ports)
        tcp = pins | {7890, 7891, 7892, 7895, 7896, 10800, 10808}
        udp = pins | {7890, 7891, 7892, 10808}
        controls = {22, 53, 7893, 17899, 17900, 17930, 18080, 18084}
        for kind, blocked in ((socket.SOCK_STREAM, tcp), (socket.SOCK_DGRAM, udp)):
            for address in (lab['LAN'], '2001:db8::1'):
                family = socket.AF_INET6 if ':' in address else socket.AF_INET
                with ExitStack() as stack:
                    listeners = {}
                    for port in sorted(tcp | controls):
                        if kind == socket.SOCK_STREAM and family == socket.AF_INET and port in self.ports:
                            continue
                        sock = stack.enter_context(socket.socket(family, kind))
                        sock.settimeout(1)
                        sock.bind((address, port))
                        if kind == socket.SOCK_STREAM:
                            sock.listen(1)
                        listeners[port] = sock
                    sources = self.datagram_sources(family, listeners) if kind == socket.SOCK_DGRAM else {}
                    for guarded in (False, True, False):
                        if guarded:
                            self.service('_boot_install_guard first')
                        else:
                            command('nft', 'destroy', 'table', 'inet', TABLE)
                        for port, listener in listeners.items():
                            with self.subTest(address=address, kind=kind, port=port, guarded=guarded):
                                self.check_port(listener, guarded and port in blocked, sources.get(port))

    def test_early_input(self):
        self.aliases(False)
        self.service('_boot_install_guard first')
        self.aliases(True)
        command('nft', 'delete', 'table', 'inet', TABLE)
        self.aliases(False)


if __name__ == '__main__':
    if 'private_ns' not in globals():
        raise SystemExit('ISOLATION_REFUSED: use the private replica launcher')
    lab = runpy.run_path('/lab/xray_outlets.py', init_globals={'private_ns': globals()['private_ns']})
    command = lab['command']
    unittest.main()
