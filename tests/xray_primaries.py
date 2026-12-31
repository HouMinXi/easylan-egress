"""Check joint service startup in the private outlet launcher, never on a router."""

import base64
from contextlib import ExitStack
import fcntl
import hashlib
import io
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import socket
import tarfile
import time
import unittest
from unittest.mock import patch
import uuid


LO = str(IPv4Address(0x7f000001))
ANY = str(IPv4Address(0))
XRAY = '/usr/local/bin/xray'
PORTS = {'zoro': (7895, 7890), 'dmit': (7896, 7891)}
STARTS = Path('/run/starts')


def config_path(name):
    return Path(f'/etc/{name}-n100-primary.json')


def write_config(name, config):
    path = config_path(name)
    path.write_text(json.dumps(config))
    path.chmod(0o600)


def configuration(name, account, server, user_id):
    trans, probe = PORTS[name]
    entries = [
        dict(tag=name + '-tproxy', listen=ANY, port=trans, protocol='dokodemo-door',
             settings=dict(allowedNetwork='tcp', followRedirect=True),
             streamSettings={'sockopt': {'tproxy': 'tproxy'}}),
        dict(tag='socks-in', listen=LO, port=probe, protocol='socks', settings={'udp': False}),
        dict(tag='pin-socks-' + account['user'], listen=lab['LAN'], port=lab['NATIVE'][name],
             protocol='socks', settings=dict(auth='password', udp=False, accounts=[account]))]
    remote = dict(address=LO, port=server, users=[dict(id=user_id, encryption='none')])
    outbound = dict(tag=name, protocol='vless', settings=dict(vnext=[remote]),
                    streamSettings={'sockopt': {'mark': 255, 'domainStrategy': 'UseIPv4'}})
    route = dict(type='field', inboundTag=[i['tag'] for i in entries], outboundTag=name)
    return dict(log={'loglevel': 'none'}, inbounds=entries, outbounds=[outbound], routing={'rules': [route]})


class Primaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = cls.enterClassContext(ExitStack())
        cls.client = lab['make_lan'](stack)
        lab['command']('ip', 'link', 'set', 'lo', 'up')
        Path(XRAY).parent.mkdir(parents=True)
        Path(XRAY).symlink_to('/usr/bin/xray')
        Path('/etc/init.d').mkdir()
        # Return the service manager's recorded instance, not a PID inferred
        # from a matching process name or from the candidate's socket table.
        bus = Path('/usr/bin/ubus')
        bus.write_text('#!/usr/bin/python3 -I\nimport json,os,runpy,sys\nfrom pathlib import Path\n'
                       'if sys.argv[1:4] != ["call", "service", "list"]:\n'
                       '    os.environ["UBUS_LOG"] = "/run/publications"\n'
                       '    runpy.run_path("/lab/ubus", run_name="__main__")\n'
                       '    if Path("/run/reject-set").exists():\n'
                       '        Path("/run/reject-set").write_text(sys.argv[3])\n'
                       '        raise SystemExit(1)\n'
                       '    raise SystemExit(0)\n'
                       'unit = json.loads(sys.argv[4])["name"]\n'
                       'print(Path("/run", unit).read_text())\n')
        bus.chmod(0o755)
        for name in PORTS:
            # rc.common can return zero without starting anything. Record the
            # publication request separately from the actual child process.
            hook = Path('/etc/init.d', name + '-xray')
            hook.write_text('#!/usr/bin/python3 -I\nimport sys\n'
                            'with open("/run/starts", "a") as f:\n'
                            '    print(*sys.argv, file=f)\n')
            hook.chmod(0o755)

    def setUp(self):
        STARTS.write_text('')
        self.policy = LocalOutlets(lab['LAN'], lab['CLIENT'], lab['NATIVE'],
                                   pin_ids={name: 'pin-' + name for name in PORTS})
        self.users = {name: {'user': self.policy.pin_ids[name], 'pass': secrets.token_hex(24)}
                      for name in PORTS}
        self.configs = {name: configuration(name, self.users[name], 20001 + i, str(uuid.uuid4()))
                        for i, name in enumerate(PORTS)}
        for name, config in self.configs.items():
            write_config(name, config)
            self.status(name, {})
        self.owner = PrimaryListeners(self.policy)
        self.stack = self.enterContext(ExitStack())

    @staticmethod
    def status(name, record):
        Path('/run', name + '-xray').write_text(json.dumps(record))

    def running(self, name, pid):
        self.status(name, {name + '-xray': {'instances': {'instance1': dict(running=True, pid=pid)}}})

    def xray(self, path):
        return self.launch_command([XRAY, 'run', '-config', str(path)])

    def launch_command(self, argv):
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env={'GOMAXPROCS': '1'})
        self.stack.callback(lab['stop'], child)
        return child

    def spawn(self, name, *, path=None):
        child = self.xray(path or config_path(name))
        self.wait_for(child, {PORTS[name][1], lab['NATIVE'][name]})
        return child

    def wait_for(self, child, ports):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and child.poll() is None:
            if lab['listeners'](child) >= ports:
                return
            time.sleep(0.02)
        self.fail('expected private sockets not ready')

    def published(self, name):
        self.request(name)
        child = self.spawn(name)
        self.running(name, child.pid)
        return child

    def receivers(self):
        # Use one local VLESS receiver per exit, with its own source address.
        # No routing rule in a primary can select a different test peer.
        paths = lab['Outlets']()
        paths.client = self.client
        paths.users = {lab['NATIVE'][name]: user for name, user in self.users.items()}
        paths.receivers = {}
        for name, config in self.configs.items():
            receiver = self.stack.enter_context(socket.socket())
            receiver.bind((LO, 0))
            receiver.listen(8)
            paths.receivers[name] = receiver
            dest = config['outbounds'][0]['settings']['vnext'][0]
            user = dict(id=dest['users'][0]['id'])
            inbound = dict(protocol='vless', listen=LO, port=dest['port'],
                           settings=dict(clients=[user], decryption='none'))
            # The server blocks private targets by default. Permit exactly
            # this receiver's ephemeral TCP port inside the private network.
            port = receiver.getsockname()[1]
            target = dict(action='allow', ip=[LO], network='tcp', port=port)
            outbound = dict(protocol='freedom', sendThrough=lab['PEERS'][name],
                            settings=dict(redirect=f'{LO}:{port}', finalRules=[target]))
            route = Path('/tmp', name + '-receiver.json')
            route.write_text(json.dumps(dict(inbounds=[inbound], outbounds=[outbound])))
            peer = self.xray(route)
            self.wait_for(peer, {dest['port']})
        return paths

    def install_units(self):
        self.assertEqual(lab['namespaces'](), globals()['private_ns'])
        archive = base64.b64decode(Path('/lab/upstream.tar.base64').read_bytes())
        self.assertEqual(hashlib.sha256(archive).hexdigest(),
                         '6beb1f2c7b418cf4735526950a71d4fd6a1e3e437bafd27f4fb666aeb262e678')
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            for name in ('etc/rc.common', 'lib/functions.sh', 'lib/functions/service.sh',
                         'lib/functions/procd.sh', 'usr/share/libubox/jshn.sh'):
                target = Path('/', name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(tar.extractfile(name).read())
        for name in ('jshn', 'logger'):
            tool = Path('/usr/bin', name)
            tool.write_bytes(Path('/lab', name).read_bytes())
            tool.chmod(0o755)
        for directory in ('/var/lock', '/etc/rc.d'):
            Path(directory).mkdir(parents=True, exist_ok=True)
        self.log = Path('/run/publications')
        self.log.write_bytes(b'')
        self.hint = Path('/etc/zoro-exit.requested')
        self.hint.write_bytes(b'on\n')
        self.hint.chmod(0o644)
        self.addCleanup(self.hint.unlink, missing_ok=True)
        for name in PORTS:
            unit = Path('/etc/init.d', name + '-xray')
            self.addCleanup(unit.write_bytes, unit.read_bytes())
            unit.write_bytes(Path('/lab/dual-primary').read_bytes())

    def invoke(self, unit, action, *, hint='', rc=0, args=()):
        proc = subprocess.run([unit, action, *args], capture_output=True, timeout=2,
                              env={'PATH': '/usr/bin', 'DUAL_PRIMARY_START': hint})
        if rc != 0:
            self.assertEqual(self.log.read_bytes(), b'', f'{action} changed service before refusal')
        self.assertEqual(proc.returncode, rc, (unit, action, proc.stderr))

    def publications(self):
        records = [json.loads(line) for line in self.log.read_bytes().splitlines()]
        for record in records:
            self.assertEqual(record['args'], ['call', 'service', 'set'], 'unexpected bus operation')
        return [r['payload'] for r in records]

    def test_legacy_registration(self):
        self.install_units()
        unit = Path('/etc/init.d/zoro-xray')
        unit.write_bytes(Path('/lab/zoro-xray').read_bytes())
        for index, action in enumerate(('boot', 'reload', 'start'), 1):
            self.invoke(unit, action)
            rows = self.publications()
            self.assertEqual(len(rows), index, 'legacy service did not publish')
            instance = rows[-1]['instances']['instance1']
            self.assertEqual(instance['respawn'], ['3600', '5', '5'])
            self.assertEqual(instance['command'], [XRAY, 'run', '-config', str(config_path('zoro'))])
        self.hint.write_bytes(b'off\n')
        self.invoke(unit, 'boot')
        self.assertEqual(len(self.publications()), 4)
        self.assertEqual(self.publications()[-1]['instances'], {})

    def test_dual_early_publication(self):
        self.install_units()
        for name in PORTS:
            unit = Path('/etc/init.d', name + '-xray')
            for action in ('boot', 'reload'):
                for hint in ('', name):
                    with self.subTest(name=name, action=action, hint=hint):
                        self.log.write_bytes(b'')
                        self.invoke(unit, action, hint=hint)
                        self.assertEqual(self.publications(), [], action + ' published before owner')

    def test_dual_ordinary_start(self):
        self.install_units()
        for name, other in (('zoro', 'dmit'), ('dmit', 'zoro')):
            for hint in ('', other):
                with self.subTest(name=name, hint=hint):
                    self.log.write_bytes(b'')
                    self.invoke('/etc/init.d/' + name + '-xray', 'start', hint=hint, rc=1)
                    self.assertEqual(self.publications(), [], 'unmatched start published')

    def test_dual_indirect_start(self):
        self.install_units()
        for name in PORTS:
            unit = '/etc/init.d/' + name + '-xray'
            for action in ('trace', 'restart'):
                with self.subTest(name=name, action=action):
                    self.log.write_bytes(b'')
                    self.invoke(unit, action, hint=name, rc=1)
                    self.assertEqual(self.publications(), [], 'indirect start modified the service')

    def test_dual_boot_links(self):
        self.install_units()
        for name, order in (('zoro', 96), ('dmit', 97)):
            with self.subTest(name=name):
                unit = Path('/etc/init.d', name + '-xray')
                self.invoke(unit, 'enable')
                boot = Path('/etc/rc.d', f'S{order}{unit.name}')
                stop = Path('/etc/rc.d', 'K10' + unit.name)
                for link in (boot, stop):
                    self.assertTrue(link.is_symlink(), 'wrong service order')
                    self.assertEqual(link.resolve(strict=True), unit)
                    self.addCleanup(link.unlink)
                self.invoke(boot, 'boot')
                self.invoke(boot, 'boot', hint=name)
                self.invoke(boot, 'start', hint=name, rc=1)
                self.invoke(unit, 'start', hint=name, rc=1, args=('extra',))
                self.assertEqual(self.publications(), [], 'boot link or partial start published')

    def test_dual_link_management(self):
        self.install_units()
        directory = Path('/etc/rc.d')
        remove = Path('/usr/bin/rm')
        remove.symlink_to('busybox')
        self.addCleanup(remove.unlink)

        def links():
            return {path.name: os.readlink(path) for path in directory.iterdir()}

        for name, order in (('zoro', 96), ('dmit', 97)):
            unit = Path('/etc/init.d', name + '-xray')
            target = '../init.d/' + unit.name
            expected = {f'S{order}{unit.name}': target, 'K10' + unit.name: target}
            for link in expected:
                for action in ('enable', 'disable'):
                    with self.subTest(link=link, action=action), ExitStack() as cleanup:
                        self.assertEqual(links(), {})
                        self.log.write_bytes(b'')
                        self.invoke(unit, 'enable')
                        self.assertEqual(links(), expected, 'canonical enable failed')
                        self.invoke(unit, 'enabled')
                        # An indirect disable uses the prefixed basename in its glob.
                        witness = directory / ('S99' + link)
                        witness.symlink_to(target)
                        before = links()
                        try:
                            self.invoke(directory / link, action, rc=1)
                        finally:
                            for item in directory.iterdir():
                                cleanup.callback(item.unlink, missing_ok=True)
                            self.assertEqual(links(), before, 'indirect action changed boot links')
                        self.invoke(unit, 'disable')
                        self.assertEqual(links(), {witness.name: target}, 'canonical disable failed')
                        self.invoke(unit, 'enabled', rc=1)
                        self.assertEqual(self.publications(), [], 'link action changed service')

    def test_dual_stop_targets(self):
        self.install_units()
        for name in PORTS:
            unit = Path('/etc/init.d', name + '-xray')
            self.invoke(unit, 'enable')
            stop = Path('/etc/rc.d', 'K10' + unit.name)
            self.addCleanup(stop.unlink)
            self.addCleanup(Path('/etc/rc.d', ('S96' if name == 'zoro' else 'S97') + unit.name).unlink)
            for path, action in ((unit, 'stop'), (stop, 'shutdown')):
                with self.subTest(name=name, action=action):
                    self.log.write_bytes(b'')
                    self.invoke(path, action)
                    rows = [json.loads(line) for line in self.log.read_bytes().splitlines()]
                    self.assertEqual(rows, [{'args': ['call', 'service', 'delete'], 'payload': {'name': unit.name}}],
                                     'wrong stop target')

    def test_dual_request_hint(self):
        self.install_units()
        for data in (b'off\n', b'', b'on', b'on\n\n', b'on\x00\n', b'no\n'):
            with self.subTest(data=data):
                self.hint.write_bytes(data)
                self.invoke('/etc/init.d/zoro-xray', 'start', hint='zoro', rc=1)
                self.assertEqual(self.publications(), [], 'invalid request published')
        self.hint.unlink()
        self.invoke('/etc/init.d/zoro-xray', 'start', hint='zoro', rc=1)
        decoy = self.hint.with_name('decoy-on')
        decoy.write_bytes(b'on\n')
        decoy.chmod(0o644)
        self.addCleanup(decoy.unlink)
        self.hint.symlink_to(decoy)
        self.invoke('/etc/init.d/zoro-xray', 'start', hint='zoro', rc=1)
        self.hint.unlink()
        self.hint.hardlink_to(decoy)
        self.invoke('/etc/init.d/zoro-xray', 'start', hint='zoro', rc=1)
        self.hint.unlink()
        self.hint.write_bytes(decoy.read_bytes())
        self.hint.chmod(0o666)
        self.invoke('/etc/init.d/zoro-xray', 'start', hint='zoro', rc=1)
        self.hint.unlink()
        os.mkfifo(self.hint)
        self.invoke('/etc/init.d/zoro-xray', 'start', hint='zoro', rc=1)
        self.assertEqual(self.publications(), [], 'unsafe request published')

    def test_dual_explicit_publication(self):
        self.install_units()
        with Path('/var/lock/zoro-exit.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for name, interface in (('zoro', 'wan'), ('dmit', 'lan')):
                with self.subTest(name=name):
                    unit = '/etc/init.d/' + name + '-xray'
                    self.log.write_bytes(b'')
                    self.invoke(unit, 'reload')
                    self.assertEqual(self.publications(), [], 'locked reload published')
                    self.request(name)
                    rows = self.publications()
                    self.assertEqual(len(rows), 1, 'protected start did not publish once')
                    payload = rows[0]
                    self.assertEqual(payload['name'], name + '-xray')
                    trigger = ['if', ['eq', 'interface', interface], ['run_script', unit, 'reload']]
                    self.assertEqual(payload['triggers'], [['interface.*', trigger, 1000]], 'wrong trigger')
                    self.assertEqual(list(payload['instances']), ['instance1'])
                    instance = payload['instances']['instance1']
                    expected = [XRAY, 'run', '-config', str(config_path(name))]
                    self.assertEqual(instance['command'], expected, 'wrong primary command')
                    self.assertEqual(instance['respawn'], ['3600', '5', '0'], 'wrong dual respawn')
                    self.assertIs(instance['stdout'], True)
                    self.assertIs(instance['stderr'], True)
                    if name == 'dmit':
                        self.assertEqual(instance.get('file'), [str(config_path(name))], 'wrong watched file')
                    with self.assertRaisesRegex(PermissionError, 'no matching service'):
                        self.owner.verify(name)

    def protect_entries(self):
        paths = lab['Outlets']()
        paths.client, paths.policy = self.client, self.policy
        paths.instances, paths.expected_tables = [], {}
        self.addCleanup(paths.doCleanups)
        with lab['network'](self.client):
            os.unshare(os.CLONE_NEWNET)
            paths.reference = os.open('/proc/self/ns/net', os.O_RDONLY)
            self.addCleanup(os.close, paths.reference)
            self.assertEqual(socket.if_nameindex(), [(1, 'lo')])
            self.assertFalse(lab['command']('nft', 'list', 'tables'))
        self.assertIs(paths.arm_guard(), True)
        self.addCleanup(lab['command'], 'nft', 'destroy', 'table', 'inet', 'dual_policy')
        self.assertIs(paths.publish(self.policy.render(self.policy.ports, frozenset())), True)
        self.assertEqual(paths.read_denied(), self.policy.ports)
        return paths

    def test_dual_protected_pair(self):
        self.install_units()
        paths = self.protect_entries()
        lock_path = Path('/var/lock/zoro-exit.lock')
        with lock_path.open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            children, samples = {}, {}
            for index, name in enumerate(('zoro', 'dmit'), 1):
                self.request(name)
                rows = self.publications()
                self.assertEqual(len(rows), index, 'wrong number of primary definitions')
                self.assertEqual(rows[-1]['name'], name + '-xray')
                argv = rows[-1]['instances']['instance1']['command']
                self.assertEqual(argv, [XRAY, 'run', '-config', str(config_path(name))])
                child = self.launch_command(argv)
                self.wait_for(child, {PORTS[name][1], lab['NATIVE'][name]})
                self.running(name, child.pid)
                children[name] = child
                samples[name] = self.owner.verify(name)
                self.assertEqual(len(samples[name]), 32)
                with self.assertRaises(ConnectionRefusedError):
                    paths.dial(self.stack, lab['NATIVE'][name])
                # An interface event must not replace a live definition, even
                # if the request hint changes before the next reconcile.
                self.hint.write_bytes(b'off\n')
                self.invoke('/etc/init.d/' + name + '-xray', 'reload')
                self.assertEqual(self.publications(), rows, 'reload changed live definitions')
                with lock_path.open('a') as other, self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertNotEqual(samples['zoro'], samples['dmit'])
            self.hint.write_bytes(b'on\n')
            first_owner = self.owner
            self.owner = PrimaryListeners(self.policy)
            for name, child in children.items():
                with self.assertRaisesRegex(PermissionError, 'no verified start'):
                    self.owner.verify(name)
                with self.assertRaisesRegex(PermissionError, 'no verified start'):
                    self.request(name)
                self.assertEqual(self.publications(), rows, 'unknown owner republished')
                self.assertIsNone(child.poll())
                self.assertEqual(first_owner.verify(name), samples[name], 'original primary changed')
                with self.assertRaises(ConnectionRefusedError):
                    paths.dial(self.stack, lab['NATIVE'][name])
            self.assertEqual(paths.read_denied(), self.policy.ports)
            self.assertIn('table inet dual_policy_guard', lab['command']('nft', 'list', 'tables'))

    def test_dual_failed_publication(self):
        self.install_units()
        reject = Path('/run/reject-set')
        reject.touch(exist_ok=False)
        self.addCleanup(reject.unlink)
        with Path('/var/lock/zoro-exit.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for name in PORTS:
                reject.write_bytes(b'')
                # A rejected service set can leave rc.common returning zero.
                with patch.dict(os.environ, {'DUAL_PRIMARY_START': 'other', 'IPKG_INSTROOT': '/invalid'}):
                    self.request(name)
                self.assertEqual(len(self.publications()), 1, 'worker inherited ambient overrides')
                self.assertEqual(reject.read_bytes(), b'set', 'failed bus call not exercised')
                with self.assertRaisesRegex(PermissionError, 'no matching service'):
                    self.owner.verify(name)
                self.log.write_bytes(b'')

    def test_dual_traffic(self):
        paths = self.receivers()
        zoro = self.published('zoro')
        first = self.owner.verify('zoro')
        client, peer = paths.stream(self.stack, 17901, 'zoro')
        dmit = self.published('dmit')
        self.assertNotEqual(self.owner.verify('dmit'), first)
        self.assertEqual(STARTS.read_text().splitlines(),
                         ['/etc/init.d/zoro-xray start', '/etc/init.d/dmit-xray start'])
        for addr in (LO, '::1'):
            with socket.create_connection((addr, 7896), timeout=1):
                pass
        for name in PORTS:
            paths.stream(self.stack, lab['NATIVE'][name], name)
            with self.assertRaises(ConnectionRefusedError):
                paths.dial(self.stack, PORTS[name][1])
        with self.assertRaises(ConnectionRefusedError):
            paths.dial(self.stack, 7892)
        conflict = self.spawn('dmit')
        with self.assertRaises(PermissionError, msg='shared peer looked ready'):
            self.owner.verify('dmit')
        lab['stop'](conflict)
        self.assertIsNone(dmit.poll())
        self.assertIsNone(zoro.poll())
        self.assertEqual(self.owner.verify('zoro'), first, 'live sibling replaced')
        client.sendall(b'a')
        self.assertEqual(lab['exact'](peer, 1), b'a')
        peer.sendall(b'b')
        self.assertEqual(lab['exact'](client, 1), b'b')
        paths.stream(self.stack, 17901, 'zoro')
        self.assertIsInstance(self.owner.verify('dmit'), bytes)
        paths.stream(self.stack, 17902, 'dmit')

    def test_owner_not_just_open_ports(self):
        self.request('dmit')
        with socket.socket() as other:
            other.bind((lab['LAN'], 17902))
            other.listen(1)
            reduced = json.loads(json.dumps(self.configs['dmit']))
            reduced['inbounds'].pop()
            write_config('dmit', reduced)
            child = self.xray(config_path('dmit'))
            self.wait_for(child, {7891})
            self.running('dmit', child.pid)
            # Inspect actual descriptor ownership separately from the changed
            # file check. All three addresses now have exactly one socket.
            with self.assertRaisesRegex(PermissionError, 'owner mismatch', msg='foreign pin accepted'):
                self.owner._inspect('dmit')

    def test_shared_descriptor(self):
        with socket.socket() as sock:
            sock.bind((LO, 0))
            sock.listen(1)
            ino = os.fstat(sock.fileno()).st_ino
            view = {sock.getsockname()[1]: (LO, ino)}
            key = f'socket:[{ino}]'
            with subprocess.Popen(['/usr/bin/python3', '-IBS', '-c', 'import sys;sys.stdin.read()'],
                                  stdin=subprocess.PIPE, pass_fds=(sock.fileno(),)) as child:
                try:
                    self.assertEqual(worker['_holders'](view)[key], {os.getpid(), child.pid},
                                     'shared descriptor missed')
                finally:
                    child.stdin.close()
                    child.wait(timeout=2)
            self.assertEqual(worker['_holders'](view)[key], {os.getpid()})

    def test_unknown_inventory(self):
        self.published('dmit')
        original = self.owner.verify('dmit')
        raw_open = Path.open
        for suffix in ('tcp', 'tcp6', 'udp', 'udp6'):
            def unreadable(path, *args, **kwargs):
                if path == Path('/proc/net', suffix):
                    raise PermissionError('inventory unavailable')
                return raw_open(path, *args, **kwargs)

            with self.subTest(table=suffix), patch.object(Path, 'open', unreadable):
                with self.assertRaisesRegex(PermissionError, 'inventory unavailable',
                                            msg='unknown inventory accepted'):
                    self.owner.verify('dmit')
        with patch('os.readlink', side_effect=PermissionError('unreadable holder')):
            with self.assertRaisesRegex(PermissionError, 'unreadable holder', msg='unknown holder accepted'):
                self.owner.verify('dmit')
        self.assertEqual(self.owner.verify('dmit'), original)

    def test_listener_drift(self):
        self.published('dmit')
        original = self.owner.verify('dmit')
        read = worker['_listeners']
        for change in ('wrong address', 'missing pin', 'new inode'):
            calls = []

            def observe(ports):
                rows = read(ports)
                calls.append(True)
                if change == 'wrong address':
                    rows[17902] = (IPv4Address(0), rows[17902][1])
                elif change == 'missing pin':
                    del rows[17902]
                elif len(calls) == 2:
                    rows[17902] = rows[17902][0], rows[17902][1] + 1
                return rows

            with self.subTest(change=change), patch.dict(self.owner.verify.__globals__, _listeners=observe):
                # A later read can still catch the change after we dial the
                # wrong service. Require refusal before the first probe.
                with patch('socket.create_connection', wraps=socket.create_connection) as dial:
                    with self.assertRaises(PermissionError, msg='listener drift accepted'):
                        self.owner.verify('dmit')
                    self.assertFalse(dial.called, 'listener drift accepted before probe')
        self.assertEqual(self.owner.verify('dmit'), original)

    def test_recheck_after_handshake(self):
        self.published('dmit')
        original = self.owner.verify('dmit')
        dial = socket.create_connection

        def moved(*args, **kwargs):
            sock = dial(*args, **kwargs)
            self.status('dmit', {})
            return sock

        with patch('socket.create_connection', moved):
            with self.assertRaises(PermissionError, msg='lost service during handshake accepted'):
                self.owner.verify('dmit')
        self.assertEqual(len(original), 32)

    def test_same_request(self):
        child = self.published('dmit')
        original = self.owner.verify('dmit')
        self.request('dmit')
        self.assertIsNone(child.poll())
        self.assertEqual(self.owner.verify('dmit'), original)
        self.assertEqual(STARTS.read_text().splitlines(), ['/etc/init.d/dmit-xray start'] * 2)

    def test_drift_before_dispatch(self):
        run = subprocess.run

        def replace_after_test(argv, **kwargs):
            result = run(argv, **kwargs)
            if argv[0] == XRAY and argv[-1] == str(config_path('dmit')):
                write_config('zoro', self.configs['zoro'])
            return result

        with patch('subprocess.run', replace_after_test):
            with self.assertRaises(PermissionError, msg='changed pair dispatched'):
                self.request('dmit')
        self.assertEqual(STARTS.read_bytes(), b'', 'changed pair published')

    def test_start_in_progress(self):
        hook = Path('/etc/init.d/zoro-xray')
        saved = hook.read_bytes()
        self.addCleanup(hook.write_bytes, saved)
        # The first helper logs the request, then waits for our reply.
        with socket.socket(socket.AF_UNIX) as gate:
            path = Path('/run/start-sync')
            gate.bind(str(path))
            self.addCleanup(path.unlink)
            gate.listen(1)
            gate.settimeout(3)
            with hook.open('a') as script:
                script.write('import socket\n'
                             'with socket.socket(socket.AF_UNIX) as gate:\n'
                             '    gate.settimeout(5)\n'
                             '    gate.connect("/run/start-sync")\n'
                             '    gate.recv(1)\n')
            helper = self.owner.start('zoro', protected=True)
            self.stack.callback(lab['stop'], helper)
            conn, _ = gate.accept()
            with conn:
                hook.write_bytes(saved)
                for name in ('dmit', 'zoro'):
                    self.assertIsNone(helper.poll())
                    with self.assertRaisesRegex(PermissionError, 'start already in progress',
                                                msg='overlapping start accepted'):
                        self.request(name)
                self.assertIsNone(helper.poll())
                self.assertEqual(STARTS.read_text().splitlines(), ['/etc/init.d/zoro-xray start'])
                conn.sendall(b'1')
            self.assertEqual(helper.wait(timeout=3), 0)
        self.request('dmit')
        self.assertEqual(STARTS.read_text().splitlines(),
                         ['/etc/init.d/zoro-xray start', '/etc/init.d/dmit-xray start'])

    def test_failed_helper(self):
        self.published('dmit')
        self.owner.verify('dmit')
        hook = Path('/etc/init.d/dmit-xray')
        saved = hook.read_bytes()
        self.addCleanup(hook.write_bytes, saved)
        hook.write_text('#!/usr/bin/python3 -I\nraise SystemExit(7)\n')
        with self.owner.start('dmit', protected=True) as child:
            self.assertEqual(child.wait(timeout=3), 7)
        with self.assertRaises(PermissionError, msg='failed helper looked ready'):
            self.owner.verify('dmit')

    def test_new_owner_does_not_adopt(self):
        self.published('dmit')
        self.owner.verify('dmit')
        self.owner = PrimaryListeners(self.policy)
        with self.assertRaises(PermissionError, msg='unknown peer adopted at startup'):
            self.request('zoro')
        self.assertEqual(STARTS.read_text().splitlines(), ['/etc/init.d/dmit-xray start'])

    def test_udp_conflict(self):
        self.published('zoro')
        original = self.owner.verify('zoro')
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.bind((LO, 7890))
            with self.assertRaises(PermissionError, msg='unexpected datagram socket'):
                self.owner.verify('zoro')
        self.assertEqual(self.owner.verify('zoro'), original)

    def test_config_replaced(self):
        self.published('dmit')
        self.owner.verify('dmit')
        self.configs['dmit']['inbounds'][2]['settings']['accounts'][0]['pass'] = secrets.token_hex(24)
        write_config('dmit', self.configs['dmit'])
        with self.assertRaises(PermissionError, msg='new bytes attributed to old listener'):
            self.owner.verify('dmit')
        with self.assertRaises(PermissionError, msg='idempotent start adopted changed bytes'):
            self.request('dmit')
        self.assertEqual(len(STARTS.read_text().splitlines()), 1)

    def test_republish_after_replacement(self):
        self.published('dmit')
        self.owner.verify('dmit')
        write_config('dmit', self.configs['dmit'])
        with self.assertRaises(PermissionError, msg='idempotent start adopted new generation'):
            self.request('dmit')
        self.assertEqual(len(STARTS.read_text().splitlines()), 1)

    def test_unobserved_start(self):
        child = self.spawn('dmit')
        self.running('dmit', child.pid)
        with self.assertRaises(PermissionError, msg='inherited unknown generation'):
            self.owner.verify('dmit')

    def test_decoy_before_start(self):
        for family, addr, port in [(socket.AF_INET, LO, 7891), (socket.AF_INET, ANY, 7892),
                                   (socket.AF_INET6, '::', 7896), (socket.AF_INET, lab['LAN'], 17902)]:
            with self.subTest(port=port), socket.socket(family) as sock:
                STARTS.write_text('')
                sock.bind((addr, port))
                sock.listen(1)
                with self.assertRaises(PermissionError, msg='occupied port dispatched'):
                    self.request('dmit')
                self.assertEqual(STARTS.read_bytes(), b'', 'decoy caused publication')
        STARTS.write_text('')
        self.request('dmit')
        self.assertEqual(STARTS.read_text().splitlines(), ['/etc/init.d/dmit-xray start'])

    def test_duplicate_after_start(self):
        first = self.published('dmit')
        before = self.owner.verify('dmit')
        self.assertIsInstance(before, bytes)
        duplicate = self.spawn('dmit')
        self.assertNotEqual(duplicate.pid, first.pid)
        self.assertIsNone(first.poll())
        with self.assertRaises(PermissionError, msg='two listening owners passed'):
            self.owner.verify('dmit')
        lab['stop'](duplicate)
        self.assertEqual(self.owner.verify('dmit'), before)

    def test_service_identity(self):
        self.request('zoro')
        with self.assertRaises(PermissionError, msg='zero return counted as readiness'):
            self.owner.verify('zoro')
        child = self.spawn('zoro')
        for record in ({}, {'running': True}, {'running': False, 'pid': child.pid},
                       {'running': 1, 'pid': child.pid}, {'running': True, 'pid': True},
                       {'running': True, 'pid': os.getpid()}):
            with self.subTest(record=record):
                self.status('zoro', {'zoro-xray': {'instances': {'instance1': record}}})
                with self.assertRaises(PermissionError, msg='invalid instance accepted'):
                    self.owner.verify('zoro')
        self.running('zoro', child.pid)
        original = self.owner.verify('zoro')
        lab['stop'](child)
        replacement = self.spawn('zoro')
        with self.assertRaises(OSError, msg='stale service pid accepted'):
            self.owner.verify('zoro')
        self.running('zoro', replacement.pid)
        self.assertNotEqual(self.owner.verify('zoro'), original, 'replacement reused identity')

    def test_process_record(self):
        child = self.published('zoro')
        original = self.owner.verify('zoro')
        stat = Path('/proc', str(child.pid), 'stat')
        read = Path.read_bytes
        # Keep the live command and sockets valid. A real zombie loses both
        # and would fail the other checks even without the state check.
        for field, value in ((0, b'Z'), (0, b'X'), (0, b'x'), (19, b'-1')):
            def changed(path):
                record = read(path)
                if path != stat:
                    return record
                prefix, sep, tail = record.rpartition(b') ')
                fields = tail.split()
                fields[field] = value
                return prefix + sep + b' '.join(fields)

            with self.subTest(value=value), patch.object(Path, 'read_bytes', changed):
                with self.assertRaises(PermissionError, msg='invalid process accepted'):
                    self.owner.verify('zoro')
        self.assertEqual(self.owner.verify('zoro'), original)

    def test_wrong_process_config(self):
        self.request('zoro')
        other = Path('/tmp/other.json')
        other.write_bytes(config_path('zoro').read_bytes())
        child = self.spawn('zoro', path=other)
        self.running('zoro', child.pid)
        with self.assertRaises(PermissionError, msg='wrong live configuration accepted'):
            self.owner.verify('zoro')

    def test_extra_ipv6_listener(self):
        self.published('dmit')
        before = self.owner.verify('dmit')
        with socket.socket(socket.AF_INET6) as sock:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(('::', 7891))
            sock.listen(1)
            with self.assertRaises(PermissionError, msg='extra IPv6 probe socket ignored'):
                self.owner.verify('dmit')
        self.assertEqual(self.owner.verify('dmit'), before)

    def request(self, name):
        with self.owner.start(name, protected=True) as proc:
            self.assertEqual(proc.wait(timeout=3), 0, 'service helper failed')

    def test_bindings_before_start(self):
        def corrupt(which, data):
            trans, probe, pin = data['inbounds']
            if which == 'exposed probe':
                probe['listen'] = ANY
            elif which == 'wrong LAN':
                pin['listen'] = LO
            elif which == 'other port':
                pin['port'] = 17904
            elif which == 'wrong account':
                pin['settings']['accounts'][0]['user'] = 'other'
            elif which == 'extra account':
                pin['settings']['accounts'].append(self.users['dmit'])
            elif which == 'anonymous':
                pin['settings']['auth'] = 'noauth'
            elif which == 'datagrams':
                probe['settings']['udp'] = True
            elif which == 'ambiguous ports':
                trans['port'] = str(trans['port'])
            elif which == 'not transparent':
                trans['settings']['followRedirect'] = False
            elif which == 'wrong outbound':
                data['outbounds'][0]['tag'] = 'dmit'
            elif which == 'extra outbound':
                data['outbounds'].append(dict(protocol='freedom', tag='direct'))
            elif which == 'wrong route':
                data['routing']['rules'][0]['outboundTag'] = 'other'
            elif which == 'substring':
                data['routing']['rules'][0]['inboundTag'] = 'not-' + pin['tag']
            elif which == 'port alias':
                data['Inbounds'] = []
            elif which == 'redirect':
                data['inbounds'].append(dict(probe, port=7892, tag='redirect'))
            else:
                self.fail('unknown variant')

        for which in ('exposed probe', 'wrong LAN', 'other port', 'anonymous', 'wrong account',
                      'extra account', 'datagrams', 'ambiguous ports', 'not transparent',
                      'wrong outbound', 'extra outbound', 'wrong route', 'port alias', 'redirect', 'substring'):
            with self.subTest(which=which):
                STARTS.write_text('')
                data = json.loads(json.dumps(self.configs['zoro']))
                corrupt(which, data)
                write_config('zoro', data)
                with self.assertRaises(ValueError, msg='bad layout reached service'):
                    self.request('dmit')
                self.assertEqual(STARTS.read_bytes(), b'', 'peer changed before validation')

    def test_untrusted_files(self):
        path = config_path('dmit')
        original = path.read_bytes()
        for shape in ('permission', 'symlink', 'hardlink', 'duplicate'):
            with self.subTest(shape=shape):
                STARTS.write_text('')
                linked = path.with_suffix('.other')
                if shape == 'permission':
                    path.chmod(0o644)
                elif shape == 'symlink':
                    path.rename(linked)
                    path.symlink_to(linked)
                elif shape == 'hardlink':
                    os.link(path, linked)
                else:
                    path.write_bytes(b'{"inbounds": [],' + original[1:])
                with self.assertRaises((ValueError, OSError), msg='untrusted config accepted'):
                    self.request('dmit')
                self.assertEqual(STARTS.read_bytes(), b'', 'unchecked config published')
            path.unlink()
            linked.unlink(missing_ok=True)
            write_config('dmit', self.configs['dmit'])

    def test_protection_and_xray_check(self):
        for ok in (None, False, 1):
            with self.assertRaises(PermissionError, msg='unprotected start'):
                self.owner.start('dmit', protected=ok)
        self.configs['dmit']['outbounds'][0]['settings']['vnext'][0]['users'][0]['id'] = '!' * 80
        write_config('dmit', self.configs['dmit'])
        with self.assertRaises(subprocess.CalledProcessError, msg='peer self-test omitted'):
            self.request('zoro')
        self.assertEqual(STARTS.read_bytes(), b'', 'failed check published a service')

    def test_collision_before_start(self):
        for index, port in enumerate((7895, 7890, 7892)):
            with self.subTest(port=port):
                bad = json.loads(json.dumps(self.configs['dmit']))
                bad['inbounds'][index]['port'] = port
                write_config('dmit', bad)
                lab['command'](XRAY, 'run', '-test', '-config', str(config_path('dmit')))
                with self.assertRaisesRegex(ValueError, 'listener', msg='overlap dispatched'):
                    self.request('zoro')
                self.assertEqual(STARTS.read_bytes(), b'', 'service touched before pair check')
        write_config('dmit', self.configs['dmit'])
        self.request('zoro')
        self.assertEqual(STARTS.read_text().splitlines(), ['/etc/init.d/zoro-xray start'])


if __name__ == '__main__':
    if 'private_ns' not in globals():
        raise SystemExit('ISOLATION_REFUSED: use the private replica launcher')
    lab = runpy.run_path('/lab/xray_outlets.py', init_globals={'private_ns': globals()['private_ns']})
    LocalOutlets = runpy.run_path('/lab/local_outlets.py')['LocalOutlets']
    worker = runpy.run_path('/lab/primary_listeners.py')
    PrimaryListeners = worker['PrimaryListeners']
    unittest.main()
