"""Exercise the router-local TCP boundary with synthetic SOCKS users on a private LAN."""

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import runpy
import secrets
import select
import socket
import struct
import sys
import subprocess
import time
import unittest


LAN = '192.0.2.1'
CLIENT = '192.0.2.10'
OTHER = '192.0.2.11'
# Source addresses identify the exit independently of the client's request.
PEERS = {'zoro': '127.0.0.101', 'dmit': '127.0.0.102', 'home': '127.0.0.103',
         'shanghai': '127.0.0.104', 'beijing': '127.0.0.105'}
NATIVE = {'zoro': 17901, 'dmit': 17902}
ALIASES = {'zoro': 18081, 'dmit': 18082, 'home': 18083}
ENTRIES = ((17901, 'zoro'), (17902, 'dmit'), (18081, 'zoro'), (18082, 'dmit'),
           (18083, 'home'), (18084, 'shanghai'), (18085, 'beijing'))


def namespaces():
    return {n: os.readlink('/proc/self/ns/' + n) for n in ('net', 'pid', 'user', 'mnt')}


def command(*args, data=None):
    return subprocess.run(args, input=data, check=True, text=True, capture_output=True,
                          timeout=3).stdout


@contextmanager
def network(fd):
    original = os.open('/proc/self/ns/net', os.O_RDONLY)
    try:
        os.setns(fd, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(original, os.CLONE_NEWNET)
        os.close(original)


def make_lan(stack):
    if (os.getpid() not in (1, 2) or namespaces() != globals().get('private_ns')
            or {n for _, n in socket.if_nameindex()} != {'lo'} or command('nft', 'list', 'tables')):
        raise RuntimeError('ISOLATION_REFUSED')
    # The client has its own network stack. Socket descriptors retain their network
    # namespace when this single-threaded test returns to the router namespace.
    origin = os.open('/proc/self/ns/net', os.O_RDONLY)
    stack.callback(os.close, origin)
    os.unshare(os.CLONE_NEWNET)
    client = os.open('/proc/self/ns/net', os.O_RDONLY)
    stack.callback(os.close, client)
    command('ip', 'link', 'add', 'eth0', 'type', 'veth', 'peer', 'name', 'lan0')
    # Keep a short-lived peer in the router namespace for ip-link's netns PID.
    os.setns(origin, os.CLONE_NEWNET)
    with subprocess.Popen([sys.executable, '-IBS', '-c', 'import sys;sys.stdin.read()'],
                          stdin=subprocess.PIPE) as holder:
        try:
            with network(client):
                command('ip', 'link', 'set', 'lan0', 'netns', str(holder.pid))
                command('ip', 'link', 'set', 'eth0', 'up')
                command('ip', 'link', 'set', 'lo', 'up')
                for addr in (CLIENT, OTHER):
                    command('ip', 'addr', 'add', addr + '/24', 'dev', 'eth0')
                command('ip', '-6', 'addr', 'add', '2001:db8::10/64', 'dev', 'eth0', 'nodad')
                if command('ip', 'route', 'show', 'default'):
                    raise RuntimeError('unexpected client gateway')
        finally:
            holder.stdin.close()
            holder.wait(timeout=2)
    command('ip', 'link', 'add', 'br-lan', 'type', 'bridge')
    command('ip', 'link', 'set', 'lan0', 'master', 'br-lan')
    command('ip', 'link', 'set', 'lan0', 'up')
    command('ip', 'addr', 'add', LAN + '/24', 'dev', 'br-lan')
    command('ip', 'link', 'set', 'br-lan', 'up')
    command('ip', 'addr', 'add', '192.0.2.2/24', 'dev', 'br-lan')
    command('ip', '-6', 'addr', 'add', '2001:db8::1/64', 'dev', 'br-lan', 'nodad')
    print(json.dumps({'lan': command('ip', '-o', 'link'), 'routes': command('ip', 'route')}), flush=True)
    return client


def exact(sock, length):
    data = sock.recv(length, socket.MSG_WAITALL)
    if len(data) != length:
        raise EOFError('short protocol response')
    return data


def stop(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.wait(2)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(2)
        raise


def descriptor_targets(pid):
    targets = set()
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        try:
            targets.add(os.readlink(fd))
        except FileNotFoundError:
            # An accepted connection may close during the scan. The caller
            # still has to match the listening socket itself.
            continue
    return targets


def listeners(child):
    sockets = descriptor_targets(child.pid)
    rows = Path('/proc/net/tcp').read_text().splitlines()[1:]
    return {int(r[1].split(':')[1], 16) for r in map(str.split, rows)
            if r[3] == '0A' and f'socket:[{r[9]}]' in sockets}


def launch(stack, assignments, users, receivers):
    inbounds, outbounds, rules = [], [{'protocol': 'blackhole', 'tag': 'deny'}], []
    for port, name in assignments.items():
        tag = f'entry-{port}'
        inbounds.append({'tag': tag, 'protocol': 'socks', 'listen': LAN, 'port': port,
                         'settings': {'auth': 'password', 'accounts': [users[port]], 'udp': False}})
        # These are private receivers, not real tunnels or a release proxy configuration.
        target = receivers[name].getsockname()
        outbounds.append({'tag': name, 'protocol': 'freedom', 'sendThrough': PEERS[name],
                          'settings': {'redirect': f'{target[0]}:{target[1]}'}})
        rules.append({'type': 'field', 'inboundTag': [tag], 'outboundTag': name})
    config = {'log': {'loglevel': 'none'}, 'inbounds': inbounds, 'outbounds': outbounds,
              'routing': {'rules': rules}}
    path = f'/tmp/entry-{min(assignments)}.json'
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as out:
        json.dump(config, out)
    cmd = ['/usr/bin/xray', 'run', '-config', path]
    command(*cmd, '-test')
    child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env={'GOMAXPROCS': '1'})
    stack.callback(stop, child)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and child.poll() is None:
        if set(assignments) == listeners(child):
            os.unlink(path)
            return child
        time.sleep(0.02)
    raise AssertionError('listener ownership not established')


class Outlets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = cls.enterClassContext(ExitStack())
        cls.client = make_lan(stack)
        with network(cls.client):
            os.unshare(os.CLONE_NEWNET)
            cls.reference = os.open('/proc/self/ns/net', os.O_RDONLY)
            stack.callback(os.close, cls.reference)
            if socket.if_nameindex() != [(1, 'lo')] or command('nft', 'list', 'tables'):
                raise RuntimeError('reference namespace not empty')
        cls.expected_tables = {}
        cls.users = {p: {'user': f'user-{p}', 'pass': secrets.token_hex(24)} for p, _ in ENTRIES}
        cls.receivers = {}
        for name in PEERS:
            listener = stack.enter_context(socket.socket())
            listener.bind(('127.0.0.1', 0))
            listener.listen(8)
            cls.receivers[name] = listener
        groups = [{17901: 'zoro'}, {17902: 'dmit'}, {18081: 'zoro', 18082: 'dmit', 18083: 'home'},
                  {18084: 'shanghai', 18085: 'beijing'}]
        cls.instances = [(launch(stack, g, cls.users, cls.receivers), set(g)) for g in groups]
        print(json.dumps({'processes': {p.pid: sorted(ports) for p, ports in cls.instances}}), flush=True)

    def setUp(self):
        self.policy = LocalOutlets(LAN, CLIENT, NATIVE, pin_ids={key: key for key in NATIVE})
        self.blocked = frozenset()
        self.commit()

    def stamp(self, port):
        proc, = (p for p, ports in self.instances if port in ports)
        self.assertIsNone(proc.poll())
        inodes = descriptor_targets(proc.pid)
        rows = Path('/proc/net/tcp').read_text().splitlines()[1:]
        inode, = (r[9] for r in map(str.split, rows) if r[3] == '0A'
                  and int(r[1].split(':')[1], 16) == port and f'socket:[{r[9]}]' in inodes)
        return f'{proc.pid}:{inode}:{port}'.encode()

    def commit(self, quarantined=None, *, loss=None, retire=True, closed=False, stale=None,
               confirmed=True):
        self.assertEqual(namespaces(), globals()['private_ns'])

        def names(item):
            if item is None:
                return frozenset()
            return frozenset(item if isinstance(item, set) else [item])

        def retire_sockets(request):
            receipt = self.pool_ack(request, retire=retire)
            return receipt if confirmed is True else confirmed

        target = self.policy.blocked(closed=closed, quarantined=names(quarantined),
                                     stale=names(stale))
        try:
            self.blocked = self.policy.transition(self.blocked, target, names(loss),
                                                  publish=self.publish, identify=self.stamp,
                                                  retire=retire_sockets)
        except PermissionError:
            self.blocked = self.read_denied()
            raise
        return True

    def read_denied(self):
        listing = command('nft', '-n', 'list', 'chain', 'inet', 'dual_policy', 'reply_guard')
        return frozenset(int(line.split('tcp sport ')[1].split()[0])
                         for line in listing.splitlines() if 'tcp sport ' in line)

    def verified_table(self, name, rules):
        # Compile the intended rules on the same kernel in an empty network.
        # This normalizes nft syntax without reusing the writer under test.
        batch = [f'destroy table inet {name}', f'table inet {name} {{', *rules, '}', '']
        text = '\n'.join(batch)

        def listing():
            raw = json.loads(command('nft', '-j', 'list', 'table', 'inet', name))['nftables']
            for entry in raw:
                for body in entry.values():
                    body.pop('handle', None)
            return raw

        if text not in self.expected_tables:
            with network(self.reference):
                check = subprocess.run(['nft', '-f', '-'], input=text, text=True,
                                       capture_output=True, timeout=3)
                self.assertEqual(check.returncode, 0, check.stderr)
                self.expected_tables[text] = listing()
        self.assertEqual(namespaces(), globals()['private_ns'])
        command('nft', '-f', '-', data=text)
        table = listing()
        self.assertEqual(table, self.expected_tables[text], 'ordered readback')
        return table

    def publish(self, rules, *, deadlines=()):
        self.assertEqual(namespaces(), globals()['private_ns'])
        table = self.verified_table('dual_policy', rules)
        hooks = {(row['chain']['hook'], row['chain']['prio']) for row in table if 'chain' in row}
        self.assertEqual(hooks, {('input', -5), ('output', -5)})
        for proc, expected in self.instances:
            self.assertIsNone(proc.poll())
            self.assertEqual(listeners(proc), expected)
        return True

    def dial(self, stack, port, source=CLIENT):
        with network(self.client):
            client = stack.enter_context(socket.socket())
            client.settimeout(1)
            client.bind((source, 0))
            client.connect((LAN, port))
        return client

    def authenticate(self, client, port):
        client.sendall(bytes([5, 1, 2]))
        self.assertEqual(exact(client, 2), bytes([5, 2]))
        account = self.users[port]
        data = bytearray([1])
        for key in ('user', 'pass'):
            raw = account[key].encode()
            data.extend([len(raw)])
            data.extend(raw)
        client.sendall(data)
        return exact(client, 2)

    def stream(self, stack, port, expected):
        client = self.dial(stack, port)
        self.assertEqual(self.authenticate(client, port), bytes([1, 0]))
        host = b'service.invalid'
        client.sendall(bytes([5, 1, 0, 3, len(host)]) + host + struct.pack('!H', 443))
        header = exact(client, 4)
        self.assertEqual(header[:3], bytes([5, 0, 0]))
        exact(client, {1: 4, 4: 16}[header[3]] + 2)
        token = secrets.token_hex(8).encode()
        client.sendall(token)
        ready = select.select(list(self.receivers.values()), [], [], 2)[0]
        self.assertEqual(ready, [self.receivers[expected]], 'unexpected receiver')
        peer = stack.enter_context(ready[0].accept()[0])
        peer.settimeout(1)
        self.assertEqual(peer.getpeername()[0], PEERS[expected], 'wrong final source')
        self.assertEqual(exact(peer, len(token)), token)
        peer.sendall(token)
        self.assertEqual(exact(client, len(token)), token)
        print(json.dumps(dict(port=port, receiver=expected, marker=token.decode(),
                              source=peer.getpeername()[0])), flush=True)
        return client, peer

    def arm_guard(self):
        self.assertEqual(namespaces(), globals()['private_ns'])
        prefix = 'iifname "br-lan" fib daddr type local'
        ports = '{ 17901-17929, 18081-18083 }'
        rules = ['chain prerouting { type filter hook prerouting priority -190; policy accept;',
                 f'{prefix} tcp dport {ports} reject with tcp reset',
                 f'{prefix} udp dport {ports} reject', '}']
        replies = self.policy.reply_rules(self.policy.ports, emergency=True)
        self.addCleanup(command, 'nft', 'destroy', 'table', 'inet', 'dual_policy_guard')
        table = self.verified_table('dual_policy_guard', [*rules, *replies])
        hooks = [(r['chain']['hook'], r['chain']['prio']) for r in table if 'chain' in r]
        self.assertCountEqual(hooks, [('prerouting', -190), ('output', -6)])
        return True

    def test_emergency_client_first(self):
        with ExitStack() as stack:
            client, peer = self.stream(stack, 17901, 'zoro')
            before = command('nft', '-j', 'list', 'table', 'inet', 'dual_policy')
            self.assertTrue(self.arm_guard())
            self.assertEqual(before, command('nft', '-j', 'list', 'table', 'inet', 'dual_policy'))
            self.check_refused_payload(client, peer, 'emergency input delivered')

    def test_emergency_return(self):
        with ExitStack() as stack:
            client, peer = self.stream(stack, 18082, 'dmit')
            before = command('nft', '-j', 'list', 'table', 'inet', 'dual_policy')
            self.assertTrue(self.arm_guard())
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18082)
            self.assertEqual(before, command('nft', '-j', 'list', 'table', 'inet', 'dual_policy'))
            self.check_refused_payload(peer, client, 'emergency reply delivered')

    def controller(self, **options):
        return component['OutletController'](self.policy,
                                             publish=self.publish, identify=self.stamp,
                                             retire=self.pool_ack, arm_guard=self.arm_guard,
                                             **options)

    @staticmethod
    def pool_ack(request, *, retire=True):
        # Only the fixture can dispose of these private, synthetic transports.
        if retire:
            for port in request.ports:
                command('ss', '-Ktn4', 'state', 'established', 'src', LAN,
                        'sport', '=', str(port), 'dst', CLIENT)
        return Retirement(request.nonce, request.ports, request.stamps)

    def reconcile(self, controller, store, *, dmit=None):
        # Emulate the independent owner only after a successful verified batch.
        controller.reconcile(store, dmit=dmit)
        if controller.denied != self.policy.ports:
            self.assertEqual(controller.denied, self.read_denied())
            command('nft', 'destroy', 'table', 'inet', 'dual_policy_guard')

    def test_takeover_protection(self):
        controller = self.controller()
        phases = []

        def check_closed(rules, *, deadlines):
            tables = command('nft', 'list', 'tables')
            self.assertIn('table inet dual_policy_guard', tables, 'startup guard missing')
            phases.append(self.read_denied())
            return self.publish(rules, deadlines=deadlines)

        controller.publish = check_closed
        controller.close()
        self.assertEqual(phases, [frozenset()])
        self.assertEqual(self.read_denied(), self.policy.ports)
        self.assertIn('table inet dual_policy_guard', command('nft', 'list', 'tables'))
        controller.arm_guard = lambda: False
        with self.assertRaisesRegex(RuntimeError, 'independent protection not verified'):
            controller.close()
        self.assertIsNone(controller.denied)
        self.assertEqual(len(phases), 1)

    def test_controller_start(self):
        with ExitStack() as stack:
            self.stream(stack, 18082, 'dmit')
            controller = self.controller()
            controller.close()
            for port, _ in ENTRIES[:5]:
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, port)
            self.stream(stack, 18085, 'beijing')
            self.assertEqual(controller.denied, self.policy.ports)

    def model(self):
        # These are projections of a validated store, not qualification receipts.
        return {'mode': 'dual', 'admission_state': 'OPEN',
                'probe_profile': {'profile_qualified': True, 'round_interval_ms': 10000},
                'exit_state': {name: {'router_local_fault': False, 'ipv4': {'health': 'HEALTHY'}}
                               for name in NATIVE},
                'pins': {name: {'pin_id': name, 'exit': name, 'pin_family': 'ipv4_only',
                                'access': {'kind': 'socks_port', 'socks_port': port,
                                           'allowed_client_saddrs': [CLIENT]}}
                         for name, port in NATIVE.items()}}

    def matched_dmit(self):
        health = runpy.run_path('/lab/health_rounds.py')
        families = [health['FamilyHealth']('dmit', f, 4, 'HEALTHY') for f in ('ipv4', 'ipv6')]
        state = health['DmitHealth'](*families, frozenset())
        return state.advance(1, 'ok', 'ok', local_ok=True, alias='match', at_publish='match')

    def open_dmit(self):
        state = self.matched_dmit()
        controller = self.controller()
        controller.close()
        store = self.project(state)
        self.reconcile(controller, store)
        for port in ALIASES.values():
            self.assertTrue(controller.confirm(port, controller.challenge(port)))
        controller.reconcile(store, dmit=state)
        return controller, state

    def project(self, state):
        store = self.model()
        store['exit_state']['dmit'].update(ipv4=state.ipv4.record(), ipv6=state.ipv6.record(),
                                           router_local_fault=state.ipv4.router_local_fault)
        return store

    def test_dmit_evidence_loss(self):
        for source in ('alias', 'at_publish'):
            with self.subTest(source=source), ExitStack() as stack:
                controller, state = self.open_dmit()
                streams = [self.stream(stack, 18082, 'dmit') for _ in range(2)]
                pending = controller.challenge(18082)
                evidence = dict(alias='match', at_publish='match')
                evidence[source] = 'unavailable'
                current = state.advance(2, 'ok', 'ok', local_ok=True, **evidence)
                store = self.project(current)
                self.assertEqual(store, self.project(state))
                controller.reconcile(store, dmit=current)
                for port, name in ((17902, 'dmit'), (18081, 'zoro'), (18083, 'home')):
                    self.stream(stack, port, name)
                with self.subTest(check='new'), self.assertRaises(ConnectionRefusedError,
                                                                   msg='unverified alias open'):
                    self.dial(stack, 18082)
                for reverse, stream in enumerate(streams):
                    with self.subTest(reverse=reverse):
                        sender, receiver = stream[::-1] if reverse else stream
                        self.check_refused_payload(sender, receiver, 'unverified payload delivered')
                self.assertFalse(controller.confirm(18082, pending), 'late proof accepted')

    def test_dmit_round_binding(self):
        for change in ('ipv4', 'ipv6', 'router_local_fault'):
            with self.subTest(field=change), ExitStack() as stack:
                controller, state = self.open_dmit()
                self.stream(stack, 18082, 'dmit')
                store = self.project(state)
                current = store['exit_state']['dmit']
                if change == 'router_local_fault':
                    current[change] = True
                else:
                    current[change]['health'] = 'INITIALIZING'
                controller.reconcile(store, dmit=state)
                self.assertEqual(controller.denied, self.policy.ports, 'inconsistent projection')
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, 18082)

    def test_dmit_old_round(self):
        controller, prior = self.open_dmit()
        current = prior.advance(2, 'ok', 'ok', local_ok=True, alias='unavailable', at_publish='match')
        store = self.project(current)
        controller.reconcile(store, dmit=current)
        self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
        controller.reconcile(store, dmit=prior)
        with ExitStack() as stack:
            with self.assertRaises(ConnectionRefusedError, msg='prior interval authorized release'):
                self.dial(stack, 18082)
            self.assertEqual(controller.denied, {18082}, 'old result blocked unrelated paths')
            self.stream(stack, 18081, 'zoro')
            self.stream(stack, 18083, 'home')
            self.stream(stack, 17902, 'dmit')

    def test_dmit_same_interval(self):
        controller, state = self.open_dmit()
        other = self.matched_dmit()
        self.assertEqual(state.interval, other.interval)
        controller.reconcile(self.project(other), dmit=other)
        with ExitStack() as stack:
            with self.assertRaises(ConnectionRefusedError, msg='second proposal reused an interval'):
                self.dial(stack, 18082)
            self.assertEqual(controller.denied, {18082}, 'duplicate closed healthy outlets')
            self.stream(stack, 17902, 'dmit')
            self.stream(stack, 18081, 'zoro')

    def test_dmit_stale_policy(self):
        controller, prior = self.open_dmit()
        closed = prior.advance(2, 'identity_mismatch', 'ok', local_ok=True,
                               alias='match', at_publish='match')
        controller.reconcile(self.project(closed), dmit=closed)
        with ExitStack() as stack:
            for stale in (None, prior):
                controller.reconcile(self.project(prior), dmit=stale)
                for port in (17902, 18082):
                    with self.subTest(port=port, omitted=stale is None):
                        with self.assertRaises(ConnectionRefusedError, msg='stale policy lifted quarantine'):
                            self.dial(stack, port)

    def test_dmit_missing_round(self):
        controller, state = self.open_dmit()
        pending = controller.challenge(18082)
        store = self.project(state)
        controller.reconcile(store)
        self.assertFalse(controller.confirm(18082, pending), 'pending survived omission')
        with ExitStack() as stack:
            with self.assertRaises(ConnectionRefusedError, msg='store alone authorized alias'):
                self.dial(stack, 18082)
            self.stream(stack, 17902, 'dmit')
            self.stream(stack, 18081, 'zoro')
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            controller.reconcile(store, dmit=state)
            with self.assertRaises(ConnectionRefusedError, msg='old match reused after omission'):
                self.dial(stack, 18082)

    def test_dmit_independent_recovery(self):
        controller, prior = self.open_dmit()
        missing = prior.advance(2, 'ok', 'ok', local_ok=True, alias='match', at_publish='unavailable')
        matched = missing.advance(3, 'ok', 'ok', local_ok=True, alias='match', at_publish='match')
        store = self.project(prior)
        with ExitStack() as stack:
            self.stream(stack, 18082, 'dmit')
            controller.reconcile(store, dmit=missing)
            controller.reconcile(store, dmit=matched)
            with self.assertRaises(ConnectionRefusedError, msg='round granted listener access'):
                self.dial(stack, 18082)
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            controller.reconcile(store, dmit=matched)
            self.stream(stack, 18082, 'dmit')
            controller.invalidate(18082)
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            controller.reconcile(store, dmit=matched)
            with self.assertRaises(ConnectionRefusedError, msg='revoked round reused'):
                self.dial(stack, 18082)
            self.stream(stack, 17902, 'dmit')

    def test_dmit_staggered_return(self):
        controller, prior = self.open_dmit()
        ready = dict(local_ok=True, alias='match', at_publish='match',
                     protected=True, service_ready=True)
        ports = (17902, 18082)
        with ExitStack() as stack:
            old = [(self.stream(stack, port, 'dmit'), self.stream(stack, port, 'dmit'))
                   for port in ports]
            unaffected = [self.stream(stack, port, name) for port, name in
                          ((18081, 'zoro'), (18083, 'home'))]
            closed = prior.advance(2, 'ok', 'ok', local_ok=False, alias='match',
                                   at_publish='identity_mismatch')
            self.assertEqual(closed.openings, ('exit',))
            controller.reconcile(self.project(closed), dmit=closed)
            for port, (forward, reverse) in zip(ports, old):
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, port)
                self.check_refused_payload(*forward, 'conflict input delivered')
                self.check_refused_payload(*reversed(reverse), 'conflict reply delivered')
            first = closed.advance(3, 'ok', 'inconclusive', **ready)
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            controller.reconcile(self.project(first), dmit=first)
            for port in ports:
                with self.assertRaises(ConnectionRefusedError, msg='first success reopened an entry'):
                    self.dial(stack, port)
            current = first.advance(4, 'ok', 'ok', **ready)
            self.assertEqual(current.recoveries, ('exit',))
            self.assertEqual(current.ipv6.quarantine_scope, 'family')
            self.assertEqual(current.ipv6.good_streak, 1)
            controller.reconcile(self.project(current), dmit=current)
            self.stream(stack, 17902, 'dmit')
            with self.assertRaises(ConnectionRefusedError, msg='quarantined proof survived'):
                self.dial(stack, 18082)
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            controller.reconcile(self.project(current), dmit=current)
            self.stream(stack, 18082, 'dmit')
            secondary = current.advance(5, 'ok', 'identity_mismatch', **ready)
            self.assertEqual(secondary.openings, ('family:ipv6',))
            controller.reconcile(self.project(secondary), dmit=secondary)
            for port in ports:
                self.stream(stack, port, 'dmit')
            for client, peer in unaffected:
                peer.sendall(b'K')
                self.assertEqual(exact(client, 1), b'K', 'healthy sibling interrupted')

    def test_dmit_profile_change(self):
        controller, state = self.open_dmit()
        store = self.project(state)
        store['probe_profile']['round_interval_ms'] = 20000
        controller.reconcile(store, dmit=state)
        self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
        controller.reconcile(store, dmit=state)
        with ExitStack() as stack:
            with self.assertRaises(ConnectionRefusedError, msg='old interval reused on profile change'):
                self.dial(stack, 18082)
            self.stream(stack, 17902, 'dmit')
            fresh = state.advance(2, 'ok', 'ok', local_ok=True, alias='match', at_publish='match')
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            controller.reconcile(store, dmit=fresh)
            self.stream(stack, 18082, 'dmit')

    def test_controller_admission(self):
        controller = self.controller()
        controller.close()
        store = self.model()
        other = store['exit_state']['dmit']
        other['ipv6'] = {'health': 'QUARANTINED'}
        self.reconcile(controller, store)
        with ExitStack() as stack:
            for port, name in ENTRIES[:2]:
                self.stream(stack, port, name)
            for port in ALIASES.values():
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, port)
            for state in ('QUARANTINED', 'INITIALIZING', 'SUSPECT', 'CONFIRMED_LOSS'):
                other['ipv4']['health'] = state
                controller.reconcile(store)
                self.assertIn(17902, controller.denied, 'weaker failure released a closed transport')
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, 17902)
                self.stream(stack, 17901, 'zoro')
            other['ipv4']['health'] = 'HEALTHY'
            other['router_local_fault'] = True
            controller.reconcile(store)
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 17902)
            for path, bad in [('probe_profile', {'round_interval_ms': 10000, 'profile_qualified': False}),
                              ('mode', 'migrating'), ('admission_state', 'COLD_CLOSED'),
                              ('pins', {'zoro': store['pins']['zoro']})]:
                self.reconcile(controller, self.model())
                self.stream(stack, 17901, 'zoro')
                controller.reconcile({**self.model(), path: bad})
                self.assertEqual(controller.denied, self.policy.ports)
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, 17901)

    def test_existing_during_uncertainty(self):
        for health, fault in [('INITIALIZING', False), ('HEALTHY', True)]:
            with self.subTest(health=health), ExitStack() as stack:
                controller = self.controller()
                controller.close()
                store = self.model()
                self.reconcile(controller, store)
                self.assertTrue(controller.confirm(18081, controller.challenge(18081)))
                controller.reconcile(store)
                ports = [17901, 18081]
                pairs = [self.stream(stack, port, 'zoro') for port in ports]
                state = store['exit_state']['zoro']
                state['ipv4']['health'] = health
                state['router_local_fault'] = fault
                controller.reconcile(store)
                for port, (client, peer) in zip(ports, pairs):
                    with self.assertRaises(ConnectionRefusedError):
                        self.dial(stack, port)
                    try:
                        client.sendall(b'A')
                        self.assertEqual(exact(peer, 1), b'A')
                        peer.sendall(b'B')
                        self.assertEqual(exact(client, 1), b'B')
                    except (ConnectionError, EOFError):
                        self.fail('uncertainty terminated an authorized stream')

    def test_controller_expiry(self):
        now = [120000]
        controller = self.controller(clock=lambda: now[0])
        controller.close()
        state = self.matched_dmit()
        store = self.project(state)
        self.reconcile(controller, store)
        with ExitStack() as stack:
            for name, port in ALIASES.items():
                challenge = controller.challenge(port)
                self.assertTrue(controller.confirm(port, challenge))
                self.assertFalse(controller.confirm(port, challenge), 'reused challenge')
            now[0] += 19999
            controller.reconcile(store, dmit=state)
            for name, port in ALIASES.items():
                self.stream(stack, port, name)
            fresh = controller.challenge(18081)
            self.assertTrue(controller.confirm(18081, fresh))
            now[0] += 1
            controller.reconcile(store, dmit=state)
            for port in (18082, 18083):
                with self.assertRaises(ConnectionRefusedError, msg='expired outlet accepted'):
                    self.dial(stack, port)
            self.stream(stack, 18081, 'zoro')
            self.stream(stack, 17902, 'dmit')
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            current = state.advance(2, 'ok', 'ok', local_ok=True, alias='match', at_publish='match')
            controller.reconcile(store, dmit=current)
            self.stream(stack, 18082, 'dmit')
            obsolete = controller.challenge(18082)
            restarted = self.controller()
            with self.assertRaises(PermissionError):
                restarted.reconcile(store)
            restarted.close()
            self.assertFalse(restarted.confirm(18082, obsolete))
            restarted.reconcile(store)
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18082)

    def timed_writer(self, controller):
        self.addCleanup(command, 'nft', 'destroy', 'table', 'inet', 'proxy_egress_expiry')
        owner = OutletWriter(self.policy, nft=command, publish=self.publish, clock=controller.clock)
        controller.close()
        owner.start()
        controller.publish = owner
        return owner

    def test_owner_incomplete_commit(self):
        controller = self.controller()
        owner = self.timed_writer(controller)
        store = self.model()
        self.reconcile(controller, store)
        self.assertTrue(controller.confirm(18083, controller.challenge(18083)))
        touched = []

        def incomplete(*args, data=None):
            result = command(*args, data=data)
            if data and 'flush chain' in data:
                command('nft', 'flush', 'chain', 'inet', 'proxy_egress_expiry', 'egress')
                touched.append('reply missing')
            return result

        owner.nft = incomplete
        with self.assertRaises(PermissionError, msg='accepted a missing reply rule'):
            controller.reconcile(store)
        self.assertEqual(touched, ['reply missing'])
        self.assertIn(18083, self.read_denied(), 'published before owner readback')
        self.assertIsNone(controller.denied)
        with self.assertRaises(PermissionError, msg='uncertain owner reused'):
            owner([], deadlines=())

    def test_unverified_stage(self):
        controller = self.controller()
        owner = self.timed_writer(controller)
        store = self.model()
        self.reconcile(controller, store)
        self.assertTrue(controller.confirm(18081, controller.challenge(18081)))
        changed = []

        def permanent(*args, data=None):
            if data and 'create set' in data:
                start = data.index('18081 timeout ')
                data = data[:start] + '18081' + data[data.index('ms', start) + 2:]
                changed.append('permanent')
            return command(*args, data=data)

        owner.nft = permanent
        with self.assertRaises(PermissionError, msg='accepted permanent membership'):
            controller.reconcile(store)
        self.assertEqual(changed, ['permanent'])
        self.assertIn(18081, self.read_denied())
        self.assertNotIn('@lease_', command('nft', 'list', 'chain', 'inet',
                                           'proxy_egress_expiry', 'ingress'))

    def test_owner_readback_after_policy(self):
        controller = self.controller()
        owner = self.timed_writer(controller)
        store = self.model()
        self.reconcile(controller, store)
        self.assertTrue(controller.confirm(18081, controller.challenge(18081)))
        committed = []

        def lose_hook(rules, *, deadlines):
            result = self.publish(rules, deadlines=deadlines)
            if deadlines:
                command('nft', 'flush', 'chain', 'inet', 'proxy_egress_expiry', 'ingress')
                committed.append(self.read_denied())
            return result

        owner.publish = lose_hook
        with self.assertRaises(PermissionError, msg='lost owner gate after publication'):
            controller.reconcile(store)
        self.assertEqual(len(committed), 1)
        self.assertNotIn(18081, committed[0])
        self.assertIsNone(controller.denied)
        with ExitStack() as stack:
            with self.assertRaises(ConnectionRefusedError, msg='no guard on unknown write'):
                self.dial(stack, 18081)
            self.stream(stack, 18084, 'shanghai')

    def test_delayed_timer_insertion(self):
        controller = self.controller()
        owner = self.timed_writer(controller)
        store = self.model()
        self.reconcile(controller, store)
        self.assertTrue(controller.confirm(18081, controller.challenge(18081)))
        seen = []

        def delay(*args, data=None):
            if data and 'create set' in data:
                select.select([], [], [], 0.35)
                seen.append('stage')
            return command(*args, data=data)

        owner.nft = delay
        with self.assertRaises(PermissionError, msg='accepted delayed insertion'):
            controller.reconcile(store)
        self.assertEqual(seen, ['stage'])
        self.assertIn(18081, self.read_denied())
        self.assertNotIn('@lease_', command('nft', 'list', 'chain', 'inet',
                                           'proxy_egress_expiry', 'ingress'))
        with ExitStack() as stack:
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18081)

    def test_delayed_final_read(self):
        # Freeze only the reply, not the clock or the kernel timer.
        controller = self.controller()
        owner = self.timed_writer(controller)
        store = self.model()
        self.reconcile(controller, store)
        until = controller.clock() + 1500
        deadlines = ((18083, until),)
        published = []
        received = []

        def commit(rules, *, deadlines):
            result = self.publish(rules, deadlines=deadlines)
            published.append(True)
            return result

        def delay(*args, data=None):
            result = command(*args, data=data)
            if published and data is None:
                received.append(controller.clock())
                select.select([], [], [], max(0, until + 30 - controller.clock()) / 1000)
            return result

        owner.nft = delay
        owner.publish = commit
        rules = self.policy.render({18081, 18082}, frozenset())
        with self.assertRaises(PermissionError, msg='accepted delayed final readback'):
            owner(rules, deadlines=deadlines)
        self.assertEqual(len(received), 1)
        self.assertLess(received[0], until)
        self.assertGreaterEqual(controller.clock(), until)
        with ExitStack() as stack:
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18083)
            self.stream(stack, 17901, 'zoro')

    def test_timer_renewal(self):
        controller = self.controller()
        self.timed_writer(controller)
        state = self.matched_dmit()
        store = self.project(state)
        self.reconcile(controller, store)
        for port in ALIASES.values():
            self.assertTrue(controller.confirm(port, controller.challenge(port)))
        controller.reconcile(store, dmit=state)
        with ExitStack() as stack:
            client, peer = self.stream(stack, 18082, 'dmit')
            home, other = self.stream(stack, 18083, 'home')
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            controller.reconcile(store, dmit=state)
            peer.sendall(b'R')
            self.assertEqual(exact(client, 1), b'R')
            controller.invalidate(18082)
            controller.reconcile(store, dmit=state)
            self.check_refused_payload(client, peer, 'renewal survived revocation')
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18082)
            other.sendall(b'H')
            self.assertEqual(exact(home, 1), b'H')
            self.stream(stack, 18081, 'zoro')
            self.stream(stack, 17902, 'dmit')

    def interrupted_renewal(self, *, refresh_home):
        # Age only the first result. The kernel and both clocks then advance
        # at the same rate, including the wait for actual refusal.
        offset = [0]

        def now():
            return time.monotonic_ns() // 1_000_000 + offset[0]

        controller = self.controller(clock=now)
        self.timed_writer(controller)
        store = self.model()
        self.reconcile(controller, store)
        self.assertTrue(controller.confirm(18081, controller.challenge(18081)))
        offset[0] = 18500
        self.assertTrue(controller.confirm(18083, controller.challenge(18083)))
        controller.reconcile(store)
        with ExitStack() as stack:
            old, peer = self.stream(stack, 18081, 'zoro')
            home, sibling = self.stream(stack, 18083, 'home')
            select.select([], [], [], 1.55)
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18081)
            self.assertTrue(controller.confirm(18081, controller.challenge(18081)))
            if refresh_home:
                self.assertTrue(controller.confirm(18083, controller.challenge(18083)))
            retired = []

            def retire(request):
                self.assertIn(18081, self.read_denied(), 'old lease never closed')
                retired.append(request.ports)
                return self.pool_ack(request)

            controller.retire = retire
            try:
                controller.reconcile(store)
            except PermissionError as error:
                self.fail(f'alias expiry interrupted healthy peers: {error}')
            self.assertEqual(retired, [(18081,)], 'renewed without retirement')
            sibling.sendall(b'S')
            self.assertEqual(exact(home, 1), b'S')
            home.sendall(b'R')
            self.assertEqual(exact(sibling, 1), b'R')
            self.stream(stack, 18081, 'zoro')
            self.stream(stack, 18083, 'home')
            sender, receiver = (old, peer) if refresh_home else (peer, old)
            self.check_refused_payload(sender, receiver, 'idle transport revived')

    def test_expired_idle_renewal(self):
        self.interrupted_renewal(refresh_home=False)

    def test_simultaneous_renewal(self):
        self.interrupted_renewal(refresh_home=True)

    def test_dmit_kernel_gap(self):
        # The kernel can close before the original proof deadline. A proof
        # refresh must not reuse the round that authorized the old stream.
        offset = [0]

        def now():
            return time.monotonic_ns() // 1_000_000 + offset[0]

        controller = self.controller(clock=now)
        owner = self.timed_writer(controller)
        state = self.matched_dmit()
        store = self.project(state)
        self.reconcile(controller, store, dmit=state)
        self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
        offset[0] = 18500
        controller.reconcile(store, dmit=state)
        until = owner.active[18082].deadline
        with ExitStack() as stack:
            old, peer = self.stream(stack, 18082, 'dmit')
            select.select([], [], [], max(0, until - now() - 80) / 1000)
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18082)
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            self.assertLess(now(), until, 'missed early kernel cutoff')
            try:
                controller.reconcile(store, dmit=state)
            except PermissionError as error:
                self.fail(f'early cutoff blocked native service: {error}')
            self.assertIn(18082, controller.denied, 'old round crossed kernel gap')
            self.stream(stack, 17902, 'dmit')
            self.check_refused_payload(peer, old, 'expired stream revived')
            fresh = state.advance(2, 'ok', 'ok', local_ok=True, alias='match', at_publish='match')
            controller.reconcile(self.project(fresh), dmit=fresh)
            with self.assertRaises(ConnectionRefusedError, msg='old proof crossed kernel gap'):
                self.dial(stack, 18082)
            self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
            controller.reconcile(self.project(fresh), dmit=fresh)
            self.stream(stack, 18082, 'dmit')

    def test_stalled_renewal_switch(self):
        # Lose the old element after staging a fresh timer but before the
        # atomic switch. Observe the result before any emergency guard.
        controller = self.controller()
        owner = self.timed_writer(controller)
        self.reconcile(controller, self.model())
        rules = self.policy.render({18081, 18082}, frozenset())
        until = controller.clock() + 1500
        owner(rules, deadlines=((18083, until),))
        observed = []
        with ExitStack() as stack:
            old, peer = self.stream(stack, 18083, 'home')

            def slow_switch(*args, data=None):
                if data and 'flush chain' in data:
                    self.assertLess(controller.clock(), until)
                    select.select([], [], [], max(0, until + 50 - controller.clock()) / 1000)
                    with self.assertRaises(ConnectionRefusedError):
                        self.dial(stack, 18083)
                    observed.append('closed')
                return command(*args, data=data)

            owner.nft = slow_switch
            with self.assertRaises(subprocess.CalledProcessError, msg='renewal ignored the expired timer'):
                owner(rules, deadlines=((18083, until + 10000),))
            self.assertEqual(observed, ['closed'])
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18083)
            self.check_refused_payload(peer, old, 'silent transport crossed renewal gap')
            self.stream(stack, 17901, 'zoro')

    def test_changed_owner_with_fresh_proof(self):
        controller = self.controller()
        self.timed_writer(controller)
        store = self.model()
        self.reconcile(controller, store)
        port = 18083
        self.assertTrue(controller.confirm(port, controller.challenge(port)))
        controller.reconcile(store)
        with ExitStack() as stack:
            self.stream(stack, port, 'home')
            controller.identify = lambda p: self.stamp(p) + b':reload'
            self.assertTrue(controller.confirm(port, controller.challenge(port)))
            controller.retire = lambda request: self.pool_ack(request, retire=False)
            with self.assertRaisesRegex(PermissionError, 'prior transport not retired',
                                        msg='reload skipped old pool retirement'):
                controller.reconcile(store)
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, port)
            self.stream(stack, 17901, 'zoro')

    def test_stalled_writer(self):
        # Advance the challenge age without moving a host clock. From here
        # until the readback returns, milliseconds advance at the kernel rate.
        offset = [0]

        def now():
            return time.monotonic_ns() // 1_000_000 + offset[0]

        controller = self.controller(clock=now)
        state = self.matched_dmit()
        store = self.project(state)
        owner = self.timed_writer(controller)
        self.reconcile(controller, store)
        start = now()
        self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
        offset[0] = 18800
        seen = []

        def stalled(rules, *, deadlines):
            if not deadlines:
                return owner(rules, deadlines=deadlines)
            ((port, deadline),) = deadlines
            self.assertEqual(port, 18082)
            self.assertGreaterEqual(deadline, start + 20000)
            self.assertLessEqual(deadline - now(), 1200)
            with ExitStack() as stack:
                self.assertTrue(owner(rules, deadlines=deadlines))
                first, upstream = self.stream(stack, port, 'dmit')
                second, downstream = self.stream(stack, port, 'dmit')
                self.assertLess(now(), deadline, 'fixture missed the initial window')
                select.select([], [], [], (deadline - now() + 30) / 1000)
                self.assertGreaterEqual(now(), deadline)
                self.assertNotIn(port, self.read_denied())
                with self.assertRaises(ConnectionRefusedError, msg='no kernel expiry during stalled write'):
                    self.dial(stack, port)
                for sender, recipient in ((first, upstream), (downstream, second)):
                    self.check_refused_payload(sender, recipient, 'expired payload delivered')
                self.stream(stack, 17902, 'dmit')
                seen.append(port)
            return False

        controller.publish = stalled
        with self.assertRaisesRegex(PermissionError, 'publication not verified'):
            controller.reconcile(store, dmit=state)
        self.assertEqual(seen, [18082])
        self.assertIsNone(controller.denied)

    def test_mixed_deadlines(self):
        # Only the initial ages are simulated. Once publication starts both
        # leases run against the same real clock, including time in retirement.
        origin = None
        age = 0

        def now():
            if origin is None:
                return age
            return 18000 + time.monotonic_ns() // 1_000_000 - origin

        controller = self.controller(clock=now)
        state = self.matched_dmit()
        store = self.project(state)
        owner = self.timed_writer(controller)
        self.reconcile(controller, store)
        self.assertTrue(controller.confirm(18081, controller.challenge(18081)))
        age = 2000
        pending = controller.challenge(18082)
        origin = time.monotonic_ns() // 1_000_000
        first_deadline, second_deadline = 20000, 22000
        first_only = ((18081, first_deadline),)
        writes = []

        def mixed(rules, *, deadlines):
            writes.append(deadlines)
            if len(writes) == 1:
                self.assertEqual(deadlines, ())
            elif len(writes) == 2:
                self.assertEqual(deadlines, first_only)
            elif len(writes) == 3:
                self.assertEqual(deadlines, first_only, 'union lost the continuing deadline')
            else:
                self.assertEqual(len(writes), 4)
                self.assertEqual(len(deadlines), 2, 'mixed release lost a deadline')
                self.assertEqual(dict(deadlines).get(18081), first_deadline, 'continuing deadline changed')
                self.assertEqual(dict(deadlines).get(18082), second_deadline, 'new deadline changed')
            self.assertTrue(owner(rules, deadlines=deadlines))
            if len(writes) < 4:
                return True
            with ExitStack() as stack:
                self.stream(stack, 18081, 'zoro')
                new, receiver = self.stream(stack, 18082, 'dmit')
                for port, deadline, reason in (
                        (18081, first_deadline, 'continuing alias exceeded deadline'),
                        (18082, second_deadline, 'newly released alias exceeded deadline')):
                    remaining = deadline - now()
                    self.assertGreater(remaining, 0, 'missed mixed window')
                    select.select([], [], [], (remaining + 30) / 1000)
                    self.assertGreaterEqual(now(), deadline)
                    self.assertNotIn(port, self.read_denied())
                    with self.assertRaises(ConnectionRefusedError, msg=reason):
                        self.dial(stack, port)
                    if port == 18081:
                        self.check_refused_payload(old, peer, 'continuing stream survived expiry')
                        self.stream(stack, 18082, 'dmit')
                        receiver.sendall(b'b')
                        self.assertEqual(exact(new, 1), b'b')
                    else:
                        self.check_refused_payload(receiver, new, 'new stream survived expiry')
                        with self.assertRaises(ConnectionRefusedError):
                            self.dial(stack, 18081)
                    self.stream(stack, 17901, 'zoro')
            return False

        controller.publish = mixed
        controller.reconcile(store, dmit=state)
        with ExitStack() as stack:
            old, peer = self.stream(stack, 18081, 'zoro')
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18082)
            self.assertTrue(controller.confirm(18082, pending))
            with self.assertRaisesRegex(PermissionError, 'publication not verified'):
                controller.reconcile(store, dmit=state)
        self.assertEqual(len(writes), 4)
        self.assertIsNone(controller.denied)

    def test_expiry_inside_publication(self):
        for active in (False, True):
            with self.subTest(active=active), ExitStack() as stack:
                now = [100000]
                controller = self.controller(clock=lambda: now[0])
                controller.close()
                state = self.matched_dmit()
                model = self.project(state)
                self.reconcile(controller, model)
                self.assertTrue(controller.confirm(18082, controller.challenge(18082)))
                if active:
                    controller.reconcile(model, dmit=state)
                    self.stream(stack, 18082, 'dmit')
                now[0] += 19999
                observed = []

                def delayed(rules, *, deadlines=()):
                    releasing = not any('tcp sport 18082 ' in rule for rule in rules)
                    if not releasing:
                        return self.publish(rules)
                    now[0] += 1
                    if dict(deadlines).get(18082, now[0] + 1) <= now[0]:
                        self.arm_guard()
                        result = False
                    else:
                        result = self.publish(rules)
                    try:
                        self.dial(stack, 18082)
                    except ConnectionRefusedError:
                        observed.append('blocked')
                    else:
                        observed.append('open')
                    return result

                controller.publish = delayed
                with self.assertRaises(PermissionError):
                    controller.reconcile(model, dmit=state)
                self.assertEqual(observed, ['blocked'], 'expired path open during publication')
                command('nft', 'destroy', 'table', 'inet', 'dual_policy_guard')

    def test_expiry_during_retirement(self):
        now = [100000]
        controller = self.controller(clock=lambda: now[0])
        controller.close()
        state = self.matched_dmit()
        store = self.project(state)
        self.reconcile(controller, store)
        token = controller.challenge(18082)
        self.assertFalse(controller.confirm(18081, token))
        self.assertTrue(controller.confirm(18082, token))
        now[0] += 19999

        def complete_late(request):
            now[0] += 1
            return self.pool_ack(request)

        controller.retire = complete_late
        with self.assertRaisesRegex(PermissionError, 'path evidence expired'):
            self.reconcile(controller, store, dmit=state)
        with ExitStack() as stack:
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18082)
            self.stream(stack, 17902, 'dmit')
        self.assertIsNone(controller.denied)
        with self.assertRaises(PermissionError):
            controller.reconcile(store)
        controller.close()
        controller.reconcile(store)
        self.assertFalse(controller.confirm(18082, token))
        self.assertIn(18082, controller.denied)

    def test_uncertain_final_write(self):
        controller = self.controller()
        controller.close()
        store = self.model()
        self.reconcile(controller, store)
        self.assertTrue(controller.confirm(18081, controller.challenge(18081)))
        called = []

        def lost_readback(rules, *, deadlines):
            self.publish(rules, deadlines=deadlines)
            called.append(self.read_denied())
            return len(called) == 1

        controller.publish = lost_readback
        with ExitStack() as stack:
            with self.assertRaisesRegex(PermissionError, 'publication not verified'):
                controller.reconcile(store)
            self.assertEqual(len(called), 2)
            self.assertIn(18081, called[0])
            self.assertNotIn(18081, called[1])
            self.assertIsNone(controller.denied)
            with self.assertRaises(ConnectionRefusedError, msg='unknown write left admission open'):
                self.dial(stack, 18081)
            self.stream(stack, 18084, 'shanghai')

    def test_release_requires_explicit_success(self):
        for result in (False, None, 1, 'ok'):
            with self.subTest(reply=result):
                recovery = Recovery()
                attempts = []

                def reopen():
                    attempts.append(True)
                    return result

                for seq in range(1, 4):
                    self.assertFalse(recovery.observe(seq, identity_ok=True, protected=True,
                                                      service_ready=True, reopen=reopen),
                                     'unverified release counted as recovered')
                self.assertEqual(len(attempts), 1)
                self.assertTrue(recovery.observe(4, identity_ok=True, protected=True,
                                                 service_ready=True, reopen=lambda: True))

    def test_owner_readback(self):
        self.commit('zoro')
        for missing in (None, 1, False):
            with self.subTest(result=missing), ExitStack() as stack:
                challenges = []

                def apply_without_readback(rules):
                    self.publish(rules)
                    return missing

                def retire(request):
                    challenges.append(request)
                    return Retirement(request.nonce, request.ports, request.stamps)

                with self.assertRaisesRegex(PermissionError, 'publication not verified'):
                    self.policy.transition(self.blocked, frozenset(), frozenset(),
                                           publish=apply_without_readback, identify=self.stamp,
                                           retire=retire)
                self.assertFalse(challenges)
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, 18081)
        self.commit()

    def test_confirmation_binding(self):
        self.commit('zoro')
        for field in ('ports', 'stamps', 'changed', 'bool', 'copied'):
            with self.subTest(field=field), ExitStack() as stack:
                generation = [b'a']

                def identify(port):
                    return generation[0] + self.stamp(port)

                def acknowledge(request):
                    if field == 'ports':
                        return Retirement(request.nonce, request.ports[:1], request.stamps)
                    if field == 'stamps':
                        return Retirement(request.nonce, request.ports, request.stamps[::-1])
                    if field == 'changed':
                        generation[0] = b'b'
                    if field == 'bool':
                        return True
                    if field == 'copied':
                        return request
                    return Retirement(request.nonce, request.ports, request.stamps)

                with self.assertRaises(PermissionError, msg='unbound confirmation accepted'):
                    self.policy.transition(self.blocked, frozenset(), frozenset(),
                                           publish=self.publish, identify=identify, retire=acknowledge)
                self.dial(stack, 18082)
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, 18081)
        self.commit()

    def test_retirement_replay(self):
        received = []

        def confirm(request):
            receipt = Retirement(request.nonce, request.ports, request.stamps)
            received.append(receipt)
            return receipt

        def release(ack):
            return self.policy.transition(closed, frozenset(), frozenset(),
                                          publish=self.publish, identify=self.stamp, retire=ack)

        self.commit('zoro')
        closed = self.blocked
        release(confirm)
        with ExitStack() as stack:
            self.stream(stack, 18081, 'zoro')
        self.commit('zoro')
        previous = received[0]
        self.assertEqual(previous.ports, (17901, 18081))
        with self.assertRaises(PermissionError, msg='old confirmation reopened a new closure'):
            release(lambda unused: previous)
        for port in (17901, 18081):
            with ExitStack() as stack, self.assertRaises(ConnectionRefusedError):
                self.dial(stack, port)
        release(confirm)
        with ExitStack() as stack:
            self.stream(stack, 18081, 'zoro')

    def test_missing_retirement_evidence(self):
        self.commit('zoro')
        for missing in (None, False, 1, 'yes'):
            with self.assertRaisesRegex(PermissionError, 'missing retirement confirmation'):
                self.commit(confirmed=missing)
            with ExitStack() as stack, self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18081)
        self.commit()
        with ExitStack() as stack:
            self.stream(stack, 18081, 'zoro')

    def test_overlapping_closures(self):
        for port, name, transition in [(18083, 'home', {'stale': 'home'}),
                                       (18082, 'dmit', {'closed': True}),
                                       (17901, 'zoro', {'quarantined': 'zoro'})]:
            with self.subTest(port=port), ExitStack() as stack:
                self.commit()
                self.stream(stack, port, name)
                self.commit(**transition)
                new = 'dmit' if name == 'zoro' else 'zoro'
                with self.assertRaisesRegex(PermissionError, 'prior transport not retired'):
                    self.commit(new, retire=False)
                for blocked in (port, NATIVE[new], ALIASES[new]):
                    with self.assertRaises(ConnectionRefusedError):
                        self.dial(stack, blocked)
                self.commit()
                self.stream(stack, port, name)

    def test_recovery_rounds(self):
        with ExitStack() as stack:
            for failed_check in ('protected', 'service_ready', 'confirmed'):
                self.commit('dmit')
                recovery = Recovery()
                for seq, stage in enumerate(('first', 'failed', 'restart', 'clear'), 1):
                    good = {'protected': True, 'service_ready': True, 'confirmed': True}
                    if stage == 'failed':
                        good[failed_check] = False
                    try:
                        opened = recovery.observe(seq, identity_ok=True, protected=good['protected'],
                                                  service_ready=good['service_ready'],
                                                  reopen=lambda: self.commit(confirmed=good['confirmed']))
                    except PermissionError as error:
                        self.assertEqual((stage, failed_check), ('failed', 'confirmed'))
                        self.assertIn('missing retirement confirmation', str(error))
                        opened = False
                    if stage == 'clear':
                        self.stream(stack, 18082, 'dmit')
                        self.assertTrue(opened)
                    else:
                        for port in (17902, 18082):
                            with self.assertRaises(ConnectionRefusedError, msg='premature recovery'):
                                self.dial(stack, port)

    def test_distinct_observations(self):
        for seq, ok in ((1, True), (2, False), (3, None), (5, True)):
            recovery = Recovery()
            with self.subTest(seq=seq), ExitStack() as stack:
                self.commit('zoro')
                for index, match in ((1, True), (seq, ok)):
                    recovery.observe(index, identity_ok=match, protected=True,
                                     service_ready=True, reopen=self.commit)
                    with self.assertRaises(ConnectionRefusedError):
                        self.dial(stack, 18081)
                self.commit()

    def test_fail_both_exits(self):
        with ExitStack() as stack:
            self.commit(quarantined={'zoro', 'dmit'})
            for port, _ in ENTRIES[:4]:
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, port)
            self.stream(stack, 18083, 'home')
            self.commit('dmit')
            self.stream(stack, 18081, 'zoro')
            with self.assertRaises(ConnectionRefusedError):
                self.dial(stack, 18082)

    def test_global_and_independent_closure(self):
        for closed, stale, affected in [(True, None, ENTRIES[:5]),
                                        (False, 'zoro', [ENTRIES[2]]),
                                        (False, 'dmit', [ENTRIES[3]]),
                                        (False, 'home', [ENTRIES[4]])]:
            with self.subTest(stale=stale), ExitStack() as stack:
                self.commit()
                self.commit(closed=closed, stale=stale)
                for port, name in ENTRIES:
                    if (port, name) in affected:
                        with self.assertRaises(ConnectionRefusedError, msg='unqualified port'):
                            self.dial(stack, port)
                    else:
                        self.stream(stack, port, name)

    def test_reopen_blocked_while_idle(self):
        for name in NATIVE:
            other = 'zoro' if name == 'dmit' else 'dmit'
            with self.subTest(name=name), ExitStack() as stack:
                self.commit()
                keep, keep_peer = self.stream(stack, ALIASES[other], other)
                self.stream(stack, NATIVE[name], name)
                self.stream(stack, ALIASES[name], name)
                self.commit(name)
                with self.assertRaises(PermissionError, msg='reopened over live data sockets'):
                    self.commit(retire=False)
                for port in (NATIVE[name], ALIASES[name]):
                    with self.assertRaises(ConnectionRefusedError):
                        self.dial(stack, port)
                self.commit()
                keep_peer.sendall(b'h')
                self.assertEqual(exact(keep, 1), b'h')
                self.stream(stack, ALIASES[name], name)

    def test_ordinary_loss(self):
        for name in NATIVE:
            with self.subTest(name=name), ExitStack() as stack:
                self.commit()
                ports = (NATIVE[name], ALIASES[name])
                pairs = [self.stream(stack, port, name) for port in ports]
                self.commit(loss=name)
                for client, peer in pairs:
                    client.sendall(b'A')
                    self.assertEqual(exact(peer, 1), b'A')
                    peer.sendall(b'B')
                    self.assertEqual(exact(client, 1), b'B')
                for port in ports:
                    with self.assertRaises(ConnectionRefusedError, msg='new flow during ordinary loss'):
                        self.dial(stack, port)
                for port, other in ENTRIES:
                    if name != other:
                        self.stream(stack, port, other)

    def test_reserved_listeners(self):
        # The wrong-address and family probes use real listeners too. A closed
        # kernel port must not masquerade as a successful firewall decision.
        probes = [('192.0.2.2', 18082, socket.SOCK_STREAM),
                  ('2001:db8::1', 17901, socket.SOCK_STREAM),
                  (LAN, 18081, socket.SOCK_DGRAM), (LAN, 17902, socket.SOCK_DGRAM)]
        probes.extend((LAN, port, socket.SOCK_STREAM) for port in (17903, 17915, 17928, 17929))
        for dest, port, kind in probes:
            with self.subTest(dest=dest, port=port), ExitStack() as stack:
                family = socket.AF_INET6 if ':' in dest else socket.AF_INET
                listener = stack.enter_context(socket.socket(family, kind))
                listener.settimeout(1)
                listener.bind((dest, port))
                if kind == socket.SOCK_STREAM:
                    listener.listen(1)
                for guarded in (False, True):
                    if guarded:
                        self.commit()
                    else:
                        command('nft', 'destroy', 'table', 'inet', 'dual_policy')
                    with network(self.client):
                        s = stack.enter_context(socket.socket(family, kind))
                        s.settimeout(1)
                        s.bind(('2001:db8::10' if family == socket.AF_INET6 else CLIENT, 0))
                    if guarded:
                        if kind == socket.SOCK_STREAM:
                            with self.assertRaises(ConnectionRefusedError, msg='reserved listener admitted'):
                                s.connect((dest, port))
                        else:
                            s.connect((dest, port))
                            s.send(b'u')
                            self.assertFalse(select.select([listener], [], [], 0.05)[0], 'datagram delivered')
                            with self.assertRaises(ConnectionRefusedError):
                                s.recv(1)
                        self.assertFalse(select.select([listener], [], [], 0)[0])
                    else:
                        s.connect((dest, port))
                        s.send(b'u')
                        rx = listener if kind == socket.SOCK_DGRAM else stack.enter_context(listener.accept()[0])
                        rx.settimeout(1)
                        self.assertEqual(rx.recv(1), b'u')
                        if kind == socket.SOCK_STREAM:
                            # Finish the control before the new filter blocks its FINs.
                            s.shutdown(socket.SHUT_WR)
                            self.assertEqual(rx.recv(1), b'')
                            rx.shutdown(socket.SHUT_WR)
                            self.assertEqual(s.recv(1), b'')
                            rx.close()
                        s.close()

    def test_publication_checks_order_and_content(self):
        rules = self.policy.render(frozenset(), frozenset())
        write = globals()['command']
        for defect in ('order', 'content'):
            with self.subTest(defect=defect):
                def changed(*args, data=None):
                    if args == ('nft', '-f', '-') and data.startswith('destroy table inet dual_policy\n'):
                        if defect == 'order':
                            a, b = rules[1:3]
                            self.assertIn(a + '\n' + b, data)
                            data = data.replace(a + '\n' + b, b + '\n' + a)
                        else:
                            self.assertIn('dual-policy-pin-src-zoro', data)
                            data = data.replace('dual-policy-pin-src-zoro', 'other-pin')
                    return write(*args, data=data)

                globals()['command'] = changed
                try:
                    with self.assertRaisesRegex(AssertionError, 'ordered readback'):
                        self.publish(rules)
                finally:
                    globals()['command'] = write
                self.assertTrue(self.publish(rules))

    def test_pin_identity_and_order(self):
        def comments():
            rules = json.loads(command('nft', '-j', 'list', 'chain', 'inet', 'dual_policy', 'input_guard'))
            return [v['rule']['comment'] for v in rules['nftables'] if 'comment' in v.get('rule', {})]

        self.assertEqual(comments(), ['dual-policy-pin-src-zoro', 'dual-policy-pin-allow-zoro',
                                      'dual-policy-pin-src-dmit', 'dual-policy-pin-allow-dmit'])
        for reason in ('loss', 'quarantined'):
            self.commit(**{reason: 'dmit'})
            self.assertEqual(comments(), ['dual-policy-pin-src-zoro', 'dual-policy-pin-allow-zoro',
                                          'dual-policy-pin-closed-dmit'])

    def test_client_source(self):
        for port, name in ENTRIES[:5]:
            with self.subTest(port=port), ExitStack() as stack:
                self.stream(stack, port, name)
                with self.assertRaises(ConnectionRefusedError, msg='unauthorized LAN source'):
                    self.dial(stack, port, OTHER)

    def test_authenticated(self):
        for port, name in ENTRIES:
            with self.subTest(port=port), ExitStack() as stack:
                self.stream(stack, port, name)
                anon = self.dial(stack, port)
                anon.sendall(bytes([5, 1, 0]))
                self.assertEqual(exact(anon, 2), bytes([5, 255]))
                wrong = self.dial(stack, port)
                sibling = 17901 if port != 17901 else 18081
                self.assertEqual(self.authenticate(wrong, sibling), bytes([1, 255]))
                self.assertFalse(select.select(list(self.receivers.values()), [], [], 0.02)[0])

    def test_silence_is_not_refusal(self):
        rules = [
            'chain silent_in { type filter hook input priority -7; policy accept;',
            f'iifname "br-lan" ip saddr {CLIENT} ip daddr {LAN} tcp dport 18081 drop',
            '}',
            'chain silent_out { type filter hook output priority -7; policy accept;',
            f'oifname "br-lan" ip saddr {LAN} ip daddr {CLIENT} tcp sport 18081 drop',
            '}',
        ]
        for reverse in (False, True):
            with self.subTest(reverse=reverse), ExitStack() as stack:
                client, peer = self.stream(stack, 18081, 'zoro')
                sender, recipient = (peer, client) if reverse else (client, peer)
                try:
                    self.verified_table('lab_silence', rules)
                    with self.assertRaisesRegex(AssertionError, 'no explicit failure',
                                                msg='silence counted as refusal'):
                        self.check_refused_payload(sender, recipient, 'unexpected delivery')
                finally:
                    command('nft', 'destroy', 'table', 'inet', 'lab_silence')
                # A retry of that same byte distinguishes silence from closure.
                recipient.settimeout(3)
                self.assertEqual(exact(recipient, 1), b'!')
                # Finish this control before the next filter can block a FIN.
                # Closing the remote end first leaves the proxy in FIN_WAIT1
                # while the client still owes an acknowledgement.
                client.shutdown(socket.SHUT_WR)
                peer.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(1), b'')
                self.assertEqual(peer.recv(1), b'')

    def check_first_sender(self, reverse):
        for port, name in ENTRIES[:4]:
            with self.subTest(port=port), ExitStack() as stack:
                self.commit()
                client, peer = self.stream(stack, port, name)
                self.commit(name)
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, port)
                sender, recipient = (peer, client) if reverse else (client, peer)
                result = self.check_refused_payload(sender, recipient, 'quarantined payload delivered')
                print(json.dumps(dict(blocked=port, reverse=reverse, outcome=result)), flush=True)

    def check_refused_payload(self, sender, recipient, message):
        outcome = None
        try:
            sender.sendall(b'!')
        except ConnectionResetError:
            outcome = 'reset'
        live = select.select([sender, recipient], [], [], 1)[0] if not outcome else []
        self.assertTrue(outcome or live, 'no explicit failure')
        if recipient in live or select.select([recipient], [], [], 0.12)[0]:
            try:
                payload = recipient.recv(1)
            except ConnectionResetError:
                payload = b''
            self.assertEqual(payload, b'', message)
        if not outcome:
            try:
                self.assertEqual(sender.recv(1), b'', 'expected peer shutdown')
                outcome = 'eof'
            except ConnectionResetError:
                outcome = 'reset'
        return outcome

    def test_idle_across_recovery(self):
        for port, name in ENTRIES[:4]:
            with self.subTest(port=port), ExitStack() as stack:
                self.commit()
                client, peer = self.stream(stack, port, name)
                self.commit(name)
                # Send no traffic while the affected outlet is closed.
                with self.assertRaises(ConnectionRefusedError):
                    self.dial(stack, port)
                self.commit()
                self.stream(stack, port, name)
                try:
                    peer.sendall(b'!')
                except (ConnectionResetError, BrokenPipeError):
                    pass
                self.assertIn(client, select.select([client], [], [], 1)[0], 'idle pool not retired')
                try:
                    self.assertEqual(client.recv(1), b'', 'revoked stream resumed')
                except ConnectionResetError:
                    pass

    def test_client_first(self):
        self.check_first_sender(False)

    def test_proxy_first(self):
        self.check_first_sender(True)


if __name__ == '__main__':
    if 'private_ns' not in globals():
        raise SystemExit('ISOLATION_REFUSED: use the private replica launcher')
    component = runpy.run_path('/lab/local_outlets.py')
    OutletWriter = runpy.run_path('/lab/outlet_writer.py')['OutletWriter']
    LocalOutlets = component['LocalOutlets']
    Recovery = component['Recovery']
    Retirement = component['Retirement']
    unittest.main()
