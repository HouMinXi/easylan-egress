"""Bound independent proxy admission while the main policy writer runs.

The proxy owner serializes calls in a bounded worker. Its nft adapter must
raise for every failed or unknown transaction. The policy writer never
replaces this table. These rules can veto access but cannot grant it.
"""

from dataclasses import dataclass
import json


_TABLE = 'proxy_egress_expiry'
_TARGET = 'inet ' + _TABLE
_HOOKS = {'ingress': 'input', 'egress': 'output'}
_INSERT_MS = 200
_TICK_MS = 50
_MIN_TTL_MS = 50


@dataclass(frozen=True)
class _Lease:
    name: str
    deadline: int
    timeout: int


class OutletWriter:
    """Wrap a verified main publisher with the local proxy's expiry veto.

    Start under the closed takeover guard. The clock is the controller's
    monotonic millisecond clock. Never reuse an instance after failure.
    """

    # Admission stops using a result before its earliest possible kernel
    # cutoff. Keep the original absolute deadline for the kernel calculation.
    reserve_ms = _INSERT_MS + _TICK_MS + _MIN_TTL_MS

    def __init__(self, policy, *, nft, publish, clock):
        self.policy = policy
        self.ports = tuple(port for _, port in policy.entries if port not in policy.native.values())
        self.nft = nft
        self.publish = publish
        self.clock = clock
        self.active = None
        self.generation = 0

    def _write(self, lines):
        self.nft('nft', '-f', '-', data='\n'.join(lines) + '\n')

    def _rules(self, leases):
        for port in self.ports:
            lease = leases.get(port)
            for chain, field in (('ingress', 'dport'), ('egress', 'sport')):
                if chain == 'ingress':
                    path = f'iifname "br-lan" ip daddr {self.policy.local}'
                else:
                    path = (f'oifname "br-lan" ip saddr {self.policy.local} '
                            f'ip daddr {self.policy.client}')
                test = f' tcp {field} != @{lease.name}' if lease else ''
                if chain == 'egress':
                    test += ' tcp flags & rst == 0'
                yield (f'add rule {_TARGET} {chain} {path} tcp {field} {port}'
                       f'{test} reject with tcp reset')

    def _expressions(self, chain, port, lease):
        def match(left, value, op='=='):
            return {'match': {'op': op, 'left': left, 'right': value}}

        def field(proto, name):
            return {'payload': {'protocol': proto, 'field': name}}

        reply = chain == 'egress'
        interface = 'oifname' if reply else 'iifname'
        address = 'saddr' if reply else 'daddr'
        service = field('tcp', 'sport' if reply else 'dport')
        yield match({'meta': {'key': interface}}, 'br-lan')
        yield match(field('ip', address), str(self.policy.local))
        if reply:
            yield match(field('ip', 'daddr'), str(self.policy.client))
        yield match(service, port)
        if lease:
            yield match(service, '@' + lease.name, '!=')
        if reply:
            yield match(field('tcp', 'flags'), 4, '!')
        yield {'reject': {'type': 'tcp reset'}}

    def _verify(self, leases, *, staged=None):
        # Inspect the complete owner table, not just counters or a chain name.
        # Unreferenced timers must be checked before either hook can use them.
        timers = {lease.name: (port, lease) for group in (leases, staged or {})
                  for port, lease in group.items()}
        table = self.nft('nft', '-j', '-n', 'list', 'table', 'inet', _TABLE)
        rows = json.loads(table)['nftables']
        expected = [{'table': {'family': 'inet', 'name': _TABLE}}]
        base = {'family': 'inet', 'table': _TABLE}
        for chain, hook in _HOOKS.items():
            expected.append({'chain': dict(base, name=chain, type='filter', hook=hook,
                                           prio=-7, policy='accept')})
        for chain in _HOOKS:
            for port in self.ports:
                expr = list(self._expressions(chain, port, leases.get(port)))
                expected.append({'rule': dict(base, chain=chain, expr=expr)})
        seen = []
        for row in rows:
            if set(row) == {'metainfo'}:
                continue
            kind, = row
            body = row[kind]
            body.pop('handle', None)
            if kind != 'set':
                seen.append(row)
                continue
            name = body.get('name')
            if name not in timers:
                raise PermissionError('unexpected entry timer')
            port, lease = timers.pop(name)
            elements = body.pop('elem', [])
            if body != dict(base, name=name, type='inet_service', flags=['timeout']):
                raise PermissionError('wrong entry timer shape')
            # A port leaving the active rules can already be closed by expiry.
            # Only its empty old set is harmless, never a missing new timer.
            if elements == [] and staged is not None and port not in staged:
                continue
            # nft reports whole seconds. A zero-second field can describe a
            # live fractional timer; a missing field is not a timed element.
            item = elements[0].get('elem') if len(elements) == 1 and isinstance(elements[0], dict) else None
            if (not isinstance(item, dict) or set(item) != {'val', 'timeout', 'expires'}
                    or any(type(value) is not int for value in item.values())
                    or item['val'] != port or not 0 <= item['expires'] <= item['timeout']
                    or not lease.timeout // 1000 <= item['timeout'] <= (lease.timeout + _TICK_MS - 1) // 1000):
                raise PermissionError('unverified entry timer')
        if timers or seen != expected:
            raise PermissionError('missing or misplaced entry protection')

    def start(self):
        """Create a closed gate. Do not adopt a table of unknown origin."""
        self.active = None
        self._write([f'create table {_TARGET}',
                     *(f'add chain {_TARGET} {chain} {{ type filter hook {hook} '
                       'priority -7; policy accept; }' for chain, hook in _HOOKS.items()),
                     *self._rules({})])
        self._verify({})
        self.active = {}

    def _prepare(self, deadlines):
        active = self.active
        start = self.clock()
        wanted = {}
        staged = []
        self.generation += 1
        for port, deadline in deadlines:
            if (type(port) is not int or port not in self.ports or port in wanted
                    or type(deadline) is not int or not 0 < deadline - start <= 40000):
                raise PermissionError('invalid entry deadline')
            old = active.get(port)
            if old and deadline == old.deadline:
                wanted[port] = old
                continue
            if old and deadline < old.deadline:
                raise PermissionError('stale entry deadline')
            # A relative timer starts at kernel insertion. Only populate sets
            # with no readers, then measure the entire insertion before use.
            ttl = deadline - start - _INSERT_MS - _TICK_MS
            if ttl < _MIN_TTL_MS:
                raise PermissionError('entry deadline too close')
            name = f'lease_{port}_{self.generation}'
            wanted[port] = _Lease(name, deadline, ttl)
            staged.append(f'create set {_TARGET} {name} {{ type inet_service; flags timeout; '
                          f'elements = {{ {port} timeout {ttl}ms }}; }}')
        if staged:
            self._write(staged)
            if not 0 <= self.clock() - start < _INSERT_MS:
                raise PermissionError('late entry timer insertion')
            self._verify(active, staged=wanted)
        return wanted

    def _switch(self, wanted):
        if wanted == self.active:
            return
        batch = [f'flush chain {_TARGET} {chain}' for chain in _HOOKS]
        batch.extend(self._rules(wanted))
        for port, old in self.active.items():
            if old == wanted.get(port):
                continue
            if port in wanted:
                # Do not revive a silent transport across a gap in coverage.
                # A missing old element aborts the whole renewal transaction.
                batch.append(f'delete element {_TARGET} {old.name} {{ {port} }}')
            batch.append(f'delete set {_TARGET} {old.name}')
        self._write(batch)

    def __call__(self, rules, *, deadlines):
        if self.active is None:
            raise PermissionError('closed owner acquisition required')
        try:
            wanted = self._prepare(deadlines)
            self._switch(wanted)
            self._verify(wanted)
            if any(self.clock() >= lease.deadline for lease in wanted.values()):
                raise PermissionError('entry expired before publication')
            if self.publish(rules, deadlines=deadlines) is not True:
                raise PermissionError('publication not verified')
            self._verify(wanted)
            finished = self.clock()
            if any(finished >= lease.deadline for lease in wanted.values()):
                raise PermissionError('entry expired during publication')
            self.active = wanted
            return True
        except Exception:
            self.active = None
            raise
