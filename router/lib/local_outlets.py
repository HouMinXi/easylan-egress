"""Generate the local TCP admission fragment for the dual-policy table.

The caller supplies validated policy decisions and owns the whole transaction.
This module never invokes nft or changes a running service.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import time


@dataclass(frozen=True)
class Retirement:
    """A confirmation from the authenticated pool-owner adapter.

    The adapter must authenticate the owner and return its confirmed fields,
    not copy a local challenge into a reply on an unverified success code.
    Each listener stamp includes the controller, service and configuration
    generations plus the exact socket identity. Never reuse a stamp on reload.
    """

    nonce: bytes
    ports: tuple
    stamps: tuple


@dataclass(frozen=True)
class RetirementRequest(Retirement):
    """A request is never a confirmation, even when the fields match."""


def listener_stamps(ports, identify):
    stamps = tuple(identify(port) for port in ports)
    if not all(type(stamp) is bytes and stamp for stamp in stamps):
        raise PermissionError('unverified listener')
    return stamps


def require_retired(ports, *, identify, retire):
    """Refuse to reopen on a pending transport or an unreadable socket inventory.

    The caller holds admission closed across retirement, inspection and commit.
    A reserved port in either family may not have a data socket, even one that
    has only begun its handshake. Treat other uses of that local port as busy.
    """
    ordered = tuple(sorted(ports))
    deadline = time.monotonic() + 3
    stamps = listener_stamps(ordered, identify)
    nonce = os.urandom(16)
    ack = retire(RetirementRequest(nonce, ordered, stamps))
    if (type(ack) is not Retirement or type(ack.nonce) is not bytes or ack.nonce != nonce
            or type(ack.ports) is not tuple or any(type(p) is not int for p in ack.ports)
            or type(ack.stamps) is not tuple or any(type(s) is not bytes for s in ack.stamps)
            or ack.ports != ordered or ack.stamps != stamps):
        raise PermissionError('missing retirement confirmation')
    for name, width in (('tcp', 8), ('tcp6', 32)):
        with (Path('/proc/net') / name).open(encoding='ascii') as table:
            header = table.readline().split()
            if (len(header) < 4 or header[1] != 'local_address' or header[3] != 'st'):
                raise PermissionError('unrecognized socket inventory')
            for line in table:
                columns = line.split()
                if (not line.endswith('\n') or len(columns) < 10
                        or not re.fullmatch(r'[0-9A-F]{%d}:[0-9A-F]{4}' % width, columns[1])):
                    raise PermissionError('incomplete socket inventory')
                port = int(columns[1][-4:], 16)
                if port in ports and columns[3] not in {'0A', '06'}:
                    raise PermissionError('prior transport not retired')
    if listener_stamps(ordered, identify) != stamps or time.monotonic() >= deadline:
        raise PermissionError('retirement no longer current')


_MANAGED = {'zoro': 18081, 'dmit': 18082}
_ALIASES = {**_MANAGED, 'home': 18083}


class Recovery:
    """Consume completed, authenticated probe rounds for a single closed exit.

    Use one instance per closure. On restart discard partial progress. The
    owner supplies a verified monotonic sequence in the current generation.
    """

    def __init__(self):
        self.last_round = 0
        self.good = False

    def observe(self, sequence, *, identity_ok, protected, service_ready, reopen):
        if type(sequence) is not int or sequence <= self.last_round:
            self.good = False
            return False
        consecutive = self.good and sequence == self.last_round + 1
        self.last_round = sequence
        self.good = False
        if identity_ok is not True:
            return False
        if not consecutive:
            self.good = True
            return False
        if protected is not True or service_ready is not True:
            return False
        # A denied or failed release also consumes the pair of good rounds.
        return reopen() is True


class LocalOutlets:
    """A fixed pair of dedicated IPv4 pins and the three independent entries.

    The owner must serialize transitions. Supply the previous effective denial
    set from verified kernel state, including any pending retirement. If that
    state is uncertain, use all ports and establish the closed rules first.
    """

    def __init__(self, router, client, native, *, pin_ids):
        self.local = IPv4Address(router)
        self.client = IPv4Address(client)
        if set(native) != set(_MANAGED) or len(set(native.values())) != len(_MANAGED):
            raise ValueError('invalid native mapping')
        if any(type(p) is not int or not 17901 <= p <= 17929 for p in native.values()):
            raise ValueError('invalid native port')
        if (set(pin_ids) != set(_MANAGED)
                or not all(type(v) is str and re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,31}', v)
                           for v in pin_ids.values())
                or len(set(pin_ids.values())) != len(_MANAGED)):
            raise ValueError('invalid release inventory')
        self.pin_ids = dict(pin_ids)
        self.native = {key: native[key] for key in _MANAGED}
        self.entries = (*_ALIASES.items(), *self.native.items())
        self.ports = frozenset(port for _, port in self.entries)

    def blocked(self, *, closed, quarantined, stale):
        if type(closed) is not bool or not quarantined <= _MANAGED.keys() or not stale <= _ALIASES.keys():
            raise ValueError('invalid admission state')
        return frozenset(port for name, port in self.entries
                         if closed or name in quarantined or (port == _ALIASES[name] and name in stale))

    def transition(self, previous, target, loss, *, publish, identify, retire):
        """Apply additional denials before trying to release any old ones.

        publish returns True only after verifying the complete batch. retire
        must verify current owner evidence for exactly the requested ports.
        Run in a bounded worker. Any failure requires independent protection
        and readback before another change; never assume a failed write rolled back.
        """
        if not previous <= self.ports or not target <= self.ports or not loss <= _MANAGED.keys():
            raise ValueError('unknown outlet')

        def apply(denied):
            if publish(self.render(denied, loss)) is not True:
                raise PermissionError('publication not verified')

        reopening = previous - target
        if reopening:
            apply(previous | target)
            require_retired(reopening, identify=identify, retire=retire)
        apply(target)
        return target

    def reply_rules(self, denied, *, emergency=False):
        """Return the output hook for either the policy or the independent guard."""
        name, priority = ('emergency_reply_guard', -6) if emergency else ('reply_guard', -5)
        rules = [f'chain {name} {{ type filter hook output priority {priority}; policy accept;']
        for port in sorted(denied):
            rules.append(f'oifname "br-lan" ip saddr {self.local} ip daddr {self.client} '
                         f'tcp sport {port} tcp flags & rst == 0 reject with tcp reset')
        return [*rules, '}']

    def render(self, denied, loss):
        """Return matching input and reply fragments for one atomic batch."""
        local, address = self.local, self.client
        ingress = ['chain input_guard { type filter hook input priority -5; policy accept;']
        reserved = '{ 17901-17929, 18081-18083 }'
        arrival = 'iifname "br-lan" fib daddr type local'
        ingress.extend([
            f'{arrival} meta nfproto ipv6 tcp dport {reserved} reject with tcp reset',
            f'{arrival} udp dport {reserved} reject',
            f'{arrival} ip daddr != {local} tcp dport {reserved} reject with tcp reset',
        ])
        for name, port in self.entries:
            prefix = f'{arrival} ip daddr {local} tcp dport {port}'
            native = port == self.native.get(name)

            def marker(action):
                return f' comment "dual-policy-pin-{action}-{self.pin_ids[name]}"' if native else ''

            if port in denied or name in loss:
                if port not in denied:
                    ingress.append(f'{prefix} ip saddr {address} ct state established '
                                   'tcp flags & syn == 0 accept')
                ingress.append(f'{prefix} reject with tcp reset' + marker('closed'))
            else:
                ingress.append(f'{prefix} ip saddr != {address} reject with tcp reset' + marker('src'))
                ingress.append(f'{prefix} ip saddr {address} ct state {{ new, established }} accept'
                               + marker('allow'))
        ingress.append(f'{arrival} tcp dport {reserved} reject with tcp reset')
        return [*ingress, '}', *self.reply_rules(denied)]


class OutletController:
    """Local admission worker for a single serialized policy writer.

    No method here authenticates a remote peer or owns a firewall table.
    The caller holds the canonical lock and supplies the authenticated
    adapters. Unknown state is not evidence of closure. Verify a closed
    batch before first use and after any uncertain publication.
    """

    def __init__(self, policy, *, publish, identify, retire, arm_guard,
                 clock=lambda: time.monotonic_ns() // 1_000_000):
        self.policy = policy
        self.publish = publish
        self.arm_guard = arm_guard
        self.identify = identify
        self.retire = retire
        self.clock = clock
        self.denied = None
        self.pending = {}
        self.verified = {}
        self._published = {}
        self.interval = None
        self._dmit_round = None
        self._dmit_matched = False

    def invalidate(self, port):
        """The owner must reconcile after address, service or evidence loss."""
        if type(port) is not int or port not in _ALIASES.values():
            raise ValueError('not an independent entry')
        self.pending.pop(port, None)
        self.verified.pop(port, None)
        self._published.pop(port, None)
        if port == _MANAGED['dmit']:
            self._dmit_matched = False

    def challenge(self, port):
        """Start one private check. The adapter binds the expected receiver."""
        if self.denied is None or not self.interval:
            raise PermissionError('no current policy')
        if type(port) is not int or port not in _ALIASES.values():
            raise ValueError('not an independent entry')
        stamp, = listener_stamps((port,), self.identify)
        token = os.urandom(16)
        self.pending[port] = (token, stamp, self.clock())
        return token

    def _cutoff(self, deadline):
        # A publisher with relative timers reserves time for insertion and
        # kernel rounding. Other publishers enforce the exact deadline.
        reserve = getattr(self.publish, 'reserve_ms', 0)
        if type(reserve) is not int or reserve < 0:
            raise ValueError('invalid publisher reserve')
        return deadline - reserve

    def _current(self, port, proof):
        _, stamp, start = proof
        try:
            current = self.identify(port)
        except OSError:
            return False
        return (self.interval is not None and type(current) is bytes and current == stamp
                and start <= self.clock() < self._cutoff(start + 2 * self.interval))

    def confirm(self, port, token):
        """Consume a positive result only after owner and destination verification.

        The token correlates a result, not an identity. On a verified identity
        mismatch the caller must quarantine the exit, not call confirm.
        """
        if type(port) is not int or type(token) is not bytes or self.denied is None:
            return False
        proof = self.pending.get(port)
        if not proof or proof[0] != token:
            return False
        del self.pending[port]
        if not self._current(port, proof):
            self.invalidate(port)
            return False
        self.verified[port] = proof
        return True

    def _protect(self):
        # Only the caller can disarm the independent table after full readback.
        self.denied = None
        if self.arm_guard() is not True:
            raise RuntimeError('independent protection not verified')

    def _publish(self, rules, denied):
        # The writer must enforce these absolute local deadlines even while
        # a commit is in flight. A post-commit check alone is too late.
        deadlines = tuple((port, self.verified[port][2] + 2 * self.interval)
                          for port in _ALIASES.values() if port not in denied)
        try:
            grants = {port: (self.verified[port][1], self._cutoff(end)) for port, end in deadlines}
            if self.publish(rules, deadlines=deadlines) is not True:
                raise PermissionError('publication not verified')
            self._published = grants
        except Exception:
            self._protect()
            raise

    def _apply(self, target, loss):
        previous = self.denied
        self.denied = None

        # The first write on release is the union, not the intended open state.
        applied = target.union(previous or ())

        def checked_publish(rules):
            nonlocal applied
            # A different service can reload while the owner drains sockets.
            # Recheck before issuing a release and again after its readback.
            for after_write in (False, True):
                expired = set()
                for port in _ALIASES.values():
                    if port in target:
                        continue
                    proof = self.verified.get(port)
                    if not proof or not self._current(port, proof):
                        expired.add(port)
                        self.invalidate(port)
                if expired:
                    held = target.union(previous or (), expired)
                    self._publish(self.policy.render(held, loss), held)
                    raise PermissionError('path evidence expired')
                if not after_write:
                    self._publish(rules, applied)
            applied = target
            return True

        self.denied = self.policy.transition(
            self.policy.ports if previous is None else previous, target, loss,
            publish=checked_publish, identify=self.identify, retire=self.retire)

    def close(self):
        """Arm independent protection before takeover. Only the owner may disarm it."""
        self.pending.clear()
        self.verified.clear()
        self.interval = None
        self._dmit_matched = False
        self._protect()
        self._apply(self.policy.ports, frozenset())

    def _decide(self, model):
        profile = model['probe_profile']
        interval = profile['round_interval_ms']
        if (model['mode'] != 'dual' or model['admission_state'] != 'OPEN'
                or profile['profile_qualified'] is not True or type(interval) is not int
                or not 10000 <= interval <= 20000):
            raise ValueError('unqualified profile or closed policy')
        loss, quarantined = set(), set()
        for name, pin_id in self.policy.pin_ids.items():
            pin = model['pins'][pin_id]
            expected = {'kind': 'socks_port', 'socks_port': self.policy.native[name],
                        'allowed_client_saddrs': [str(self.policy.client)]}
            if (pin['pin_id'] != pin_id or pin['exit'] != name or pin['pin_family'] != 'ipv4_only'
                    or pin['access'] != expected or type(pin['access']['socks_port']) is not int):
                raise ValueError('pin does not match release inventory')
            state = model['exit_state'][name]
            health = state['ipv4']['health']
            if (health not in ('INITIALIZING', 'HEALTHY', 'SUSPECT', 'CONFIRMED_LOSS', 'QUARANTINED')
                    or type(state['router_local_fault']) is not bool):
                raise ValueError('invalid exit state')
            if health == 'QUARANTINED':
                quarantined.add(name)
            elif health != 'HEALTHY' or state['router_local_fault']:
                loss.add(name)
        if self.interval != interval:
            self.pending.clear()
            self.verified.clear()
            if self.interval is not None:
                self._dmit_matched = False
            self.interval = interval
        stale = set()
        for name, port in _ALIASES.items():
            proof = self.verified.get(port)
            if name in quarantined or (proof and not self._current(port, proof)):
                self.invalidate(port)
            if port not in self.verified:
                stale.add(name)
        denied = self.policy.blocked(closed=False, quarantined=quarantined, stale=stale)
        # Ordinary loss preserves usable streams; it cannot restore an older closure.
        held = {p for name, p in self.policy.entries if name in loss and p in self.denied}
        return denied.union(held), loss

    def _hold_interrupted(self):
        # A new confirmation can replace the last proof before reconcile sees
        # a gap. A silent connection still belongs to the previous opening.
        now = self.clock()
        for port in _ALIASES.values():
            if port in self.denied:
                continue
            grant = self._published.get(port)
            proof = self.verified.get(port)
            if grant and proof and grant[0] == proof[1] and now < grant[1]:
                continue
            self.denied = self.denied.union((port,))
            if port == _MANAGED['dmit']:
                self._dmit_matched = False

    def _check_dmit(self, state, dmit):
        # A listener refresh can reuse the same live round, but not a different
        # proposal for that interval or an old result with identical store bytes.
        last = self._dmit_round
        fresh = dmit is not None and (last is None or dmit.interval > last.interval)
        current = dmit if fresh else last
        if current is not None:
            if (state['ipv4'] != current.ipv4.record() or state['ipv6'] != current.ipv6.record()
                    or state['router_local_fault'] is not current.ipv4.router_local_fault):
                raise ValueError('DMIT round and policy disagree')
        if fresh:
            self._dmit_round = dmit
            self._dmit_matched = dmit.alias_matched is True
        # Loss revokes both a live grant and its pending replacement. A new
        # listener proof alone cannot restore a round that lost clearance.
        if dmit is not current or not self._dmit_matched:
            self.invalidate(_MANAGED['dmit'])

    def reconcile(self, model, *, dmit=None):
        """Consume the validated policy and its live DMIT round under the writer's lock.

        The upstream controller owns health transitions and profile qualification.
        Call close after takeover, halt or any write error before reconciling.
        """
        if self.denied is None:
            raise PermissionError('closed acquisition required')
        try:
            self._hold_interrupted()
            self._check_dmit(model['exit_state']['dmit'], dmit)
            target, loss = self._decide(model)
        except (KeyError, TypeError, ValueError):
            self.close()
            return
        except Exception:
            self._protect()
            raise
        self._apply(target, loss)
