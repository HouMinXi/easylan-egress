"""Propose family health for one classified controller round."""

from dataclasses import dataclass, field, replace
from typing import Optional


_PAIRS = (('zoro', 'ipv4'), ('dmit', 'ipv4'), ('dmit', 'ipv6'))
_RESULTS = ('ok', 'inconclusive', 'valid_fail', 'identity_mismatch')


@dataclass(frozen=True)
class FamilyHealth:
    """Start cold per family. Replace the prior value only after a successful commit."""

    exit_name: str
    family: str
    confirm_rounds: int
    health: str = 'INITIALIZING'
    loss_streak: int = 0
    good_streak: int = 0
    quarantine_scope: str = 'none'
    router_local_fault: bool = False
    _proven: bool = field(default=False, init=False)
    opening_scope: Optional[str] = field(default=None, init=False)

    def __post_init__(self):
        if (self.exit_name, self.family) not in _PAIRS:
            raise ValueError('unsupported exit and address family')
        if type(self.confirm_rounds) is not int or not 3 <= self.confirm_rounds <= 6:
            raise ValueError('invalid confirmation threshold')
        if type(self.router_local_fault) is not bool:
            raise ValueError('invalid local fault flag')
        if self.quarantine_scope not in ('none', 'family', 'exit'):
            raise ValueError('invalid quarantine scope')
        if self.family == 'ipv4' and self.quarantine_scope == 'family':
            raise ValueError('primary mismatch affects the whole exit')
        if (self.health == 'QUARANTINED') != (self.quarantine_scope != 'none'):
            raise ValueError('inconsistent quarantine')
        if not self._valid_streaks():
            raise ValueError('invalid family health or counters')

    def _valid_streaks(self):
        loss, good = self.loss_streak, self.good_streak
        if type(loss) is not int or type(good) is not int or good not in (0, 1):
            return False
        if (self.router_local_fault and (loss or good)) or (loss and good):
            return False
        if self.health == 'SUSPECT':
            return 0 < loss < self.confirm_rounds
        if self.health == 'CONFIRMED_LOSS':
            return loss in (0, self.confirm_rounds)
        if self.health in ('INITIALIZING', 'QUARANTINED'):
            return loss == 0
        return self.health == 'HEALTHY' and loss == good == 0

    def record(self):
        return dict(health=self.health, loss_streak=self.loss_streak,
                    good_streak=self.good_streak, quarantine_scope=self.quarantine_scope)

    def advance(self, result, *, local_ok, protected=False, service_ready=False):
        """Classified evidence only. Protection includes all applicable retirement checks.

        The caller owns the round sequence, the shared local check and any
        cross-family changes. An opening scope describes only this transition.
        """
        if type(local_ok) is not bool and local_ok != 'unknown':
            raise ValueError('invalid local evidence')
        if type(result) is not str or result not in _RESULTS:
            raise ValueError('unrecognized round')
        if local_ok is not True or result == 'inconclusive':
            return replace(self, health=self._waiting(), loss_streak=0, good_streak=0,
                           router_local_fault=local_ok is not True)
        if result == 'identity_mismatch':
            return self._mismatch()
        if result == 'valid_fail':
            return self._failure()
        return self._success(protected, service_ready)

    def _waiting(self):
        return 'INITIALIZING' if self.health == 'SUSPECT' else self.health

    def _proposal(self, *, proven=False, opening=None, **changes):
        # Neither the origin of suspicion nor an incident edge is a store field.
        proposal = replace(self, router_local_fault=False, **changes)
        object.__setattr__(proposal, '_proven', proven)
        object.__setattr__(proposal, 'opening_scope', opening)
        return proposal

    def _mismatch(self):
        if self.health == 'QUARANTINED':
            return self._proposal(good_streak=0)
        primary = self.family == 'ipv4'
        incident = 'ipv4' if self.exit_name == 'zoro' else 'exit' if primary else 'family:ipv6'
        return self._proposal(health='QUARANTINED', loss_streak=0, good_streak=0,
                              quarantine_scope='exit' if primary else 'family', opening=incident)

    def _failure(self):
        if self.health in ('CONFIRMED_LOSS', 'QUARANTINED'):
            return self._proposal(good_streak=0)
        count = self.loss_streak + 1
        if count == self.confirm_rounds:
            return self._proposal(health='CONFIRMED_LOSS', loss_streak=count, good_streak=0,
                                  opening='ipv4' if self.family == 'ipv4' else None)
        return self._proposal(health='SUSPECT', loss_streak=count, good_streak=0,
                              proven=self.health == 'HEALTHY' or self._proven)

    def _success(self, protected, service_ready):
        if self.health == 'HEALTHY' or self._proven:
            return self._proposal(health='HEALTHY', loss_streak=0)
        if not self.good_streak:
            return self._proposal(health=self._waiting(), loss_streak=0, good_streak=1)
        if protected is not True or (self.quarantine_scope == 'exit' and service_ready is not True):
            return self._proposal(good_streak=0)
        return self._proposal(health='HEALTHY', good_streak=0, quarantine_scope='none')


@dataclass(frozen=True)
class DmitHealth:
    """One DMIT transaction proposal. Use only its aggregate incident requests."""

    ipv4: FamilyHealth
    ipv6: FamilyHealth
    open_scopes: frozenset
    interval: int = 0
    openings: tuple = field(default=(), init=False)
    recoveries: tuple = field(default=(), init=False)
    # The store cannot tell a missing listener observation from a successful one.
    alias_matched: bool = field(default=False, init=False)
    _needs_match: bool = field(default=False, init=False)

    def __post_init__(self):
        p, s = self.ipv4, self.ipv6
        if (type(p) is not FamilyHealth or type(s) is not FamilyHealth
                or (p.exit_name, p.family, s.exit_name, s.family) != ('dmit', 'ipv4', 'dmit', 'ipv6')
                or p.confirm_rounds != s.confirm_rounds or p.router_local_fault != s.router_local_fault):
            raise ValueError('expected matching DMIT records')
        if type(self.interval) is not int or not 0 <= self.interval < 2**53:
            raise ValueError('invalid last interval')
        scopes = self.open_scopes
        if type(scopes) is not frozenset or not scopes <= {'exit', 'ipv4', 'family:ipv6'}:
            raise ValueError('invalid open DMIT incident scopes')
        held = p.quarantine_scope == 'exit'
        if (held != (s.quarantine_scope == 'exit') or (held and s.good_streak > p.good_streak)):
            raise ValueError('inconsistent exit quarantine')
        if (held != ('exit' in scopes) or (p.health == 'CONFIRMED_LOSS' and 'ipv4' not in scopes)
                or (p.health == 'HEALTHY' and 'ipv4' in scopes)
                or ('family:ipv6' in scopes and s.health != 'QUARANTINED')):
            raise ValueError('incident and family state disagree')
        # A reconstructed pair has no trusted history of independent observations.
        object.__setattr__(self, '_needs_match', held)
        if held and p.good_streak:
            object.__setattr__(self, 'ipv4', self._held(p))
            object.__setattr__(self, 'ipv6', self._held(s))

    def restart(self):
        """Start a new interval sequence without credit from the previous boot."""
        def cold(family):
            health = 'INITIALIZING' if family.quarantine_scope == 'none' else 'QUARANTINED'
            return replace(family, health=health, loss_streak=0, good_streak=0)

        return DmitHealth(cold(self.ipv4), cold(self.ipv6), self.open_scopes)

    def advance(self, interval, ipv4='inconclusive', ipv6='inconclusive', *, local_ok,
                alias, at_publish, protected=False, service_ready=False):
        """Consume one closed controller interval, or return None for a replay."""
        if type(interval) is not int or not 0 < interval < 2**53:
            raise ValueError('invalid controller interval')
        if interval <= self.interval:
            return None
        for evidence in (alias, at_publish):
            if type(evidence) is not str or evidence not in ('match', 'identity_mismatch', 'unavailable'):
                raise ValueError('invalid independent observation')
        primary, secondary = self.ipv4, self.ipv6
        if interval != self.interval + 1:
            # One inconclusive interval breaks every streak, regardless of gap size.
            primary = primary.advance('inconclusive', local_ok=True)
            secondary = secondary.advance('inconclusive', local_ok=True)
        checks = dict(local_ok=local_ok, protected=protected, service_ready=service_ready)
        primary = primary.advance(ipv4, **checks)
        secondary = secondary.advance(ipv6, **checks)
        # The independent listener can report a conflict even when local probes fail.
        conflict = 'identity_mismatch' in (alias, at_publish)
        if conflict or (local_ok is True and ipv4 == 'identity_mismatch'):
            return self._propose(self._held(primary), self._held(secondary), interval,
                                 ('exit',), needs_match=conflict or self._needs_match)
        if self.ipv4.quarantine_scope == 'exit':
            if self._needs_match and (alias != 'match' or at_publish != 'match'):
                primary = self._held(primary)
            if primary.health != 'HEALTHY':
                # IPv6 evidence counts only in the same successful IPv4 intervals.
                good = primary.good_streak if ipv6 == 'ok' else 0
                secondary = self._held(secondary, good=good)
            elif secondary.health != 'HEALTHY':
                secondary = self._held(secondary, scope='family', good=secondary.good_streak)
            proposal = self._propose(primary, secondary, interval, (), needs_match=self._needs_match)
        else:
            requests = (primary.opening_scope,) if primary.opening_scope else ()
            # Inherited refusal is not an incident. A later mismatch still needs one.
            if local_ok is True and ipv6 == 'identity_mismatch':
                requests += ('family:ipv6',)
            # Strip individual events without discarding the origin of a suspicion run.
            if primary.opening_scope:
                primary = replace(primary)
            if secondary.opening_scope:
                secondary = replace(secondary)
            proposal = self._propose(primary, secondary, interval, requests)
        if alias == at_publish == 'match' and primary.quarantine_scope != 'exit':
            object.__setattr__(proposal, 'alias_matched', True)
        return proposal

    @staticmethod
    def _held(family, *, scope='exit', good=0):
        return replace(family, health='QUARANTINED', quarantine_scope=scope,
                       loss_streak=0, good_streak=good)

    def _propose(self, primary, secondary, interval, requests, *, needs_match=False):
        openings = tuple(scope for scope in requests if scope not in self.open_scopes)
        recovered = tuple(scope for scope, family in (('ipv4', primary), ('exit', primary),
                                                       ('family:ipv6', secondary))
                          if scope in self.open_scopes and family.health == 'HEALTHY'
                          and not family.router_local_fault)
        scopes = self.open_scopes.difference(recovered).union(openings)
        proposal = DmitHealth(primary, secondary, scopes, interval)
        if primary.quarantine_scope == 'exit':
            # Only this path has the current round and its conflict history.
            object.__setattr__(proposal, 'ipv4', primary)
            object.__setattr__(proposal, 'ipv6', secondary)
            object.__setattr__(proposal, '_needs_match', needs_match)
        object.__setattr__(proposal, 'openings', openings)
        object.__setattr__(proposal, 'recoveries', recovered)
        return proposal
