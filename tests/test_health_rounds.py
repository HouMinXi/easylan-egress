"""Family decisions for completed probe rounds, without any service access."""

from pathlib import Path
import runpy
import unittest


ROOT = Path(__file__).resolve().parents[1]
health_worker = runpy.run_path(str(ROOT / 'router/lib/health_rounds.py'))
FamilyHealth = health_worker['FamilyHealth']


def snapshot(health='INITIALIZING', loss=0, good=0, scope='none'):
    return dict(health=health, loss_streak=loss, good_streak=good, quarantine_scope=scope)


def follow(state, events):
    results = {'G': 'ok', 'P': 'ok', 'F': 'valid_fail', 'I': 'inconclusive',
               'L': 'inconclusive', 'U': 'inconclusive'}
    for event in events:
        local = {'L': False, 'U': 'unknown'}.get(event, True)
        state = state.advance(results[event], local_ok=local, protected=event != 'P')
    return state


class Rounds(unittest.TestCase):
    def setUp(self):
        self.cold = FamilyHealth('zoro', 'ipv4', 4)

    def test_cold_and_unpublished_success(self):
        first = self.cold.advance('ok', local_ok=True, protected=True)
        self.assertEqual(self.cold.record(), snapshot())
        self.assertEqual(first.record(), snapshot(good=1))
        candidate = first.advance('ok', local_ok=True, protected=True)
        self.assertEqual(candidate.record(), snapshot('HEALTHY'))
        self.assertEqual(first.record(), snapshot(good=1), 'uncommitted_health_leaked')
        rejected = first.advance('ok', local_ok=True, protected=False)
        self.assertEqual(rejected.record(), snapshot(), 'cold_protection')
        self.assertEqual(rejected.advance('ok', local_ok=True, protected=True).record(),
                         snapshot(good=1))

    def test_healthy_remains_idle(self):
        healthy = follow(self.cold, 'GG')
        self.assertEqual(follow(healthy, 'G').record(), snapshot('HEALTHY'), 'steady_idle')
        self.assertEqual(follow(healthy, 'GGG'), healthy)

    def test_confirmation_boundary(self):
        for count in range(3, 7):
            with self.subTest(count=count):
                state = FamilyHealth('dmit', 'ipv4', count)
                for loss in range(1, count):
                    state = follow(state, 'F')
                    self.assertEqual(state.record(), snapshot('SUSPECT', loss), 'before_threshold')
                lost = follow(state, 'F')
                self.assertEqual(lost.record(), snapshot('CONFIRMED_LOSS', count), 'threshold')
                self.assertEqual(follow(lost, 'FF').record(), lost.record(), 'confirmed_count')
                self.assertEqual(state.record(), snapshot('SUSPECT', count - 1))

    def test_cold_failure_is_not_proof(self):
        self.assertEqual(follow(self.cold, 'FG').record(), snapshot(good=1), 'cold_suspect')
        self.assertEqual(follow(self.cold, 'GFFG').record(), snapshot(good=1))
        self.assertEqual(follow(self.cold, 'FGG').record(), snapshot('HEALTHY'))

    def test_proof_lifetime(self):
        healthy = follow(self.cold, 'GG')
        for count in (1, 2, 3):
            suspect = follow(healthy, 'F' * count)
            self.assertEqual(suspect.record(), snapshot('SUSPECT', count))
            self.assertEqual(follow(suspect, 'G').record(), snapshot('HEALTHY'), 'steady_suspect')
            # A family record on disk does not carry the origin of a suspicion run.
            unknown = FamilyHealth('zoro', 'ipv4', 4, **suspect.record())
            self.assertEqual(follow(unknown, 'G').record(), snapshot(good=1), 'unknown_origin')
            self.assertEqual(follow(self.cold, 'G').record(), snapshot(good=1))

    def test_interrupted_proof(self):
        for gap in 'ILU':
            with self.subTest(gap=gap):
                prior = follow(self.cold, 'GGF')
                interrupted = follow(prior, gap)
                self.assertEqual(interrupted.record(), snapshot(), 'reset_suspicion')
                self.assertIs(interrupted.router_local_fault, gap != 'I')
                suspect = follow(interrupted, 'F')
                self.assertEqual(suspect.record(), snapshot('SUSPECT', 1))
                self.assertIs(suspect.router_local_fault, False)
                self.assertEqual(follow(suspect, 'G').record(), snapshot(good=1), 'stale_proof')
                self.assertEqual(follow(self.cold, 'F' + gap).record(), snapshot())
                self.assertEqual(follow(self.cold, 'G' + gap + 'G').record(), snapshot(good=1))

    def test_ready_on_first_success(self):
        for name in ('zoro', 'dmit'):
            cold = FamilyHealth(name, 'ipv4', 3)
            closed = cold.advance('identity_mismatch', local_ok=True)
            lost = follow(cold, 'FFFI')
            for state, health, scope in ((cold, 'INITIALIZING', 'none'),
                                         (lost, 'CONFIRMED_LOSS', 'none'),
                                         (closed, 'QUARANTINED', 'exit')):
                for protected in (True, False):
                    with self.subTest(exit=name, health=health, protected=protected):
                        self.assertEqual(state.record(), snapshot(health, scope=scope))
                        first = state.advance('ok', local_ok=True, protected=protected, service_ready=True)
                        self.assertEqual(first.record(), snapshot(health, good=1, scope=scope),
                                         'first_success_waits')
                        self.assertIsNone(first.opening_scope, 'no_open_while_held')
                        second = first.advance('ok', local_ok=True, protected=True, service_ready=True)
                        self.assertEqual(second.record(), snapshot('HEALTHY'))
                        self.assertIsNone(second.opening_scope)

    def test_secondary_loss_recovery(self):
        lost = follow(FamilyHealth('dmit', 'ipv6', 3), 'FFF')
        self.assertEqual(lost.record(), snapshot('CONFIRMED_LOSS', 3))
        self.assertIsNone(lost.opening_scope)
        for gap in ('', 'I'):
            with self.subTest(gap=gap):
                prior = follow(lost, gap)
                self.assertEqual(prior.record(), snapshot('CONFIRMED_LOSS', 0 if gap else 3))
                first = follow(prior, 'G')
                self.assertEqual(first.record(), snapshot('CONFIRMED_LOSS', good=1),
                                 'secondary_first_good')
                self.assertIsNone(first.opening_scope)
                denied = follow(first, 'P')
                self.assertEqual(denied.record(), snapshot('CONFIRMED_LOSS'))
                self.assertEqual(follow(denied, 'G').record(), first.record())
                self.assertEqual(follow(first, 'G').record(), snapshot('HEALTHY'))

    def test_long_suspicion(self):
        for threshold in (5, 6):
            healthy = follow(FamilyHealth('dmit', 'ipv4', threshold), 'GG')
            for count in range(4, threshold):
                with self.subTest(threshold=threshold, count=count):
                    suspect = follow(healthy, 'F' * count)
                    self.assertEqual(suspect.record(), snapshot('SUSPECT', count))
                    self.assertEqual(follow(suspect, 'G').record(), snapshot('HEALTHY'), 'long_proof')
                    for gap in 'ILU':
                        interrupted = follow(suspect, gap)
                        self.assertEqual(interrupted.record(), snapshot())
                        self.assertEqual(follow(interrupted, 'FG').record(), snapshot(good=1))

    def test_uncommitted_failure_and_recovery(self):
        prior = follow(self.cold, 'GGFFF')
        rejected = follow(prior, 'F')
        self.assertEqual(rejected.opening_scope, 'ipv4')
        self.assertEqual(prior.record(), snapshot('SUSPECT', 3), 'committed_suspicion')
        self.assertIsNone(prior.opening_scope)
        self.assertEqual(follow(prior, 'G').record(), snapshot('HEALTHY'))
        lost = follow(prior, 'F')
        self.assertEqual(lost.opening_scope, 'ipv4')
        once = follow(lost, 'G')
        self.assertEqual(follow(once, 'G').record(), snapshot('HEALTHY'))
        # Discard the proposal, then use the last committed observation again.
        self.assertEqual(once.record(), snapshot('CONFIRMED_LOSS', good=1))
        self.assertEqual(follow(once, 'F').record(), snapshot('CONFIRMED_LOSS'))
        self.assertEqual(follow(once, 'G').record(), snapshot('HEALTHY'))

    def test_local_gate_precedes_classification(self):
        for local in (False, 'unknown'):
            for result in ('ok', 'valid_fail', 'identity_mismatch', 'inconclusive'):
                with self.subTest(local=local, result=result):
                    for prefix, health in (('G', 'INITIALIZING'), ('GG', 'HEALTHY'),
                                           ('FFF', 'INITIALIZING'), ('FFFF', 'CONFIRMED_LOSS')):
                        state = follow(self.cold, prefix).advance(result, local_ok=local, protected=True)
                        self.assertEqual(state.record(), snapshot(health), 'local_precedence')
                        self.assertIs(state.router_local_fault, True, 'local_fault')
                        self.assertIs(follow(state, 'I').router_local_fault, False)
        self.assertEqual(follow(self.cold, 'GGI').record(), snapshot('HEALTHY'))

    def test_held_workloads(self):
        fixture = runpy.run_path(str(ROOT / 'tests/test_diversion.py'))
        client = fixture['CLIENT']
        for gap in 'ILUF':
            with self.subTest(gap=gap):
                model = fixture['committed']()
                self.assertEqual(model['diversion']['state'], 'ACTIVE')
                generation = model['diversion']['diversion_incident_generation']
                state = follow(FamilyHealth('dmit', 'ipv4', 4), 'GG')
                events = 'FFFFG' + gap + 'FGG'
                for index, event in enumerate(events, 1):
                    state = follow(state, event)
                    expected = 'SUSPECT' if index < 4 else 'CONFIRMED_LOSS'
                    if index == len(events):
                        expected = 'HEALTHY'
                    self.assertEqual(state.health, expected, 'held_health')
                    model['exit_state']['dmit'].update(ipv4=state.record(),
                                                       router_local_fault=state.router_local_fault)
                    model['diversion'] = fixture['transition'](model, True)
                    self.assertEqual(model['diversion']['state'], 'ACTIVE' if index < 4 else 'DIVERT_HOLD')
                    self.assertEqual(model['diversion']['diversion_incident_generation'], generation)
                    target = None if expected == 'CONFIRMED_LOSS' else 'dmit'
                    self.assertEqual(fixture['routes'](model), {(client, 8080): target,
                                                               (client, 8443): target}, 'held_routes')

    def test_loss_survives_failed_recovery(self):
        lost = follow(self.cold, 'FFFF')
        once = follow(lost, 'G')
        self.assertEqual(once.record(), snapshot('CONFIRMED_LOSS', good=1))
        self.assertEqual(follow(once, 'F').record(), snapshot('CONFIRMED_LOSS'), 'loss_downgraded')
        self.assertEqual(follow(once, 'FG').record(), once.record())
        self.assertEqual(follow(once, 'FGG').record(), snapshot('HEALTHY'))
        self.assertEqual(follow(once, 'G').record(), snapshot('HEALTHY'))
        self.assertEqual(once.record(), snapshot('CONFIRMED_LOSS', good=1))
        self.assertEqual(follow(once, 'P').record(), snapshot('CONFIRMED_LOSS'), 'loss_protection')
        self.assertEqual(follow(once, 'PG').record(), once.record())


class Identity(unittest.TestCase):
    mismatch_cases = (
        ('dmit', 'ipv6', 'family', 'family:ipv6'),
        ('dmit', 'ipv4', 'exit', 'exit'),
        ('zoro', 'ipv4', 'exit', 'ipv4'),
    )

    def test_mismatch_scope_and_repeat(self):
        for name, family, scope, incident in self.mismatch_cases:
            with self.subTest(pair=(name, family)):
                cold = FamilyHealth(name, family, 3)
                for prefix in ('', 'G', 'GG', 'GGF', 'FFF'):
                    prior = follow(cold, prefix)
                    quarantined = prior.advance('identity_mismatch', local_ok=True)
                    self.assertEqual(quarantined.record(), snapshot('QUARANTINED', scope=scope),
                                     'identity_scope')
                    self.assertEqual(quarantined.opening_scope, incident, 'identity_incident')
                    repeated = follow(quarantined, 'G').advance('identity_mismatch', local_ok=True)
                    self.assertEqual(repeated.record(), quarantined.record())
                    self.assertIsNone(repeated.opening_scope, 'duplicate_identity')

    def test_quarantine_cannot_be_downgraded(self):
        for scope in ('exit', 'family'):
            closed = FamilyHealth('dmit', 'ipv6', 3, health='QUARANTINED', quarantine_scope=scope)
            for gap in 'FILUP':
                with self.subTest(gap=gap, scope=scope):
                    interrupted = follow(closed, 'G' + gap)
                    self.assertEqual(interrupted.record(), closed.record(), 'quarantine_retained')
                    self.assertIsNone(interrupted.opening_scope)
                    self.assertEqual(follow(interrupted, 'FG').record(),
                                     snapshot('QUARANTINED', good=1, scope=scope))
        repeated = FamilyHealth('dmit', 'ipv6', 3, health='QUARANTINED', quarantine_scope='exit')
        mismatch = repeated.advance('identity_mismatch', local_ok=True)
        self.assertEqual(mismatch.record(), repeated.record(), 'no_scope_shrink')
        self.assertIsNone(mismatch.opening_scope)

    def test_service_and_protection_are_separate(self):
        primary = FamilyHealth('dmit', 'ipv4', 3)
        closed = primary.advance('identity_mismatch', local_ok=True)
        once = follow(closed, 'G')
        for protected, ready in ((False, True), (True, False), (True, None), (1, True), (True, 1)):
            with self.subTest(protected=protected, ready=ready):
                failed = once.advance('ok', local_ok=True, protected=protected, service_ready=ready)
                self.assertEqual(failed.record(), closed.record(), 'service_gate')
                self.assertEqual(follow(failed, 'G').record(), once.record())
        self.assertEqual(follow(once, 'G').record(), closed.record(), 'missing_service')
        proposed = once.advance('ok', local_ok=True, protected=True, service_ready=True)
        self.assertEqual(proposed.record(), snapshot('HEALTHY'), 'verified_recovery')
        self.assertEqual(once.record(), snapshot('QUARANTINED', good=1, scope='exit'))
        self.assertIsNone(proposed.opening_scope)

    def test_mismatch_never_diverts(self):
        fixture = runpy.run_path(str(ROOT / 'tests/test_diversion.py'))
        client = fixture['CLIENT']
        model = fixture['committed'](zoro='HEALTHY')
        prior = follow(FamilyHealth('zoro', 'ipv4', 4), 'GG')
        for result in ('identity_mismatch', 'valid_fail'):
            for _ in range(5):
                prior = prior.advance(result, local_ok=True)
                model['exit_state']['zoro']['ipv4'] = prior.record()
                model['diversion'] = fixture['transition'](model, True)
                self.assertEqual(model['diversion']['state'], 'NONE', 'identity_diversion')
                self.assertEqual(fixture['routes'](model), {(client, 8080): None, (client, 8443): 'dmit'})

    def test_mismatch_after_local_fault(self):
        for name, family, scope, incident in self.mismatch_cases:
            healthy = follow(FamilyHealth(name, family, 4), 'GG')
            for gap in 'LU':
                with self.subTest(pair=(name, family), gap=gap):
                    fault = follow(healthy, gap)
                    self.assertIs(fault.router_local_fault, True)
                    closed = fault.advance('identity_mismatch', local_ok=True)
                    self.assertEqual(closed.record(), snapshot('QUARANTINED', scope=scope))
                    self.assertIs(closed.router_local_fault, False, 'clear_local_on_mismatch')
                    self.assertEqual(closed.opening_scope, incident, 'first_mismatch_opens')
                    repeated = follow(closed, gap).advance('identity_mismatch', local_ok=True)
                    self.assertIs(repeated.router_local_fault, False)
                    self.assertEqual(repeated.record(), closed.record())
                    self.assertIsNone(repeated.opening_scope)

    def test_recovery_opens_no_incident(self):
        secondary = FamilyHealth('dmit', 'ipv6', 4)
        inherited = FamilyHealth('dmit', 'ipv6', 4, health='QUARANTINED', quarantine_scope='exit')
        isolated = secondary.advance('identity_mismatch', local_ok=True)
        self.assertEqual(isolated.opening_scope, 'family:ipv6')
        for state, scope in ((isolated, 'family'), (inherited, 'exit')):
            with self.subTest(scope=scope):
                first = state.advance('ok', local_ok=True, protected=True, service_ready=True)
                self.assertEqual(first.record(), snapshot('QUARANTINED', good=1, scope=scope))
                self.assertIsNone(first.opening_scope)
                recovered = first.advance('ok', local_ok=True, protected=True, service_ready=True)
                self.assertEqual(recovered.record(), snapshot('HEALTHY'))
                self.assertIsNone(recovered.opening_scope, 'no_open_on_recovery')

    def test_family_only_recovery(self):
        primary = follow(FamilyHealth('dmit', 'ipv4', 4), 'GG')
        secondary = FamilyHealth('dmit', 'ipv6', 4)
        isolated = secondary.advance('identity_mismatch', local_ok=True)
        self.assertEqual(follow(isolated, 'GPG').record(),
                         snapshot('QUARANTINED', good=1, scope='family'))
        self.assertEqual(follow(isolated, 'GG').record(), snapshot('HEALTHY'), 'family_recovery')
        self.assertEqual(primary.record(), snapshot('HEALTHY'))
        inherited = FamilyHealth('dmit', 'ipv6', 4, health='QUARANTINED', quarantine_scope='exit')
        self.assertEqual(follow(inherited, 'GG').record(), inherited.record(), 'inherited_scope')
        self.assertEqual(follow(inherited, 'G').advance(
            'ok', local_ok=True, protected=True, service_ready=True).record(), snapshot('HEALTHY'))

    def test_incident_edge_only(self):
        for name, family, scope in [('zoro', 'ipv4', 'ipv4'), ('dmit', 'ipv4', 'ipv4'),
                                    ('dmit', 'ipv6', None)]:
            with self.subTest(pair=(name, family)):
                prior = follow(FamilyHealth(name, family, 3), 'FF')
                self.assertIsNone(prior.opening_scope)
                outage = follow(prior, 'F')
                self.assertEqual(outage.opening_scope, scope, 'loss_edge')
                for seq in ('F', 'G', 'GG', 'I', 'L', 'U', 'GFG', 'GGFF'):
                    self.assertIsNone(follow(outage, seq).opening_scope, 'repeated_loss')
                self.assertEqual(follow(outage, 'GGFFF').opening_scope, scope)


class CoordinatedRounds(unittest.TestCase):
    def setUp(self):
        self.v4, self.v6 = (FamilyHealth('dmit', family, 4, health='HEALTHY')
                            for family in ('ipv4', 'ipv6'))
        self.initial = health_worker['DmitHealth'](self.v4, self.v6, frozenset())

    def step(self, state, v4='ok', v6='ok', **options):
        evidence = dict(local_ok=True, protected=True, service_ready=True,
                        alias='match', at_publish='match')
        return state.advance(state.interval + 1, v4, v6, **{**evidence, **options})

    def test_primary_first(self):
        closed = self.step(self.initial, 'identity_mismatch', 'identity_mismatch')
        self.assertEqual(closed.openings, ('exit',), 'primary_before_secondary')
        self.assertEqual(closed.ipv6.record(), snapshot('QUARANTINED', scope='exit'))
        for missing in ('valid_fail', 'inconclusive'):
            with self.subTest(primary=missing):
                held = self.step(self.step(closed, missing), missing)
                self.assertEqual(held.ipv6.record(), snapshot('QUARANTINED', scope='exit'),
                                 'never_clear_secondary_first')
                first = self.step(held, 'ok', 'inconclusive')
                self.assertEqual(first.ipv4.record(), snapshot('QUARANTINED', good=1, scope='exit'))
                partial = self.step(first)
                self.assertEqual(partial.ipv4.record(), snapshot('HEALTHY'), 'primary_release')
                self.assertEqual(partial.ipv6.record(), snapshot('QUARANTINED', good=1, scope='family'),
                                 'residual_progress')
                self.assertEqual(partial.recoveries, ('exit',))
                self.assertEqual(partial.openings, ())
                full = self.step(partial, service_ready=False)
                self.assertEqual(full.ipv6.record(), snapshot('HEALTHY'))
                self.assertEqual(full.recoveries, (), 'no_invented_incident')

    def assert_held(self, state, good=0):
        expected = snapshot('QUARANTINED', good=good, scope='exit')
        self.assertEqual(state.ipv4.record(), expected, 'primary_hold')
        self.assertEqual(state.ipv6.record(), expected, 'secondary_hold')
        self.assertEqual(state.recoveries, ())

    def test_independent_conflict_dominates_local_fault(self):
        for local in (False, 'unknown'):
            ignored = self.step(self.initial, 'identity_mismatch', 'identity_mismatch', local_ok=local)
            self.assertEqual(ignored.openings, ())
            self.assertEqual(ignored.ipv4.health, 'HEALTHY')
            for source in ('alias', 'at_publish'):
                with self.subTest(local=local, source=source):
                    options = {source: 'identity_mismatch', 'local_ok': local}
                    closed = self.step(self.initial, **options)
                    self.assertEqual(closed.openings, ('exit',), 'independent_conflict')
                    self.assert_held(closed)
                    self.assertTrue(closed.ipv4.router_local_fault)
                    self.assertTrue(closed.ipv6.router_local_fault)
                    repeated = self.step(closed, **options)
                    self.assertEqual(repeated.openings, (), 'repeat_exit')
                    self.assert_held(repeated)
                    self.assert_held(self.step(repeated, alias='unavailable'))

    def test_fresh_clearance_and_late_conflict(self):
        closed = self.step(self.initial, alias='identity_mismatch')
        self.assert_held(closed)
        first = self.step(closed)
        self.assert_held(first, good=1)
        for changed in (dict(at_publish='identity_mismatch'), dict(alias='identity_mismatch'),
                        dict(alias='unavailable'), dict(at_publish='unavailable'),
                        dict(protected=False), dict(service_ready=False),
                        dict(protected=1), dict(service_ready=1), dict(local_ok='unknown')):
            with self.subTest(changed=changed):
                blocked = self.step(first, **changed)
                self.assert_held(blocked)
                self.assertEqual(blocked.openings, ())
                self.assert_held(self.step(blocked), good=1)
        self.assertEqual(self.step(first).recoveries, ('exit',))
        self.assert_held(first, good=1)

    def test_listener_clearance_is_transient(self):
        matched = self.step(self.initial)
        self.assertTrue(matched.alias_matched)
        self.assertFalse(matched.restart().alias_matched)
        with self.assertRaises(TypeError):
            type(matched)(self.v4, self.v6, frozenset(), alias_matched=True)
        rebuilt = type(matched)(matched.ipv4, matched.ipv6, matched.open_scopes, matched.interval)
        self.assertFalse(rebuilt.alias_matched, 'reconstruction granted clearance')
        for source in ('alias', 'at_publish'):
            absent = self.step(matched, **{source: 'unavailable'})
            self.assertFalse(absent.alias_matched, source)
            self.assertEqual(absent.ipv4.record(), matched.ipv4.record())
            self.assertEqual(absent.ipv6.record(), matched.ipv6.record())
            self.assertTrue(self.step(absent).alias_matched)
            conflict = self.step(matched, **{source: 'identity_mismatch'})
            self.assertFalse(conflict.alias_matched)
            first = self.step(conflict)
            self.assertFalse(first.alias_matched, 'still under exit quarantine')
            self.assertTrue(self.step(first).alias_matched)
        self.assertTrue(self.step(matched, v6='identity_mismatch').alias_matched)

    def test_missing_alias_is_not_primary_loss(self):
        absent = dict(alias='unavailable', at_publish='unavailable')
        up = self.step(self.initial, **absent)
        self.assertEqual(up.ipv4.health, 'HEALTHY')
        self.assertEqual(up.openings, ())
        closed = self.step(up, 'identity_mismatch', **absent)
        self.assert_held(closed)
        first = self.step(closed, **absent)
        self.assert_held(first, good=1)
        self.assertEqual(self.step(first, **absent).recoveries, ('exit',), 'native_recovery')
        conflict = self.step(first, at_publish='identity_mismatch')
        self.assert_held(conflict)
        self.assert_held(self.step(conflict, **absent))
        self.assert_held(self.step(self.step(conflict, 'identity_mismatch'), **absent))

    def test_residual_first_incident_and_repeat(self):
        closed = self.step(self.initial, 'identity_mismatch')
        first = self.step(closed)
        for result in ('identity_mismatch', 'valid_fail', 'inconclusive'):
            with self.subTest(secondary=result):
                partial = self.step(first, 'ok', result)
                self.assertEqual(partial.ipv4.record(), snapshot('HEALTHY'), 'secondary_no_veto')
                self.assertEqual(partial.ipv6.record(), snapshot('QUARANTINED', scope='family'))
                self.assertEqual(partial.openings, (), 'no_secondary_at_release')
                self.assertEqual(partial.recoveries, ('exit',))
                masked = self.step(partial, 'ok', 'identity_mismatch', local_ok=False)
                self.assertEqual(masked.openings, ())
                actual = self.step(masked, 'ok', 'identity_mismatch')
                self.assertEqual(actual.openings, ('family:ipv6',), 'first_residual_mismatch')
                repeated = self.step(actual, 'ok', 'identity_mismatch')
                self.assertEqual(repeated.openings, (), 'no_repeat_secondary')
                self.assertEqual(repeated.open_scopes, {'family:ipv6'})
                started = self.step(repeated)
                failed = self.step(started, protected=False)
                self.assertEqual(failed.ipv6.good_streak, 0)
                self.assertEqual(failed.recoveries, ())
                restored = self.step(self.step(failed))
                self.assertEqual(restored.recoveries, ('family:ipv6',))
                self.assertEqual(self.step(restored).recoveries, ())

    def test_family_event_survives_escalation(self):
        family = self.step(self.initial, 'ok', 'identity_mismatch')
        self.assertEqual(family.openings, ('family:ipv6',))
        closed = self.step(family, 'identity_mismatch')
        self.assertEqual(closed.openings, ('exit',))
        self.assertEqual(closed.open_scopes, {'exit', 'family:ipv6'}, 'carry_family')
        first = self.step(closed)
        both = self.step(first)
        self.assertEqual(both.recoveries, ('exit', 'family:ipv6'), 'ordered_recovery')
        # Discard this proposal. Only the previous commit can supply incident state.
        self.assertEqual(first.open_scopes, {'exit', 'family:ipv6'})
        self.assertEqual(first.recoveries, ())
        partial = self.step(first, 'ok', 'inconclusive')
        self.assertEqual(partial.recoveries, ('exit',))
        self.assertEqual(partial.open_scopes, {'family:ipv6'}, 'family_still_open')
        self.assertEqual(self.step(partial, 'ok', 'identity_mismatch').openings, ())
        self.assertEqual(self.step(self.step(partial)).recoveries, ('family:ipv6',))

    def test_concurrent_outage_and_secondary_fault(self):
        state = self.initial
        for _ in range(3):
            state = self.step(state, 'valid_fail')
        both = self.step(state, 'valid_fail', 'identity_mismatch')
        self.assertEqual(both.openings, ('ipv4', 'family:ipv6'), 'primary_order')
        self.assertEqual((both.ipv4.opening_scope, both.ipv6.opening_scope), (None, None),
                         'single_event_source')
        escalated = self.step(both, 'identity_mismatch')
        self.assertEqual(escalated.open_scopes, {'ipv4', 'exit', 'family:ipv6'})
        restored = self.step(self.step(escalated, 'ok', 'inconclusive'))
        self.assertEqual(restored.recoveries, ('ipv4', 'exit'))
        self.assertEqual(restored.open_scopes, {'family:ipv6'})
        self.assertEqual(self.step(restored, 'valid_fail').openings, ())
        again = self.step(restored, 'identity_mismatch')
        self.assertEqual(again.openings, ('exit',), 'next_incident')

    def test_missed_interval_and_replay(self):
        closed = self.step(self.initial, 'identity_mismatch')
        first = self.step(closed)
        evidence = dict(local_ok=True, protected=True, service_ready=True,
                        alias='match', at_publish='match')
        for seq in (1, 2):
            with self.subTest(interval=seq):
                self.assertIsNone(first.advance(seq, 'ok', 'ok', **evidence), 'ignore_replay')
        discarded = self.step(first)
        self.assertEqual(discarded.recoveries, ('exit',))
        after_gap = first.advance(4, 'ok', 'ok', **evidence)
        self.assert_held(after_gap, good=1)
        self.assertEqual(after_gap.open_scopes, {'exit'})
        self.assertEqual(self.step(after_gap).recoveries, ('exit',))
        missing = first.advance(3, **evidence)
        self.assert_held(missing)
        self.assertEqual(first.advance(3, 'ok', **evidence).ipv6.quarantine_scope, 'family')
        delayed = closed.advance(5, 'ok', 'ok', **evidence)
        self.assert_held(delayed, good=1)

    def test_ordinary_suspicion_and_gap(self):
        suspect = self.step(self.initial, 'valid_fail', 'identity_mismatch')
        restored = self.step(suspect)
        self.assertEqual(restored.ipv4.health, 'HEALTHY', 'preserve_suspicion_origin')
        stale = suspect.advance(3, 'ok', 'ok', local_ok=True, protected=True,
                                alias='match', at_publish='match')
        self.assertEqual(stale.ipv4.record(), snapshot(good=1), 'gap_discards_origin')
        self.assertEqual(stale.ipv6.good_streak, 1)
        self.assertEqual(stale.recoveries, ())

    def test_untrusted_evidence(self):
        for field in ('alias', 'at_publish'):
            for value in (True, False, None, 1, '', 'ok', {}, []):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.step(self.initial, **{field: value})
        for value in (True, False, None, 0, -1, '1', 1.0, 2**53):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.initial.advance(value, local_ok=True, alias='match', at_publish='match')
        for values in (('ok', 'invalid'), (None, 'ok')):
            with self.assertRaises(ValueError):
                self.step(self.initial, *values)

    def test_inconsistent_pair(self):
        pair = health_worker['DmitHealth']
        q4, q6 = (FamilyHealth('dmit', name, 4, 'QUARANTINED', quarantine_scope='exit')
                  for name in ('ipv4', 'ipv6'))
        ahead = q6.advance('ok', local_ok=True)
        for index, (primary, secondary, scopes) in enumerate((
                (None, self.v6, frozenset()), (self.v6, self.v4, frozenset()),
                (FamilyHealth('zoro', 'ipv4', 4), self.v6, frozenset()),
                (FamilyHealth('dmit', 'ipv4', 5), self.v6, frozenset()),
                (self.v4, FamilyHealth('dmit', 'ipv6', 4, router_local_fault=True), frozenset()),
                (q4, self.v6, frozenset({'exit'})), (self.v4, q6, frozenset({'exit'})),
                (q4, ahead, frozenset({'exit'})), (q4, q6, frozenset()),
                (self.v4, self.v6, frozenset({'exit'})), (self.v4, self.v6, set()),
                (self.v4, self.v6, frozenset({'ipv6'})), (self.v4, self.v6, frozenset({'ipv4'})),
                (self.v4, self.v6, frozenset({'family:ipv6'})),
                (follow(self.v4, 'FFFF'), self.v6, frozenset()))):
            with self.subTest(index=index), self.assertRaises(ValueError, msg='invalid_pair'):
                pair(primary, secondary, scopes)
        for seq in (True, None, -1, 2**53, 0.5):
            with self.subTest(seq=seq), self.assertRaises(ValueError):
                pair(self.v4, self.v6, frozenset(), seq)

    def test_unknown_origin_requires_two_new_matches(self):
        closed = self.step(self.initial, 'identity_mismatch')
        unknown = health_worker['DmitHealth'](closed.ipv4, closed.ipv6, closed.open_scopes)
        self.assert_held(self.step(unknown, alias='unavailable', at_publish='unavailable'))
        partial = self.step(self.step(unknown), at_publish='unavailable')
        self.assert_held(partial)
        self.assert_held(self.step(partial), good=1)
        self.assertEqual(self.step(self.step(partial)).recoveries, ('exit',))

    def test_reconstruction_discards_unverified_progress(self):
        held = self.step(self.initial, 'identity_mismatch')
        first = self.step(held)
        pair = health_worker['DmitHealth']
        reconstructed = pair(first.ipv4, first.ipv6, first.open_scopes)
        self.assert_held(reconstructed)
        copied = pair(first.ipv4, first.ipv6, first.open_scopes, first.interval)
        self.assert_held(self.step(copied), good=1)
        self.assert_held(self.step(reconstructed), good=1)
        self.assert_held(self.step(reconstructed, alias='unavailable'))
        self.assertEqual(self.step(self.step(reconstructed)).recoveries, ('exit',))

    def test_restart_preserves_quarantine_not_progress(self):
        held = self.step(self.initial, 'identity_mismatch')
        first = self.step(held)
        cold = first.restart()
        self.assertEqual(cold.interval, 0)
        self.assert_held(cold)
        self.assertEqual(cold.open_scopes, {'exit'})
        self.assert_held(self.step(cold, alias='unavailable'))
        self.assert_held(self.step(cold), good=1)
        self.assertEqual(self.step(self.step(cold)).recoveries, ('exit',))
        partial = self.step(self.step(held, 'ok', 'valid_fail'))
        reboot = partial.restart()
        self.assertEqual(reboot.ipv4.record(), snapshot(), 'no_restart_health')
        self.assertEqual(reboot.ipv6.record(), snapshot('QUARANTINED', scope='family'),
                         'keep_residual')
        self.assertEqual(reboot.open_scopes, frozenset())
        self.assertEqual(reboot.recoveries, ())
        local = self.step(first, local_ok=False).restart()
        self.assertTrue(local.ipv4.router_local_fault, 'keep_local')
        self.assertTrue(local.ipv6.router_local_fault)
        self.assert_held(local)

    def test_outage_incident_across_restart(self):
        state = self.initial
        for _ in range(4):
            state = self.step(state, 'valid_fail')
        self.assertEqual(state.openings, ('ipv4',))
        cold = state.restart()
        self.assertEqual(cold.ipv4.record(), snapshot())
        self.assertEqual(cold.open_scopes, {'ipv4'}, 'keep_outage')
        self.assertEqual(cold.openings, ())
        for _ in range(4):
            cold = self.step(cold, 'valid_fail')
            self.assertEqual(cold.openings, (), 'no_repeated_loss')
        self.assertEqual(self.step(self.step(cold)).recoveries, ('ipv4',))


class Boundary(unittest.TestCase):
    def test_family_and_profile(self):
        for pair in (('zoro', 'ipv6'), ('home', 'ipv4'), ('dmit', 'IPv6'), ('', None), ([], 'ipv4')):
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                FamilyHealth(*pair, 3)
        for count in (False, True, None, 2, 7, 3.0, '4', [], 10**20):
            with self.subTest(count=count), self.assertRaises(ValueError):
                FamilyHealth('dmit', 'ipv6', count)

    def test_primary_requires_exit_scope(self):
        for name in ('zoro', 'dmit'):
            with self.subTest(exit=name):
                primary = FamilyHealth(name, 'ipv4', 3, health='QUARANTINED', quarantine_scope='exit')
                self.assertEqual(primary.record(), snapshot('QUARANTINED', scope='exit'))
                with self.assertRaises(ValueError, msg='primary_scope'):
                    FamilyHealth(name, 'ipv4', 3, health='QUARANTINED', quarantine_scope='family')
        secondary = FamilyHealth('dmit', 'ipv6', 3, health='QUARANTINED', quarantine_scope='family')
        self.assertEqual(secondary.record(), snapshot('QUARANTINED', scope='family'))

    def test_invalid_state_cannot_promote(self):
        for record in (snapshot('USABLE'), snapshot('HEALTHY', 1), snapshot('HEALTHY', good=1),
                       snapshot('SUSPECT'), snapshot('SUSPECT', 3), snapshot('SUSPECT', 1, 1),
                       snapshot('QUARANTINED'), snapshot('QUARANTINED', scope='family'),
                       snapshot('QUARANTINED', 1, scope='exit'), snapshot('CONFIRMED_LOSS', 2),
                       snapshot('CONFIRMED_LOSS', 3, 1), snapshot('CONFIRMED_LOSS', scope='exit'),
                       snapshot(scope='other'), snapshot(loss=1), snapshot(good=2),
                       snapshot(good=-1), snapshot(good=True), snapshot(loss=0.0),
                       snapshot(health=[]), snapshot(scope={}), snapshot(good=None)):
            with self.subTest(record=record), self.assertRaises(ValueError):
                FamilyHealth('zoro', 'ipv4', 3, **record)
        with self.assertRaises(ValueError):
            FamilyHealth('dmit', 'ipv6', 3, router_local_fault=1)

        for counters in (snapshot(good=1), snapshot('SUSPECT', 1)):
            with self.assertRaises(ValueError):
                FamilyHealth('dmit', 'ipv6', 4, router_local_fault=True, **counters)

    def test_transient_fields_are_not_inputs(self):
        cold = FamilyHealth('dmit', 'ipv4', 4)
        with self.assertRaises(TypeError):
            FamilyHealth('dmit', 'ipv4', 4, **snapshot('SUSPECT', 1), _proven=True)
        with self.assertRaises(TypeError):
            FamilyHealth('dmit', 'ipv4', 4, opening_scope='ipv4')
        state = follow(cold, 'GGF')
        with self.assertRaises(AttributeError):
            state.health = 'HEALTHY'
        state.record()['health'] = 'HEALTHY'
        self.assertEqual(state.record(), snapshot('SUSPECT', 1))

    def test_unknown_is_not_malformed(self):
        prior = follow(FamilyHealth('dmit', 'ipv6', 4), 'G')
        for value in (0, 1, 'true', 'Unknown', None, {}, [], float('nan')):
            with self.subTest(local=value), self.assertRaises(ValueError):
                prior.advance('ok', local_ok=value, protected=True)
        for result in ('unknown', 'OK', 'timeout', None, {}, [], 0, False):
            for local in (True, False, 'unknown'):
                with self.subTest(outcome=result, local=local), self.assertRaises(ValueError):
                    prior.advance(result, local_ok=local, protected=True)
        self.assertEqual(prior.record(), snapshot(good=1))

    def test_missing_protection_cannot_release(self):
        for start in ('', 'FFF'):
            once = follow(FamilyHealth('zoro', 'ipv4', 3), start + 'G')
            for value in (None, False, 1, 'yes', [True]):
                with self.subTest(value=value, state=once.health):
                    held = once.advance('ok', local_ok=True, protected=value)
                    self.assertEqual(held.record(), snapshot(once.health))


if __name__ == '__main__':
    unittest.main()
