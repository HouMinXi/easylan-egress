"""Decisions for non-account traffic, without a live router or policy file."""

from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest


ROOT = Path(__file__).resolve().parents[1]
worker = runpy.run_path(str(ROOT / 'router/lib/diversion.py'))
transition = worker['next_diversion_state']


def store(*, state='NONE', zoro='CONFIRMED_LOSS', dmit='HEALTHY', z_fault=False,
          d_fault=False, qualified=True, generation=0, reason='none', incident=5):
    return {
        'probe_profile': {'profile_qualified': qualified},
        'exit_state': {
            'zoro': {'ipv4': {'health': zoro}, 'incident_generation': incident,
                     'router_local_fault': z_fault},
            'dmit': {'ipv4': {'health': dmit}, 'router_local_fault': d_fault},
        },
        'diversion': {'state': state, 'diversion_incident_generation': generation,
                      'reason': reason},
    }


class Diversion(unittest.TestCase):
    def test_unqualified_profile_must_not_divert(self):
        model = store(qualified=False)
        self.assertEqual(transition(model, False), model['diversion'],
                         'unqualified_profile_must_not_divert')

    def test_confirmed_loss_starts_current_incident(self):
        self.assertEqual(transition(store(), True), {
            'state': 'ACTIVE', 'diversion_incident_generation': 5,
            'reason': 'zoro_loss_auto_divert',
        })

    def test_entry_gate(self):
        for change in [dict(zoro='QUARANTINED'), dict(zoro='SUSPECT'),
                       dict(zoro='INITIALIZING'), dict(zoro='HEALTHY'),
                       dict(dmit='SUSPECT'), dict(dmit='CONFIRMED_LOSS'),
                       dict(dmit='INITIALIZING'), dict(dmit='QUARANTINED'),
                       dict(z_fault=True), dict(d_fault=True)]:
            with self.subTest(**change):
                model = store(**change)
                self.assertEqual(transition(model, True), model['diversion'], 'entry_gate')

    def test_second_loss_overrides_recovery(self):
        for health in ('CONFIRMED_LOSS', 'QUARANTINED'):
            model = store(state='ACTIVE', zoro='HEALTHY', dmit=health,
                          reason='zoro_loss_auto_divert', generation=2, incident=2)
            self.assertEqual(transition(model, True), {
                'state': 'DIVERT_HOLD', 'diversion_incident_generation': 2,
                'reason': 'dmit_loss_during_diversion',
            }, 'second_loss_during_recovery')

    def test_hold_across_reload_and_repeated_outage(self):
        model = store()
        model['pins'] = {'account': {'exit': 'zoro', 'pin_epoch': 8}}
        model['policy_epoch'] = 17
        for zoro, dmit, state, reason in [
            ('CONFIRMED_LOSS', 'HEALTHY', 'ACTIVE', 'zoro_loss_auto_divert'),
            ('QUARANTINED', 'HEALTHY', 'ACTIVE', 'zoro_loss_auto_divert'),
            ('CONFIRMED_LOSS', 'SUSPECT', 'ACTIVE', 'zoro_loss_auto_divert'),
            ('HEALTHY', 'HEALTHY', 'DIVERT_HOLD', 'zoro_recovered_hold'),
            ('HEALTHY', 'SUSPECT', 'DIVERT_HOLD', 'zoro_recovered_hold'),
            ('HEALTHY', 'CONFIRMED_LOSS', 'DIVERT_HOLD', 'dmit_loss_during_diversion'),
            ('HEALTHY', 'SUSPECT', 'DIVERT_HOLD', 'dmit_loss_during_diversion'),
            ('HEALTHY', 'HEALTHY', 'DIVERT_HOLD', 'dmit_recovered_still_held'),
            ('HEALTHY', 'HEALTHY', 'DIVERT_HOLD', 'dmit_recovered_still_held'),
        ]:
            model['exit_state']['zoro']['ipv4']['health'] = zoro
            model['exit_state']['dmit']['ipv4']['health'] = dmit
            before = deepcopy(model)
            result = transition(model, True)
            self.assertEqual(model, before)
            self.assertIsNot(result, model['diversion'])
            self.assertEqual(result, {'state': state, 'reason': reason,
                                      'diversion_incident_generation': 5}, 'hold_lifecycle')
            model['diversion'] = result
            model = json.loads(json.dumps(model))

    def test_generation_never_decreases(self):
        for state in ('ACTIVE', 'DIVERT_HOLD'):
            for incident in (1, 2, 5, 2**53 - 1):
                with self.subTest(state=state, incident=incident):
                    model = store(state=state, generation=2, incident=incident)
                    out = transition(model, True)
                    self.assertEqual(out['diversion_incident_generation'],
                                     max(2, incident), 'incident_order')

    def test_transition_rejects_invalid_evidence(self):
        for change in [dict(state='OPEN'), dict(zoro='unknown'), dict(dmit=None),
                       dict(z_fault=0), dict(d_fault=1), dict(qualified='true'),
                       dict(incident=0), dict(incident=True), dict(incident=2**53),
                       dict(generation=-1), dict(generation=1.0), dict(reason='Bad!')]:
            with self.subTest(**change), self.assertRaises(ValueError):
                model = store(**change)
                transition(model, model['probe_profile']['profile_qualified'])
        for external, recorded in [(True, False), (False, True), (1, True), (True, 1)]:
            with self.subTest(external=external, recorded=recorded), self.assertRaises(ValueError):
                transition(store(qualified=recorded), external)


CLIENT = '192.0.2.15'
W1 = '192.0.2.10'


def selector(port=8080, source=CLIENT):
    return {'family': 'ipv4', 'saddr': source, 'dport': port, 'skuid': 0}


def source_pin(address):
    return {'access': {'kind': 'source_selector', 'source_saddr': address}}


def committed(**kwargs):
    model = store(**kwargs)
    model.update(mode='dual', admission_state='OPEN', pins={}, enrollments=[{
        'enrollment_id': 'sync', 'selectors': [selector()], 'normal_exit': 'zoro',
        'issued_wall_unix': 60, 'ttl_seconds': 60, 'not_after_utc': '1970-01-01T00:02:00Z',
    }], normal_services=[{
        'service_id': 'backup', 'selectors': [selector(8443)], 'normal_exit': 'dmit',
    }])
    model['diversion'] = transition(model, model['probe_profile']['profile_qualified'])
    return model


def routes(model, **options):
    context = dict(w1_source=W1, now_wall_unix=90, wall_jump=False, protection_ok=True)
    return worker['workload_routes'](model, **{**context, **options})


class Workloads(unittest.TestCase):
    def test_exact_assignment(self):
        model = committed(zoro='HEALTHY')
        expected = {(CLIENT, 8080): 'zoro', (CLIENT, 8443): 'dmit'}
        self.assertEqual(routes(model), expected)
        model['exit_state']['zoro']['ipv4']['health'] = 'CONFIRMED_LOSS'
        self.assertIsNone(routes(model)[CLIENT, 8080], 'no_speculative_diversion')
        model['diversion'] = transition(model, True)
        self.assertEqual(model['diversion']['state'], 'ACTIVE')
        expected[CLIENT, 8080] = 'dmit'
        self.assertEqual(routes(model), expected)
        self.assertNotIn((CLIENT, 443), routes(model))
        self.assertNotIn((W1, 8080), routes(model))
        model['enrollments'].clear()
        self.assertEqual(routes(model), {(CLIENT, 8443): 'dmit'}, 'revocation')

    def test_only_original_or_held_target(self):
        for state in ('ACTIVE', 'DIVERT_HOLD'):
            for health in ('HEALTHY', 'SUSPECT', 'INITIALIZING', 'CONFIRMED_LOSS', 'QUARANTINED'):
                for fault in (False, True):
                    with self.subTest(state=state, health=health, fault=fault):
                        model = committed(state=state, generation=5, dmit=health,
                                          zoro='HEALTHY', d_fault=fault)
                        target = 'dmit' if not fault and health in ('HEALTHY', 'SUSPECT') else None
                        self.assertEqual(routes(model), {(CLIENT, 8080): target, (CLIENT, 8443): target},
                                         'no_automatic_return')

    def test_membership_window(self):
        model = committed()
        for second, active in [(59, False), (60, True), (119, True), (120, False), (121, False)]:
            with self.subTest(second=second):
                self.assertEqual((CLIENT, 8080) in routes(model, now_wall_unix=second),
                                 active, 'wall_boundary')
        for patch in [dict(ttl_seconds=0), dict(ttl_seconds=True), dict(ttl_seconds=59),
                      dict(ttl_seconds=3601, not_after_utc='1970-01-01T01:01:01Z'),
                      dict(issued_wall_unix=0), dict(not_after_utc='1970-01-01T0:02:00Z'),
                      dict(normal_exit='dmit'), dict(extra=True)]:
            with self.subTest(**patch), self.assertRaises(ValueError):
                bad = deepcopy(model)
                bad['enrollments'][0].update(patch)
                routes(bad)

    def test_incomplete_projection(self):
        model = committed()
        self.assertEqual(routes(model)[CLIENT, 8080], 'dmit')
        for path in [('diversion', 'reason'), ('diversion', 'diversion_incident_generation'),
                     ('exit_state', 'dmit', 'ipv4', 'health'), ('exit_state', 'zoro', 'router_local_fault'),
                     ('probe_profile', 'profile_qualified')]:
            bad = deepcopy(model)
            parent = bad
            for key in path[:-1]:
                parent = parent[key]
            del parent[path[-1]]
            for decide in (routes, transition):
                args = (bad, True) if decide is transition else (bad,)
                with self.subTest(path=path, decision=decide.__name__), self.assertRaises(ValueError):
                    decide(*args)

    def test_malformed_workload_objects(self):
        for group in ('enrollments', 'normal_services'):
            model = committed()
            del model[group][0]['selectors'][0]['dport']
            with self.subTest(group=group, field='dport'), self.assertRaises(ValueError):
                routes(model)
            for bad in (None, 1, [[]]):
                model = committed()
                model[group][0]['selectors'][0] = bad
                with self.subTest(group=group, selector=bad), self.assertRaises(ValueError):
                    routes(model)
                model[group][0] = bad
                with self.subTest(group=group, record=bad), self.assertRaises(ValueError):
                    routes(model)

    def test_missing_projection_objects(self):
        for patch in [dict(diversion=None), dict(probe_profile=[]), dict(exit_state={}),
                      dict(exit_state={'zoro': None}), dict(exit_state={'zoro': {'ipv4': []}})]:
            model = {**committed(), **patch}
            with self.subTest(patch=patch, decision='transition'), self.assertRaises(ValueError):
                transition(model, True)
            with self.subTest(patch=patch, decision='routes'), self.assertRaises(ValueError):
                routes(model)
        for field in ('mode', 'pins', 'normal_services', 'enrollments', 'admission_state'):
            model = committed()
            del model[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                routes(model)
        for pins in ([], {'a': None}, {'a': {}}, {'a': {'access': []}},
                     {'a': {'access': {'kind': 'source_selector'}}}):
            with self.subTest(pins=pins), self.assertRaises(ValueError):
                routes({**committed(), 'pins': pins})
        record = committed()['enrollments'][0]
        for field in ('issued_wall_unix', 'ttl_seconds', 'not_after_utc'):
            partial = record.copy()
            del partial[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                worker['enrollment_is_active'](partial, 90)

    def test_unsafe_snapshot_cannot_publish(self):
        model = committed()
        for options in [dict(wall_jump=True), dict(wall_jump=0), dict(protection_ok=False),
                        dict(protection_ok=1), dict(now_wall_unix=None), dict(w1_source='')]:
            with self.subTest(**options), self.assertRaises(ValueError):
                routes(model, **options)
        for patch in [dict(admission_state='COLD_CLOSED'), dict(mode='migrating'),
                      dict(probe_profile={'profile_qualified': False}),
                      dict(diversion={'state': 'ACTIVE', 'diversion_incident_generation': 0,
                                      'reason': 'none'})]:
            with self.subTest(**patch), self.assertRaises(ValueError):
                routes({**model, **patch})

    def test_conflicts_precede_expiry(self):
        model = committed()
        nodes = [model['enrollments'][0], model['normal_services'][0]]
        for record in nodes:
            for duplicate in nodes:
                with self.subTest(record=record, duplicate=duplicate):
                    copy = deepcopy(model)
                    kind = 'enrollments' if 'enrollment_id' in record else 'normal_services'
                    copy[kind][0]['selectors'].append(duplicate['selectors'][0])
                    with self.assertRaisesRegex(ValueError, 'selector_conflict'):
                        routes(copy, now_wall_unix=120)
        for address in (W1, CLIENT):
            pin = source_pin(address)
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, 'selector_conflict'):
                routes({**model, 'pins': {'pin': pin}})

    def test_unique_pinned_sources(self):
        model = committed(zoro='HEALTHY')
        model['pins'] = {'a': source_pin('192.0.2.18'), 'b': source_pin('192.0.2.19')}
        self.assertEqual(routes(model), {(CLIENT, 8080): 'zoro', (CLIENT, 8443): 'dmit'})
        model['pins']['b'] = source_pin('192.0.2.18')
        with self.assertRaisesRegex(ValueError, '^selector_conflict$'):
            routes(model)

    def test_pin_conflicts_with_each_workload(self):
        for other, port, target in [('enrollments', 8443, 'dmit'), ('normal_services', 8080, 'zoro')]:
            with self.subTest(port=port):
                model = committed(zoro='HEALTHY')
                model[other] = []
                model['pins'] = {'pin': source_pin('192.0.2.19')}
                self.assertEqual(routes(model), {(CLIENT, port): target})
                model['pins']['pin'] = source_pin(CLIENT)
                with self.assertRaisesRegex(ValueError, '^selector_conflict$'):
                    routes(model)

    def test_pending_incident_without_diversion(self):
        model = committed(zoro='HEALTHY')
        self.assertEqual(model['diversion']['state'], 'NONE')
        self.assertEqual(model['diversion']['diversion_incident_generation'], 0)
        self.assertEqual(routes(model)[CLIENT, 8080], 'zoro')
        model['diversion']['diversion_incident_generation'] = 5
        with self.assertRaisesRegex(ValueError, '^inconsistent diversion generation$'):
            routes(model)

    def test_selectors_across_records(self):
        for group, field, port, target in [('enrollments', 'enrollment_id', 8080, 'zoro'),
                                           ('normal_services', 'service_id', 8443, 'dmit')]:
            with self.subTest(group=group):
                model = committed(zoro='HEALTHY')
                second = deepcopy(model[group][0])
                second[field] = 'separate'
                second['selectors'] = [selector(port, '192.0.2.19'), selector(9000)]
                model[group].append(second)
                self.assertEqual(routes(model), {
                    (CLIENT, 8080): 'zoro', (CLIENT, 8443): 'dmit',
                    ('192.0.2.19', port): target, (CLIENT, 9000): target,
                })
                second['selectors'][0] = selector(port)
                with self.assertRaisesRegex(ValueError, '^selector_conflict$'):
                    routes(model)

    def test_collection_is_not_an_empty_assignment(self):
        for kind in ('enrollments', 'normal_services'):
            for malformed in ({}, ''):
                with self.subTest(kind=kind, value=malformed), self.assertRaises(ValueError):
                    routes({**committed(), kind: malformed})
            model = committed()
            duplicate = deepcopy(model[kind][0])
            duplicate['selectors'] = [selector(9000)]
            model[kind].append(duplicate)
            with self.assertRaises(ValueError):
                routes(model)
        self.assertEqual(routes({**committed(), 'enrollments': [], 'normal_services': []}), {})

    def test_independent_exit_faults(self):
        model = committed(zoro='HEALTHY', dmit='CONFIRMED_LOSS')
        model['pins'] = {'other': source_pin('192.0.2.19')}
        before = deepcopy(model)
        self.assertEqual(routes(model), {(CLIENT, 8080): 'zoro', (CLIENT, 8443): None},
                         'fixed_service_must_not_move')
        self.assertEqual(model, before)
        for change in [dict(zoro='QUARANTINED'), dict(zoro='HEALTHY', z_fault=True),
                       dict(zoro='INITIALIZING')]:
            self.assertEqual(routes(committed(**change)),
                             {(CLIENT, 8080): None, (CLIENT, 8443): 'dmit'})
        model = committed(zoro='SUSPECT')
        self.assertEqual(routes(model)[CLIENT, 8080], 'zoro')

    def test_lifetime_and_port_extremes(self):
        for ttl, expiry in [(1, '1970-01-01T00:01:01Z'), (3600, '1970-01-01T01:01:00Z')]:
            model = committed()
            model['enrollments'][0].update(ttl_seconds=ttl, not_after_utc=expiry,
                                           selectors=[selector(1), selector(65535)])
            model['normal_services'] = []
            self.assertEqual(routes(model, now_wall_unix=60),
                             {(CLIENT, 1): 'dmit', (CLIENT, 65535): 'dmit'})
            self.assertEqual(routes(model, now_wall_unix=60 + ttl), {})

    def test_invalid_selector(self):
        for patch in [dict(saddr=W1), dict(saddr='192.0.2.0/24'), dict(saddr=1),
                      dict(skuid=1), dict(skuid=False), dict(family='ipv6'),
                      dict(dport=0), dict(dport=65536), dict(dport=True),
                      dict(header='non-account'), dict(domain='example.org')]:
            for kind in ('enrollments', 'normal_services'):
                with self.subTest(kind=kind, patch=patch), self.assertRaises(ValueError):
                    model = committed()
                    model[kind][0]['selectors'][0].update(patch)
                    routes(model)


if __name__ == '__main__':
    unittest.main()
