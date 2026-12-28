"""Pure IPv4 decisions for enrolled LAN traffic, not account routing."""

from datetime import datetime, timezone
from ipaddress import IPv4Address
import re


_HEALTH = ('INITIALIZING', 'SUSPECT', 'HEALTHY', 'CONFIRMED_LOSS', 'QUARANTINED')
_STATES = ('NONE', 'ACTIVE', 'DIVERT_HOLD')


def _uint(value):
    if type(value) is not int or not 0 <= value < 2**53:
        raise ValueError('expected an unsigned policy integer')
    return value


def _require_fields(record, *fields):
    if not isinstance(record, dict) or any(key not in record for key in fields):
        raise ValueError('incomplete policy object')


def _qualified(store):
    _require_fields(store, 'probe_profile', 'exit_state', 'diversion')
    _require_fields(store['probe_profile'], 'profile_qualified')
    return store['probe_profile']['profile_qualified']


def _status(store, name):
    _require_fields(store['exit_state'], name)
    exit_state = store['exit_state'][name]
    _require_fields(exit_state, 'ipv4', 'router_local_fault')
    _require_fields(exit_state['ipv4'], 'health')
    health = exit_state['ipv4']['health']
    fault = exit_state['router_local_fault']
    if health not in _HEALTH or type(fault) is not bool:
        raise ValueError('invalid IPv4 evidence')
    return health, fault


def _diversion(record):
    if not isinstance(record, dict) or record.keys() != {'state', 'reason', 'diversion_incident_generation'}:
        raise ValueError('invalid diversion record')
    state, reason = record['state'], record['reason']
    generation = _uint(record['diversion_incident_generation'])
    if (state not in _STATES or not isinstance(reason, str)
            or not re.fullmatch(r'[a-z0-9_]{1,64}', reason)):
        raise ValueError('invalid diversion state')
    return state, reason, generation


def next_diversion_state(store, profile_qualified):
    """Return a proposed record, never a route or a change to the input.

    The caller supplies a validated projection of the candidate store. The
    separate qualification argument must describe that same snapshot. The
    controller validates persisted generations before using this function.
    """
    if type(profile_qualified) is not bool or _qualified(store) is not profile_qualified:
        raise ValueError('inconsistent qualification')
    state, reason, generation = _diversion(store['diversion'])
    zoro, z_fault = _status(store, 'zoro')
    dmit, d_fault = _status(store, 'dmit')
    incident = _uint(store['exit_state']['zoro'].get('incident_generation'))
    ready = dmit == 'HEALTHY' and not d_fault and not z_fault

    if state == 'NONE':
        generation = 0
        if zoro == 'CONFIRMED_LOSS' and ready and profile_qualified:
            if not incident:
                raise ValueError('missing loss incident')
            state, reason = 'ACTIVE', 'zoro_loss_auto_divert'
            generation = incident
    else:
        # A later incident invalidates permission to return on an older one.
        generation = max(1, generation, incident)
        if dmit in ('CONFIRMED_LOSS', 'QUARANTINED'):
            state, reason = 'DIVERT_HOLD', 'dmit_loss_during_diversion'
        elif state == 'ACTIVE' and zoro == 'HEALTHY' and ready:
            state, reason = 'DIVERT_HOLD', 'zoro_recovered_hold'
        elif (state == 'DIVERT_HOLD' and dmit == 'HEALTHY'
              and reason == 'dmit_loss_during_diversion'):
            reason = 'dmit_recovered_still_held'
    return {'state': state, 'diversion_incident_generation': generation, 'reason': reason}


def _address(value):
    if not isinstance(value, str) or str(IPv4Address(value)) != value:
        raise ValueError('expected a single IPv4 address')
    return value


def _selector(item):
    if (not isinstance(item, dict) or item.keys() != {'family', 'saddr', 'dport', 'skuid'}
            or item['family'] != 'ipv4' or _uint(item['skuid']) != 0
            or not 1 <= _uint(item['dport']) <= 65535):
        raise ValueError('invalid LAN selector')
    return _address(item['saddr']), item['dport']


def enrollment_is_active(record, now_wall_unix):
    """Use the same absolute expiry before and after controller restart."""
    _require_fields(record, 'issued_wall_unix', 'ttl_seconds', 'not_after_utc')
    start = _uint(record['issued_wall_unix'])
    lifetime = _uint(record['ttl_seconds'])
    if start == 0 or not 1 <= lifetime <= 3600:
        raise ValueError('invalid enrollment lifetime')
    end = start + lifetime
    try:
        utc = datetime.fromtimestamp(end, timezone.utc)
    except (OverflowError, OSError, ValueError) as error:
        raise ValueError('invalid enrollment time') from error
    if record['not_after_utc'] != utc.strftime('%Y-%m-%dT%H:%M:%SZ'):
        raise ValueError('inconsistent enrollment expiry')
    return start <= _uint(now_wall_unix) < end


def _members(store, now, w1_source):
    excluded = {_address(w1_source)}
    _require_fields(store['pins'])
    for pin in store['pins'].values():
        _require_fields(pin, 'access')
        access = pin['access']
        _require_fields(access, 'kind')
        if access['kind'] == 'socks_port':
            continue
        if access['kind'] != 'source_selector':
            raise ValueError('invalid pin access')
        source = _address(access.get('source_saddr'))
        if source in excluded:
            raise ValueError('selector_conflict')
        excluded.add(source)

    # Detect static overlap even if an enrollment is inactive at this commit.
    seen = set()
    members = {}
    for group, normal, name, pattern in (
        ('enrollments', 'zoro', 'enrollment_id', r'[A-Za-z0-9_.-]{1,64}'),
        ('normal_services', 'dmit', 'service_id', r'[a-z0-9][a-z0-9_-]{0,63}'),
    ):
        keys = {name, 'selectors', 'normal_exit'}
        if normal == 'zoro':
            keys.update(('ttl_seconds', 'issued_wall_unix', 'not_after_utc'))
        ids = set()
        if not isinstance(store[group], list):
            raise ValueError('expected a workload list')
        for record in store[group]:
            if (not isinstance(record, dict) or record.keys() != keys or record['normal_exit'] != normal
                    or not isinstance(record[name], str) or not re.fullmatch(pattern, record[name])
                    or record[name] in ids or not isinstance(record['selectors'], list)
                    or not record['selectors']):
                raise ValueError('invalid workload record')
            ids.add(record[name])
            active = normal == 'dmit' or enrollment_is_active(record, now)
            for item in record['selectors']:
                key = _selector(item)
                if key[0] in excluded or key in seen:
                    raise ValueError('selector_conflict')
                seen.add(key)
                if active:
                    members[key] = normal
    return members


def workload_routes(store, *, w1_source, now_wall_unix, wall_jump, protection_ok):
    """Project validated policy onto new, non-account IPv4 TCP flows on br-lan.

    Apply only after local, bypass and protected traffic has been classified.
    A missing key has no workload assignment. A present key with value None
    requires explicit refusal. Any exception invalidates the entire render.
    """
    _require_fields(store, 'mode', 'admission_state', 'pins', 'enrollments', 'normal_services')
    if (protection_ok is not True or wall_jump is not False or store['mode'] != 'dual'
            or store['admission_state'] != 'OPEN' or _qualified(store) is not True):
        raise ValueError('unverified policy')
    state, _, generation = _diversion(store['diversion'])
    if (state == 'NONE') != (generation == 0):
        raise ValueError('inconsistent diversion generation')
    targets = {}
    for name in ('zoro', 'dmit'):
        health, fault = _status(store, name)
        targets[name] = name if not fault and health in ('HEALTHY', 'SUSPECT') else None
    if state != 'NONE':
        targets['zoro'] = targets['dmit']
    members = _members(store, _uint(now_wall_unix), w1_source)
    return {key: targets[normal] for key, normal in members.items()}
