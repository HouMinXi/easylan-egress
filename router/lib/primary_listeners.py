"""Protected startup of the two router-rule Xray primaries."""

import hashlib
from ipaddress import IPv4Address, ip_address
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys


_XRAY = '/usr/local/bin/xray'
_PORTS = {'zoro': (7895, 7890), 'dmit': (7896, 7891)}
_LOOPBACK = str(IPv4Address(0x7f000001))
_WILDCARD = str(IPv4Address(0))


def _config(name):
    return f'/etc/{name}-n100-primary.json'


def _unique(pairs):
    # Xray also recognizes case variants. Do not check one spelling and
    # then let a second field replace it when the service reads the file.
    if len({key.casefold() for key, _ in pairs}) != len(pairs):
        raise ValueError('ambiguous configuration')
    return dict(pairs)


def _read(name):
    fd = os.open(_config(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid or info.st_gid or info.st_nlink != 1 or not 0 < info.st_size <= 1048576):
            raise PermissionError('unsafe primary configuration')
        data = stream.read(info.st_size + 1)
        if len(data) != info.st_size:
            raise PermissionError('incomplete primary configuration')
    return info.st_ino, info.st_ctime_ns, data


def _generation(config):
    inode, changed, raw = config
    return inode, changed, hashlib.sha256(raw).hexdigest()


def _check_layout(name, policy, raw):
    """Accept only the fixed three-inbound profile, not arbitrary Xray syntax."""
    trans, probe = _PORTS[name]
    pin, user = policy.native[name], policy.pin_ids[name]
    try:
        config = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
        if set(config) - {'log', 'routing', 'inbounds', 'outbounds'}:
            raise ValueError
        entries = config['inbounds']
        ports = {row['port']: row for row in entries}
        if (len(entries) != 3 or set(ports) != {trans, probe, pin}
                or any(type(port) is not int for port in ports)):
            raise ValueError
        tags = {entry['tag'] for entry in entries}
        if len(tags) != 3 or not all(type(tag) is str and tag for tag in tags):
            raise ValueError
        if ports[trans]['settings']['followRedirect'] is not True:
            raise ValueError
        if ports[trans] != dict(tag=ports[trans]['tag'], listen=_WILDCARD, protocol='dokodemo-door',
                                port=trans, settings=dict(allowedNetwork='tcp', followRedirect=True),
                                streamSettings={'sockopt': {'tproxy': 'tproxy'}}):
            raise ValueError
        if (ports[probe]['settings']['udp'] is not False
                or ports[probe] != dict(tag=ports[probe]['tag'], listen=_LOOPBACK, port=probe,
                                        protocol='socks', settings={'udp': False})):
            raise ValueError
        password = ports[pin]['settings']['accounts'][0]['pass']
        account = {'user': user, 'pass': password}
        if (not re.fullmatch('[0-9a-f]{48}', password)
                or ports[pin]['settings']['udp'] is not False
                or ports[pin] != dict(tag='pin-socks-' + user, listen=str(policy.local),
                                      protocol='socks', port=pin,
                                      settings=dict(auth='password', accounts=[account], udp=False))):
            raise ValueError
        outbound, = config['outbounds']
        if (outbound['protocol'] != 'vless' or outbound['tag'] != name
                or outbound['streamSettings']['sockopt'] != {'mark': 255, 'domainStrategy': 'UseIPv4'}):
            raise ValueError
        routed = set()
        for rule in config['routing']['rules']:
            if (set(rule) != {'type', 'inboundTag', 'outboundTag'} or rule['type'] != 'field'
                    or not isinstance(rule['inboundTag'], list) or rule['outboundTag'] != name):
                raise ValueError
            routed.update(rule['inboundTag'])
        if not routed <= tags or ports[pin]['tag'] not in routed:
            raise ValueError
    except (KeyError, IndexError, TypeError, ValueError, RecursionError):
        raise ValueError(f'invalid {name} listener configuration') from None


def unit_service_argv(unit: str, action: str = "start") -> list[str]:
    return [f'/etc/init.d/{unit}', action]


def _instance(name):
    unit = name + '-xray'
    try:
        response = subprocess.check_output(['/bin/ubus', 'call', 'service', 'list',
                                            json.dumps({'name': unit})], timeout=1,
                                           stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        status = json.loads(response, object_pairs_hook=_unique)
        if status == {}:
            return None
        instances = status[unit]['instances']
        if instances == {}:
            return None
        if set(instances) != {'instance1'}:
            raise ValueError
        row = instances['instance1']
        if row['running'] is False and 'pid' not in row:
            return None
        if row['running'] is not True or type(row['pid']) is not int or row['pid'] <= 1:
            raise ValueError
        return row['pid']
    except (KeyError, TypeError, ValueError, subprocess.SubprocessError):
        raise PermissionError('unverified service') from None


def _process(name, pid):
    root = Path('/proc', str(pid))
    expected = [_XRAY, 'run', '-config', _config(name)]
    fields = (root / 'stat').read_bytes().rsplit(b') ', 1)[-1].split()
    if (len(fields) < 20 or fields[0] in (b'Z', b'X', b'x') or not fields[19].isdigit()
            or (root / 'cmdline').read_bytes() != b'\0'.join(map(os.fsencode, expected)) + b'\0'
            or not (root / 'exe').samefile(_XRAY) or not (root / 'ns/net').samefile('/proc/self/ns/net')):
        raise PermissionError('unexpected primary process')
    return pid, int(fields[19])


def _listeners(ports):
    # A second SO_REUSEPORT listener can coexist with the right one. Count
    # all rows first, before matching the service's descriptors.
    result = {}
    for table, width in (('tcp', 8), ('tcp6', 32), ('udp', 8), ('udp6', 32)):
        with Path('/proc/net', table).open(encoding='ascii') as stream:
            header = stream.readline().split()
            if (len(header) < 12 or header[1] != 'local_address'
                    or header[3] != 'st' or header[11] != 'inode'):
                raise PermissionError('unknown socket table')
            for line in stream:
                row = line.split()
                if (not line.endswith('\n') or len(row) < 10 or not row[9].isdigit()
                        or not re.fullmatch(r'[0-9A-F]{%d}:[0-9A-F]{4}' % width, row[1])
                        or not re.fullmatch('[0-9A-F]{2}', row[3])):
                    raise PermissionError('invalid socket record')
                raw, number = row[1].split(':')
                port = int(number, 16)
                if port not in ports:
                    continue
                if table.startswith('udp') or port == 7892 and row[3] == '0A':
                    raise PermissionError('unexpected listener')
                if row[3] != '0A':
                    continue
                if port in result or int(row[9]) == 0:
                    raise PermissionError('ambiguous listener')
                addr = ip_address(b''.join(int(raw[i:i+8], 16).to_bytes(4, sys.byteorder)
                                          for i in range(0, width, 8)))
                result[port] = addr, int(row[9])
    return result


def _holders(sockets):
    # An inherited descriptor can have more than one holder even with a
    # single row in the kernel table. An unreadable process is not evidence.
    holders = {f'socket:[{ino}]': set() for _, ino in sockets.values()}
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        directory = f'/proc/{pid}/fd'
        try:
            files = os.listdir(directory)
        except FileNotFoundError:
            continue
        for fd in files:
            try:
                link = os.readlink(f'{directory}/{fd}')
            except FileNotFoundError:
                continue
            if link in holders:
                holders[link].add(int(pid))
    return holders


class PrimaryListeners:
    """Use in a bounded worker under the caller's lock and verified refusal rules."""

    def __init__(self, policy):
        self.policy = policy
        self._starts = {}

    def _check_start(self, name, config):
        # Re-publishing the same procd command need not restart a process.
        # A new file at the same path is not proof that Xray loaded it.
        record = self._starts.get(name)
        if not record or record[0] != _generation(config) or record[1].poll() != 0:
            raise PermissionError('no verified start for this configuration')

    def _inspect(self, name, *, allow_stopped=False):
        trans, probe = _PORTS[name]
        pin = self.policy.native[name]
        ports = {trans, probe, pin, 7892}
        pid = _instance(name)
        if pid is None:
            if allow_stopped and not _listeners(ports):
                return None
            raise PermissionError('no matching service')
        process = _process(name, pid)
        rows = _listeners(ports)
        if (rows.keys() != {trans, probe, pin} or not rows[trans][0].is_unspecified
                or name == 'dmit' and rows[trans][0].version != 6
                or str(rows[probe][0]) != _LOOPBACK or rows[pin][0] != self.policy.local):
            raise PermissionError('listener address or port mismatch')
        if any(owners != {pid} for owners in _holders(rows).values()):
            raise PermissionError('listener owner mismatch')
        if _instance(name) != pid or _listeners(ports) != rows or _process(name, pid) != process:
            raise PermissionError('listener changed')
        return process, sorted((port, ino) for port, (_, ino) in rows.items())

    def verify(self, name):
        """Return an ownership sample, not a health or admission decision."""
        if type(name) is not str or name not in _PORTS:
            raise ValueError('unknown primary')
        current = _read(name)
        self._check_start(name, current)
        _check_layout(name, self.policy, current[2])
        identity = self._inspect(name)
        with socket.create_connection((_LOOPBACK, _PORTS[name][1]), timeout=0.3) as sock:
            sock.sendall(bytes([5, 1, 0]))
            if sock.recv(2, socket.MSG_WAITALL) != bytes([5, 0]):
                raise PermissionError('loopback check failed')
        if self._inspect(name) != identity or _read(name) != current:
            raise PermissionError('primary changed during check')
        return hashlib.sha256(json.dumps([name, _generation(current), identity]).encode()).digest()

    def start(self, name, *, protected):
        if type(name) is not str or name not in _PORTS or protected is not True:
            raise PermissionError('protected start required')
        if any(helper.poll() is None for _, helper in self._starts.values()):
            raise PermissionError('start already in progress')
        pair = {key: _read(key) for key in _PORTS}
        for key, (_, _, raw) in pair.items():
            _check_layout(key, self.policy, raw)
        for key in _PORTS:
            subprocess.run([_XRAY, 'run', '-test', '-config', _config(key)],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=3, check=True)
        for key in _PORTS:
            if self._inspect(key, allow_stopped=True) is not None:
                self._check_start(key, pair[key])
        if any(_read(key) != pair[key] for key in _PORTS):
            raise PermissionError('configuration changed during startup')
        # Only the checked helper gets the unit selector. Do not pass ambient
        # service overrides or the controller lock into rc.common.
        helper = subprocess.Popen(unit_service_argv(name + '-xray'), stdin=subprocess.DEVNULL,
                                  env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'DUAL_PRIMARY_START': name},
                                  start_new_session=True, close_fds=True, pass_fds=())
        self._starts[name] = _generation(pair[name]), helper
        return helper
