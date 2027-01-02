"""Protected startup of the router-rule Xray and resolver listeners."""

from contextlib import contextmanager
import hashlib
from ipaddress import IPv4Address, ip_address
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from typing import NamedTuple


_XRAY = '/usr/local/bin/xray'
_SMARTDNS = '/usr/sbin/smartdns'
_DNS_PORTS = {'zoro': 16053, 'dmit': 16054}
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
    expected = [_XRAY, 'run', '-config', _config(name)]
    return _process_identity(pid, expected)


def _process_identity(pid, expected):
    root = Path('/proc', str(pid))
    fields = (root / 'stat').read_bytes().rsplit(b') ', 1)[-1].split()
    if (len(fields) < 20 or fields[0] in (b'Z', b'X', b'x') or not fields[19].isdigit()
            or (root / 'cmdline').read_bytes() != b'\0'.join(map(os.fsencode, expected)) + b'\0'
            or not (root / 'exe').samefile(expected[0]) or not (root / 'ns/net').samefile('/proc/self/ns/net')):
        raise PermissionError('unexpected primary process')
    return pid, int(fields[19])


def _socket_rows(table, width):
    with Path('/proc/net', table).open(encoding='ascii') as stream:
        header = stream.readline().split()
        if (len(header) < 12 or header[1] != 'local_address'
                or header[2] not in ('rem_address', 'remote_address')
                or header[3] != 'st' or header[11] != 'inode'):
            raise PermissionError('unknown socket table')
        address = re.compile(r'[0-9A-F]{%d}:[0-9A-F]{4}' % width)
        for line in stream:
            row = line.split()
            if (not line.endswith('\n') or len(row) < 10 or not row[9].isdigit()
                    or not address.fullmatch(row[1]) or not address.fullmatch(row[2])
                    or not re.fullmatch('[0-9A-F]{2}', row[3])):
                raise PermissionError('invalid socket record')
            yield row[1], row[2], row[3], int(row[9])


def _endpoint(field):
    raw, number = field.split(':')
    addr = ip_address(b''.join(int(raw[i:i+8], 16).to_bytes(4, sys.byteorder)
                               for i in range(0, len(raw), 8)))
    return addr, int(number, 16)


def _listeners(ports, *, dns=False):
    # A second SO_REUSEPORT listener can coexist with the right one. Count
    # all rows first, before matching the service's descriptors.
    result = {}
    for table, width in (('tcp', 8), ('tcp6', 32), ('udp', 8), ('udp6', 32)):
        for local, remote, state, inode in _socket_rows(table, width):
            port = int(local[-4:], 16)
            if port not in ports:
                continue
            if table.startswith('udp'):
                if not dns or table != 'udp' or state != '07' or remote != '00000000:0000':
                    raise PermissionError('unexpected listener')
            elif state != '0A':
                continue
            elif dns or port == 7892:
                raise PermissionError('unexpected listener')
            if port in result or inode == 0:
                raise PermissionError('ambiguous listener')
            result[port] = _endpoint(local)[0], inode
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


def _established():
    for local, remote, state, inode in _socket_rows('tcp', 8):
        if state == '01' and inode:
            src, port = _endpoint(local)
            dst, proxy = _endpoint(remote)
            yield str(src), port, str(dst), proxy, inode


def _resolver_streams(pid, proxy):
    candidates = [(port, ino) for src, port, dst, peer, ino in _established()
                  if src == dst == _LOOPBACK and peer == proxy and port != proxy]
    if not candidates:
        return []
    owners = _holders({ino: (None, ino) for _, ino in candidates})
    return [(port, ino) for port, ino in candidates if owners.get(f'socket:[{ino}]') == {pid}]


# Linux inet_diag_req_v2. Only a read may omit the socket generation.
_SOCK_DIAG_BY_FAMILY = 20
_SOCK_DESTROY = 21
_NO_COOKIE = b'\xff' * 8
_NL_HEADER = struct.Struct('=IHHII')


@contextmanager
def _diag_socket():
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as sock:
        sock.settimeout(0.5)
        sock.bind((0, 0))
        yield sock


def _diag(flow, cookie):
    query = cookie is None
    if len(flow) != 40 or not query and (len(cookie) != 8 or cookie == _NO_COOKIE):
        raise PermissionError('missing socket identity')
    kind = _SOCK_DIAG_BY_FAMILY if query else _SOCK_DESTROY
    flags = 1 if query else 5  # NLM_F_REQUEST, plus NLM_F_ACK for destruction
    request = struct.pack('=BBBBI', socket.AF_INET, socket.IPPROTO_TCP, 0, 0, 2)
    header = _NL_HEADER.pack(72, kind, flags, 1, 0)
    packet = header + request + flow + (_NO_COOKIE if query else cookie)
    with _diag_socket() as sock:
        if sock.sendto(packet, (0, 0)) != len(packet):
            raise OSError('short socket request')
        data, sender = sock.recvfrom(4096)
        if sender != (0, 0) or len(data) < _NL_HEADER.size:
            raise PermissionError('invalid socket response')
        size, reply, _, sequence, port = _NL_HEADER.unpack_from(data)
        if size != len(data) or sequence != 1 or port != sock.getsockname()[0]:
            raise PermissionError('unmatched socket response')
    payload = data[_NL_HEADER.size:]
    if query and reply == _SOCK_DIAG_BY_FAMILY:
        return payload
    if not query and reply == 2 and payload[:20] == bytes(4) + header:
        return b''
    raise PermissionError('socket operation not confirmed')


def _retire_stream(child, proxy, port, inode):
    # The proxy can keep its half open after a filtered FIN. Revoke the
    # resolver's own end while its descriptor still proves ownership. Never
    # select the server end or another client sharing this SOCKS listener.
    addr = socket.inet_aton(_LOOPBACK)
    flow = struct.pack('!HH4s12x4s16x', port, proxy, addr, addr)
    row = _diag(flow, None)
    if (len(row) < 72 or row[:2] != bytes([socket.AF_INET, 1]) or row[4:44] != flow
            or row[44:52] == _NO_COOKIE or struct.unpack_from('=I', row, 68)[0] != inode):
        raise PermissionError('resolver stream changed')
    owners = _holders({port: (None, inode)})
    if owners.get(f'socket:[{inode}]') != {child.pid} or child.poll() is not None:
        raise PermissionError('resolver stream owner changed')
    _diag(flow, row[44:52])


@contextmanager
def _sealed_input(config):
    import fcntl

    fd = os.memfd_create('resolver', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        os.fchmod(fd, 0o600)
        if os.write(fd, config) != len(config):
            raise OSError('short resolver configuration')
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SEAL
                    | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW)
        os.lseek(fd, 0, os.SEEK_SET)
        yield fd
    finally:
        os.close(fd)


def _check_resolver_runtime():
    # Do not take over DNS if the runtime cannot later retire a worker.
    # Signal zero checks the caller's own handle without sending a signal.
    try:
        with _sealed_input(b''), _diag_socket():
            handle = os.pidfd_open(os.getpid())
            try:
                signal.pidfd_send_signal(handle, 0)
            finally:
                os.close(handle)
    except (AttributeError, ImportError, NotImplementedError, OSError) as exc:
        raise OSError('unsupported resolver runtime') from exc


class _Launch(NamedTuple):
    child: subprocess.Popen
    pid: int
    directory: Path
    created: os.stat_result
    argv: tuple
    config: os.stat_result
    fragment: bytes


class ResolverProcesses:
    """Own foreground resolvers under the policy writer's lock, never by name."""

    def __init__(self, routes):
        _check_resolver_runtime()
        self._routes = routes
        self._starts = {}

    @staticmethod
    def address(name):
        if type(name) is not str or name not in _DNS_PORTS:
            raise ValueError('unknown resolver')
        return _LOOPBACK, _DNS_PORTS[name]

    def start(self, name, *, protected):
        """Launch under verified refusal. A process handle does not imply readiness."""
        host, port = self.address(name)
        if protected is not True or name in self._starts or _listeners({port}, dns=True):
            raise PermissionError('resolver start not permitted')
        fragment = self._routes.fragment(name)
        directory = Path(tempfile.mkdtemp(prefix='resolver-', dir='/tmp'))
        try:
            created = directory.lstat()
            config = (f'bind {host}:{port}\nrestart-on-crash no\n'
                      f'data-dir {directory}\ncache-file {directory}/cache\n'
                      f'log-file {directory}/log\nlog-num 0\n'
                      'prefetch-domain no\ndualstack-ip-selection no\nspeed-check-mode none\n'
                      ).encode('ascii') + fragment
            # SmartDNS closes extra descriptors before reading -c. Its foreground
            # mode with -x retains stdin, so the child sees only the sealed bytes.
            with _sealed_input(config) as fd:
                info = os.fstat(fd)
                argv = [_SMARTDNS, '-f', '-x', '-p', '-', '-c', '/proc/self/fd/0']
                child = subprocess.Popen(argv, stdin=fd, stdout=subprocess.DEVNULL,
                                         env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'},
                                         start_new_session=True, close_fds=True)
                self._starts[name] = _Launch(child, child.pid, directory, created, tuple(argv), info, fragment)
                return child
        except BaseException:
            if name not in self._starts:
                os.rmdir(directory)
            raise

    def _listener(self, name, pid):
        host, port = self.address(name)
        rows = _listeners({port}, dns=True)
        if not rows or str(rows[port][0]) != host:
            raise PermissionError('wrong resolver address')
        if list(_holders(rows).values()) != [{pid}]:
            raise PermissionError('wrong resolver listener owner')
        if _listeners({port}, dns=True) != rows:
            raise PermissionError('resolver listener changed')
        return rows[port][1]

    def _registered(self, name, child):
        record = self._starts.get(name)
        if not record or child is not record.child or child.pid != record.pid:
            raise PermissionError('unregistered resolver')
        return record

    @staticmethod
    def _process(record):
        process = _process_identity(record.pid, record.argv)
        if not os.path.samestat(record.config, Path('/proc', str(record.pid), 'fd/0').stat()):
            raise PermissionError('resolver input changed')
        return process

    def identify(self, name, child, fragment):
        """Verify this launch, its sealed configuration and its sole UDP listener."""
        record = self._registered(name, child)
        if child.poll() is not None or fragment != record.fragment:
            raise PermissionError('wrong resolver fragment')

        process = self._process(record)
        inode = self._listener(name, child.pid)
        if self._process(record) != process or child.poll() is not None:
            raise PermissionError('resolver changed during verification')
        identity = (name, process, inode, record.config.st_dev, record.config.st_ino)
        return hashlib.sha256(json.dumps(identity).encode() + record.fragment).digest()

    def retire(self, pool, name, child, *, protected):
        """Revoke outstanding writes before stopping only this foreground child."""
        record = self._registered(name, child)
        if protected is not True:
            raise PermissionError('unprotected resolver retirement')
        previous = pool.close(name)
        if previous is not None and previous is not child and previous.poll() is None:
            raise PermissionError('different resolver still registered')
        if child.poll() is None:
            handle = os.pidfd_open(record.pid)
            try:
                proxy = _PORTS[name][1]
                for port, inode in _resolver_streams(record.pid, proxy):
                    self.identify(name, child, record.fragment)
                    _retire_stream(child, proxy, port, inode)
                if child.poll() is None:
                    # A child that failed before bind has no listener to verify.
                    self._process(record)
                    signal.pidfd_send_signal(handle, signal.SIGTERM)
            finally:
                os.close(handle)
            child.wait(timeout=3)
        if not os.path.samestat(record.created, record.directory.lstat()):
            raise PermissionError('resolver directory changed')
        record.directory.rmdir()
        del self._starts[name]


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
