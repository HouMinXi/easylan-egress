"""Run the outlet component tests with only synthetic connections and credentials.

Use an unprivileged, bounded Linux test environment with a /usr/lib64 Python
installation and a trusted Xray binary. No host firewall operations or mounts
of the checkout, home, service sockets, system configuration or credentials.
"""

import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import stat
import subprocess
import sys


def require(ok, reason):
    if not ok:
        raise SystemExit('ISOLATION_REFUSED: ' + reason)


def namespaces():
    return {n: os.readlink('/proc/self/ns/' + n) for n in ('net', 'pid', 'user', 'mnt')}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def launch(xray, *, primaries=False, boot=False):
    require(os.geteuid() != 0 and sys.flags.isolated and __debug__, 'unprivileged python -I')
    require(hasattr(os, 'setns') and hasattr(os, 'unshare'), 'Python namespace support')
    require(len(os.sched_getaffinity(0)) == 1, 'bind to one CPU')
    try:
        lines = Path('/proc/self/cgroup').read_text().splitlines()
        require(len(lines) == 1 and lines[0].startswith('0::/')
                and '..' not in Path(lines[0][3:]).parts, 'unified cgroup v2 required')
        cgroup = Path('/sys/fs/cgroup' + lines[0][3:])
        quota, period = (cgroup / 'cpu.max').read_text().split()
        require(quota != 'max' and 0 < int(quota) <= int(period), 'CPU quota')
        for name, cap in [('memory.max', 2**31), ('memory.swap.max', 0), ('pids.max', 64)]:
            value = (cgroup / name).read_text().strip()
            require(value != 'max' and int(cap != 0) <= int(value) <= cap, name)
    except (OSError, ValueError) as error:
        raise SystemExit('ISOLATION_REFUSED: unreadable cgroup limits') from error
    xray = xray.resolve(strict=True)
    require(xray.is_file() and os.access(xray, os.X_OK), 'trusted Xray executable required')
    version = digest(xray.read_bytes())
    root = Path(__file__).resolve().parents[1]
    argv = ['/usr/bin/bwrap', '--die-with-parent', '--unshare-all', '--uid', '0', '--gid', '0',
            '--cap-add', 'CAP_NET_ADMIN', '--cap-add', 'CAP_SYS_ADMIN', '--clearenv',
            '--setenv', 'PATH', '/usr/bin', '--setenv', 'HOME', '/tmp', '--setenv', 'LC_ALL', 'C',
            '--proc', '/proc', '--dev', '/dev', '--ro-bind', '/usr/lib64', '/usr/lib64',
            '--symlink', 'usr/lib64', '/lib64', '--symlink', 'usr/bin', '/bin']
    for path in ('/etc', '/run', '/var', '/tmp'):
        argv.extend(['--tmpfs', path])
    for path in ('ip', 'ss', 'nft'):
        binary = '/usr/bin/' + path
        argv.extend(['--ro-bind', binary, binary])
    argv.extend(['--ro-bind', str(xray), '/usr/bin/xray',
                 '--ro-bind', str(Path(sys.executable).resolve()), '/usr/bin/python3'])
    hashes = {}
    files = ['tests/run_xray_outlets.py', 'tests/xray_outlets.py', 'router/lib/local_outlets.py']
    if boot:
        files.extend(['tests/xray_boot_guard.py', 'router/services/procd/surflare-bootlock',
                      'surflare_watchdog.sh'])
        argv.extend(['--cap-add', 'CAP_NET_BIND_SERVICE'])
        for name in ('busybox', 'bash', 'awk', 'grep', 'stat', 'jq', 'flock', 'timeout',
                     'cat', 'chmod', 'cmp', 'mkdir', 'mv', 'readlink', 'sleep'):
            argv.extend(['--ro-bind', str(Path('/usr/bin', name).resolve(strict=True)),
                         '/usr/bin/' + name])
    elif primaries:
        files.extend(['tests/xray_primaries.py', 'router/lib/primary_listeners.py',
                      'router/services/procd/zoro-xray', 'router/services/procd/dual-primary'])
        files.extend('tests/fixtures/openwrt-procd/' + name
                     for name in ('upstream.tar.base64', 'jshn', 'ubus', 'logger'))
        for name in ('busybox', 'basename', 'readlink', 'ln', 'env', 'flock', 'tr'):
            binary = '/usr/bin/' + name
            argv.extend(['--ro-bind', binary, binary])
        argv.extend(['--symlink', 'busybox', '/usr/bin/sh'])
    else:
        files.extend(['router/lib/health_rounds.py', 'router/lib/outlet_writer.py'])
    for path in files:
        f = root / path
        info = f.lstat()
        require(f.resolve() == f and stat.S_ISREG(info.st_mode) and info.st_nlink == 1, path)
        data = f.read_bytes()
        hashes[f.name] = digest(data)
        fd = os.memfd_create(f.name, flags=0)
        require(os.write(fd, data) == len(data), 'short input copy')
        os.lseek(fd, 0, 0)
        argv.extend(['--ro-bind-data', str(fd), '/lab/' + f.name])
    argv.extend(['--chdir', '/lab', '/usr/bin/python3', '-IBS', '/lab/run_xray_outlets.py',
                 '--inside', json.dumps(namespaces()), json.dumps(hashes), version])
    print(json.dumps({'command': argv, 'sources': hashes}), flush=True)
    os.execve(argv[0], argv, {'PATH': '/usr/bin', 'LC_ALL': 'C'})


def check(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True, timeout=3)


def inside(parent, hashes, version):
    actual = namespaces()
    require(set(parent) == set(actual) and all(actual[n] != parent[n] for n in actual), 'namespaces')
    require(os.getpid() in (1, 2) and Path(__file__).resolve() == Path('/lab/run_xray_outlets.py'), 'PID')
    require(set(os.environ) <= {'PATH', 'PWD', 'HOME', 'LC_ALL', 'LANG'}, 'environment')
    require({name for _, name in socket.if_nameindex()} == {'lo'}, 'interfaces')
    for path in ('/home', '/root', '/sys', '/usr/local', '/opt', '/media', '/mnt'):
        require(not os.path.lexists(path), 'host path')
    for directory in ('/etc', '/var', '/run', '/tmp'):
        require(not any(Path(directory).iterdir()), 'private ' + directory)
    for fd in Path('/proc/self/fd').iterdir():
        if fd.exists():
            require(int(fd.name) < 3 and not stat.S_ISSOCK(fd.stat().st_mode), 'descriptor')
    mounts = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        fields = line.split()
        target = fields[4]
        kind = line.split(' - ')[1].split()[0]
        if target.startswith(('/usr/', '/lab/')):
            require('ro' in fields[5].split(','), 'read-only input')
        elif not target.startswith(('/proc/', '/dev/')):
            require(target in ('/', '/proc', '/dev', '/etc', '/run', '/var', '/tmp'), 'mount')
            require(kind in ('proc', 'tmpfs', 'devtmpfs'), 'host mount')
        mounts.append((target, kind, fields[5]))
    links = check('ip', '-o', 'link')
    routes = [check('ip', af, 'route', 'show', 'table', 'all') for af in ('-4', '-6')]
    require(all('default' not in r and 'dev lo' in r for t in routes for r in t.splitlines()), 'routes')
    require(not check('nft', 'list', 'tables').strip(), 'existing rules')
    require(digest(Path('/usr/bin/xray').read_bytes()) == version, 'binary changed')
    for name, value in hashes.items():
        require(digest(Path('/lab', name).read_bytes()) == value, 'input changed')
    print(json.dumps(dict(check='isolated', ns=actual, links=links, routes=routes, mounts=mounts,
                          env_keys=sorted(os.environ), sources=hashes, xray=version,
                          version=check('xray', 'version').splitlines()[0],
                          nft=check('nft', '--version').strip())), flush=True)
    suite = next((f for f in ('xray_boot_guard.py', 'xray_primaries.py') if f in hashes),
                 'xray_outlets.py')
    sys.argv = ['/lab/' + suite, '-v']
    runpy.run_path(sys.argv[0], run_name='__main__', init_globals={'private_ns': actual})


if __name__ == '__main__':
    if len(sys.argv) == 2:
        launch(Path(sys.argv[1]))
    elif len(sys.argv) == 3 and sys.argv[1] == '--primaries':
        launch(Path(sys.argv[2]), primaries=True)
    elif len(sys.argv) == 3 and sys.argv[1] == '--boot':
        launch(Path(sys.argv[2]), boot=True)
    elif len(sys.argv) == 5 and sys.argv[1] == '--inside':
        inside(json.loads(sys.argv[2]), json.loads(sys.argv[3]), sys.argv[4])
    else:
        raise SystemExit('usage: python3 -IBS tests/run_xray_outlets.py [--primaries|--boot] /path/to/xray')
