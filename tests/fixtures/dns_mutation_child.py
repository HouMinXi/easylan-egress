"""Run the installed generated helper without losing its native module identity."""

import hashlib
import json
import os
import runpy
import sys
import uuid
from pathlib import Path


def main():
    args = sys.argv[1:]
    target = Path(args[2]) if len(args) >= 3 else Path('/')
    installed = Path('/usr/local/lib/surflare/dns_transition.py')
    if args[:2] != ['-I', '-B'] or target != installed.resolve():
        os.execv(sys.executable, [sys.executable, *args])
    from mutmut.configuration import config
    from mutmut.mutation.trampoline import get_mutant_under_test
    from mutmut.state import state

    # Load the mirrored configuration before returning to the CLI working dir.
    cwd = Path.cwd()
    os.chdir('/repo')
    try:
        config()
    finally:
        os.chdir(cwd)
    selector = get_mutant_under_test()
    sys.argv = args[2:]
    status = 1
    namespace = {}
    try:
        namespace = runpy.run_path(str(target), run_name='router.lib.dns_transition')
        status = namespace['main']()
        return status
    finally:
        receipt = {
            'selector': selector, 'executable': sys.executable,
            'module': namespace.get('__name__'), 'pid': os.getpid(),
            'source_sha256': hashlib.sha256(Path(target).read_bytes()).hexdigest(),
            'hits': sorted(state()._stats), 'exit_code': status,
        }
        out = Path(os.environ['DNS_MUTATION_RECEIPTS']) / (uuid.uuid4().hex + '.json')
        with out.open('x') as stream:
            json.dump(receipt, stream, indent=2)
            stream.write('\n')


if __name__ == '__main__':
    raise SystemExit(main())
