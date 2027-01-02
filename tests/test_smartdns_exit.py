#!/usr/bin/env python3
"""Exercise the shipped DNS observation function against controlled replies."""

from pathlib import Path
import re
import shlex
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "router/zoro-exit"

# Public fixture only; its private key is not retained.
TEST_CA = b"""-----BEGIN CERTIFICATE-----
MIIDADCCAeigAwIBAgIUB4HQbbRTjzS2K2SrX+phX1z9TZMwDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUc2VsZWN0ZWQtZG5zLWZpeHR1cmUwIBcNMjYxMjA5MTgx
NjEzWhgPMjEyNjExMTUxODE2MTNaMB8xHTAbBgNVBAMMFHNlbGVjdGVkLWRucy1m
aXh0dXJlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4s1rfCh5kg49
/LxH5nC3VLfHMblFNyaT8oxtWZ7CCRmWCvxkz0VBgroN8sBvMK82FkXC4q0ZqQZK
o+iXcL9StNH/z3BiK1gti2QzNS5DZ7jJZlSJtHP+LOzlpRibaU8MrZ7G4Abs+wfS
j0DjuBN1sUyAM6i6moU4JhAkkJaQ2k1Ti2ZeTgWipaMk15x7E9acHlVXF1VLmojC
JWqeyTZUOUkQEsCJY4RNYoumC5QdYUqj7YqQVtB1bt+DDu0EkNPXnUpIZu3lHSA3
FdKm9xGSp+5bVoGYdH7BZM7u6OoP/Vcj/9MvYfGeoxVIr3vonIvqnCL4INoBkX3v
yALxBBKQ3wIDAQABozIwMDAdBgNVHQ4EFgQUordavwB2h9hzoSA5Jfr3oq56fbEw
DwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAYBhQhTsckAwSXOdV
64/AZzxyYWQ3k6V1aNdiK1NDpGmvr0YIATMaUpW0vShatVj9lODqr4pV+YpDH4ZU
fPyflfxIJ0rP8usVgkikyigRaQuy6b3qp5a8PZlpdWz9wj8nA5Um99hQJfxgECj7
1l3cpb5FUrVEScRD8zU7VbZkecGyYbUc++4Ozd112XBGx93+PlfkRFnyjNnQa7eY
Q07f/C229DHq103yXUDUHuWJ2nz0Pa3ass52ovAbPC/iavuispbhJrUjx2d7UU8F
dU/zJDlAb1ZtHgcSaZWOTbkTwtJJQUmhmGcshyxzWrMLxUMl0owhnFiJKKOOjS3P
oQXs1A==
-----END CERTIFICATE-----
"""


def qname(name):
    return (
        b"".join(
            bytes([len(part)]) + part.encode("ascii")
            for part in name.split(".")
        )
        + b"\0"
    )


class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        self.server.seen.append(query)
        mode = getattr(self.server, "modes_by_question", {}).get(
            query[12:], self.server.mode
        )
        if mode == "silent":
            return
        rcode = {"nxdomain": 3, "servfail": 2, "refused": 5}.get(mode, 0)
        answers = 0
        records = b""
        if mode == "large":
            answers = 300
            records = (
                b"\xc0\x0c"
                + struct.pack(">HHIH", 1, 1, 30, 4)
                + socket.inet_aton("192.0.2.80")
            ) * answers
        elif mode == "aaaa":
            answers = 1
            records = (
                b"\xc0\x0c"
                + struct.pack(">HHIH", 28, 1, 17, 16)
                + socket.inet_pton(socket.AF_INET6, "2001:db8::80")
            )
        elif mode == "positive":
            answers = 1
            records = (
                b"\xc0\x0c"
                + struct.pack(">HHIH", 1, 1, 30, 4)
                + socket.inet_aton("192.0.2.80")
            )
        elif mode == "cname":
            target = qname("alias.example")
            cname = (
                b"\xc0\x0c"
                + struct.pack(">HHIH", 5, 1, 30, len(target))
                + target
            )
            address = (
                target
                + struct.pack(">HHIH", 1, 1, 30, 4)
                + socket.inet_aton("192.0.2.81")
            )
            answers = 2
            records = cname + address
        tid = (
            query[:2]
            if mode != "wrong-id"
            else bytes([query[0] ^ 1, query[1]])
        )
        response = tid + struct.pack(">5H", 0x8180 | rcode, 1, answers, 0, 0)
        sock.sendto(response + query[12:] + records, self.client_address)


class ResolverServer(socketserver.UDPServer):
    allow_reuse_address = True

    def __init__(self, address, handler):
        self.seen = []
        self.mode = "positive"
        self.modes_by_question = {}
        super().__init__(address, handler)


class ProbeWireSemantics(unittest.TestCase):
    def test_actual_probe_accepts_positive_answers_not_negative_rcodes(self):
        source = SOURCE.read_text(encoding="utf-8")
        blocks = re.findall(r"^probe_dns\(\) \{\n.*?^\}", source, re.M | re.S)
        self.assertEqual(len(blocks), 1)
        cases = [
            ("positive", 0),
            ("large", 0),
            ("cname", 0),
            ("nxdomain", 2),
            ("servfail", 2),
            ("nodata", 2),
            ("wrong-id", 1),
            ("silent", 1),
        ]
        with tempfile.TemporaryDirectory(prefix="zoro-dns-wire-") as td:
            with ResolverServer(("127.0.0.1", 0), Resolver) as server:
                probe_port = server.server_address[1]
                thread = threading.Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                )
                thread.start()
                try:
                    for mode, expected_rc in cases:
                        with self.subTest(mode=mode):
                            server.mode = mode
                            script = (
                                blocks[0]
                                + "\n"
                                + "DNSPY=/usr/bin/python3\n"
                                + "DNS_PROBE_ADDR=127.0.0.1\n"
                                + f"DNS_PROBE_PORT={probe_port}\n"
                                + "DNS_HELPER="
                                + shlex.quote(
                                    str(ROOT / "router/lib/smartdns_exit.py")
                                )
                                + "\n"
                                + "probe_dns\n"
                                + "rc=$?\n"
                                + "printf 'sent=%s\\n' \"$_probe_ran\"\n"
                                + 'exit "$rc"\n'
                            )
                            env = {
                                "PATH": "/usr/bin:/bin",
                                "HOME": td,
                                "TMPDIR": td,
                            }
                            before = len(server.seen)
                            result = subprocess.run(
                                ["/bin/bash", "-c", script],
                                env=env,
                                capture_output=True,
                                text=True,
                                timeout=10,
                            )
                            self.assertEqual(
                                len(server.seen), before + 1, result.stderr
                            )
                            self.assertEqual(result.stdout, "sent=1\n", mode)
                            self.assertEqual(list(Path(td).iterdir()), [])
                            query = server.seen[-1]
                            self.assertEqual(query[4:6], b"\0\1")
                            self.assertEqual(
                                query[12:],
                                qname("cloudflare.com") + b"\0\x01\0\x01",
                            )
                            self.assertEqual(
                                result.returncode,
                                expected_rc,
                                f"{mode}: stderr={result.stderr}",
                            )
                            print(
                                f"wire case={mode} rc={result.returncode} "
                                f"sent=1 expected={expected_rc}",
                                flush=True,
                            )
                finally:
                    server.shutdown()
                    thread.join(2)
        self.assertEqual(SOURCE.read_text(encoding="utf-8"), source)

    def test_check_reports_negative_wire_replies_as_measured_failures(self):
        source = SOURCE.read_text()
        names = ("probe_dns", "dns_probe_report", "do_check", "_do_check")
        blocks = []
        for name in names:
            found = re.findall(
                r"^" + re.escape(name) + r"\(\) \{\n.*?^\}",
                source,
                re.M | re.S,
            )
            self.assertEqual(len(found), 1, name)
            blocks.append(found[0])
        with tempfile.TemporaryDirectory(prefix="dns-check-wire-") as tmp:
            with ResolverServer(("127.0.0.1", 0), Resolver) as server:
                worker = threading.Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                )
                worker.start()
                try:
                    for mode, expected, rc in (
                        ("positive", "ok", 0),
                        ("cname", "ok", 0),
                        ("nxdomain", "fail", 1),
                        ("servfail", "fail", 1),
                        ("nodata", "fail", 1),
                    ):
                        with self.subTest(mode=mode):
                            server.mode = mode
                            script = "\n".join(blocks) + """
inspect_zoro_state() { _snapshot_chains=4; _snapshot_preserved=0; }
rule_handles() { echo 7; }
surflare_handle() { echo 8; }
data_rule_ready() { return 0; }
data_anchor() { echo 8; }
dns_state() { echo ok; }
route_ok() { return 0; }
xray_up() { return 0; }
probe_once() { _probe_code=204; _probe_curl_exit=0; return 0; }
do_check
"""
                            before = len(server.seen)
                            result = subprocess.run(
                                ["/bin/bash", "-c", script],
                                env={
                                    "PATH": "/usr/bin:/bin",
                                    "HOME": tmp,
                                    "TMPDIR": tmp,
                                    "DNSPY": "/usr/bin/python3",
                                    "DNS_HELPER": str(
                                        ROOT / "router/lib/smartdns_exit.py"
                                    ),
                                    "DNS_PROBE_ADDR": "127.0.0.1",
                                    "DNS_PROBE_PORT": str(
                                        server.server_address[1]
                                    ),
                                },
                                capture_output=True,
                                text=True,
                                timeout=10,
                            )
                            self.assertEqual(len(server.seen), before + 1)
                            self.assertEqual(
                                result.returncode, rc, result.stderr
                            )
                            lines = result.stdout.splitlines()
                            self.assertEqual(
                                [
                                    s for s in lines
                                    if s.startswith("probe_dns=")
                                ],
                                ["probe_dns=" + expected],
                            )
                            self.assertNotIn(
                                "probe_dns_reason=probe-error", lines
                            )
                            self.assertIn("probe_dns_egress=unverified", lines)
                            self.assertIn("dns_lan=not-checked", lines)
                finally:
                    server.shutdown()
                    worker.join(2)

    def test_probe_subprocess_failure_preserves_sent_classification(self):
        block = re.findall(
            r"^probe_dns\(\) \{\n.*?^\}", SOURCE.read_text(), re.M | re.S
        )
        self.assertEqual(len(block), 1)
        with tempfile.TemporaryDirectory(prefix="dns-child-outcomes-") as tmp:
            root = Path(tmp)
            helper = root / "helper.py"
            for sent, failure, expected in [
                (False, "exit", 3),
                (True, "exit", 1),
                (False, "exit126", 3),
                (True, "exit126", 1),
                (False, "exit127", 3),
                (True, "exit127", 1),
                (False, "signal", 3),
                (True, "signal", 1),
                (True, "timeout", 1),
            ]:
                with self.subTest(sent=sent, failure=failure):
                    body = (
                        'import os, signal, sys, time\n'
                        'from pathlib import Path\n'
                    )
                    if sent:
                        body += "Path(sys.argv[-1]).write_text('sent')\n"
                    body += {
                        "exit": "sys.exit(9)\n",
                        "exit126": "sys.exit(126)\n",
                        "exit127": "sys.exit(127)\n",
                        "signal": "os.kill(os.getpid(), signal.SIGTERM)\n",
                        "timeout": "time.sleep(20)\n",
                    }[failure]
                    helper.write_text(body)
                    script = (
                        block[0] + "\nprobe_dns\nrc=$?\n"
                        'printf \'rc=%s sent=%s\\n\' "$rc" "$_probe_ran"\n'
                    )
                    result = subprocess.run(
                        ["/bin/bash", "-c", script],
                        env={
                            "PATH": "/usr/bin:/bin",
                            "HOME": tmp,
                            "TMPDIR": tmp,
                            "DNSPY": "/usr/bin/python3",
                            "DNS_HELPER": str(helper),
                            "DNS_PROBE_ADDR": "127.0.0.1",
                        },
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        result.stdout, f"rc={expected} sent={int(sent)}\n"
                    )
                    self.assertEqual(
                        sorted(p.name for p in root.iterdir()), ["helper.py"]
                    )


class SharedParser(unittest.TestCase):
    def test_shared_parser_returns_answer_metadata_and_header_failures(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "smartdns_exit", ROOT / "router/lib/smartdns_exit.py"
        )
        if spec is None or spec.loader is None:
            self.fail("cannot load DNS helper")
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        question = qname("example.com") + struct.pack(">HH", 1, 1)
        alias = qname("alias.example")
        records = (
            b"\xc0\x0c"
            + struct.pack(">HHIH", 5, 1, 7, len(alias))
            + alias
            + alias
            + struct.pack(">HHIH", 1, 1, 23, 4)
            + socket.inet_aton("192.0.2.81")
        )
        packet = (
            struct.pack(">6H", 42, 0x8180, 1, 2, 0, 0) + question + records
        )
        self.assertEqual(
            helper.parse_dns_response(packet, 42, "example.com", "A"),
            {
                "ok": True,
                "rcode": 0,
                "tc": False,
                "addresses": ["192.0.2.81"],
                "cnames": ["alias.example"],
                "min_ttl": 23,
                "error": "",
            },
        )
        for flags, count, error, tc, rcode in [
            (0x8380, 2, "dns_error_or_empty_answer", True, 0),
            (0x8182, 0, "dns_error_or_empty_answer", False, 2),
            (0x8183, 0, "dns_error_or_empty_answer", False, 3),
            (0x8180, 0, "dns_error_or_empty_answer", False, 0),
        ]:
            with self.subTest(flags=flags, count=count):
                response = (
                    struct.pack(">6H", 42, flags, 1, count, 0, 0)
                    + question
                    + records
                )
                self.assertEqual(
                    helper.parse_dns_response(
                        response, 42, "example.com", "A"
                    ),
                    {
                        "ok": False,
                        "rcode": rcode,
                        "tc": tc,
                        "addresses": [],
                        "cnames": [],
                        "min_ttl": None,
                        "error": error,
                    },
                )
        with ResolverServer(("127.0.0.1", 0), Resolver) as server:
            server.mode = "aaaa"
            worker = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
            )
            worker.start()
            try:
                value = helper.probe_udp(
                    "127.0.0.1",
                    server.server_address[1],
                    "example.com",
                    "AAAA",
                    1,
                )
                self.assertEqual(
                    value,
                    {
                        "ok": True,
                        "rcode": 0,
                        "tc": False,
                        "addresses": ["2001:db8::80"],
                        "cnames": [],
                        "min_ttl": 17,
                        "error": "",
                    },
                )
                self.assertEqual(
                    server.seen[-1][12:],
                    qname("example.com") + struct.pack(">HH", 28, 1),
                )
            finally:
                server.shutdown()
                worker.join(2)

    def test_shared_parser_retains_watchdog_wire_boundaries(self):
        import importlib.util

        def load(name, path):
            spec = importlib.util.spec_from_file_location(name, path)
            if spec is None or spec.loader is None:
                raise RuntimeError("cannot load DNS fixture")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module

        helper = load("smartdns_exit", ROOT / "router/lib/smartdns_exit.py")
        fixture = load(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        positive = {
            "literal-owner",
            "uppercase-owner",
            "cname",
            "cname-reversed",
            "cname-chain",
            "cname-pointer-chain",
            "name-255",
            "answer-count-two-complete",
            "answer-count-one-complete",
        }
        negative = {
            "unrelated-owner",
            "root-owner",
            "mid-label-pointer",
            "header-pointer",
            "self-pointer",
            "reserved-label",
            "cname-only",
            "cname-unrelated",
            "cname-loop",
            "cname-bad-target",
            "cname-trailing-data",
            "cname-conflict",
            "cname-with-address",
            "declared-second-short",
            "short-owner",
            "short-pointer",
            "short-record-header",
            "oversized-label",
            "name-256",
            "answer-count-zero",
            "answer-count-max-short",
            "answer-count-two-short",
        }
        for mode in sorted(positive | negative):
            with self.subTest(mode=mode):
                count, records = fixture.answer_records(mode)
                packet = struct.pack(">6H", 42, 0x8180, 1, count, 0, 0)
                packet += fixture.QUESTION + records
                result = helper.parse_dns_response(
                    packet, 42, "example.com", "A"
                )
                self.assertEqual(
                    result["ok"], mode in positive, (mode, result)
                )


class ControllerSelection(unittest.TestCase):
    def test_cli_and_controller_share_the_full_session_intent_matrix(self):
        cli = SOURCE.read_text()
        daemon = (ROOT / "surflare_watchdog.sh").read_text()
        mapping = re.findall(
            r"^dns_mode_for_request\(\) \{\n.*?^\}", cli, re.M | re.S
        )
        control = re.findall(
            r"^_smartdns_exit_mode\(\) \{\n.*?^\}", daemon, re.M | re.S
        )
        self.assertEqual(len(mapping), 1)
        self.assertEqual(len(control), 1)
        with tempfile.TemporaryDirectory(prefix="dns-mode-matrix-") as tmp:
            state = Path(tmp) / "request"
            for session, request, expected in [
                ("surflare", "on", "zoro"),
                ("retired", "on", "zoro"),
                ("surflare", "off", "surflare"),
                ("surflare", "unset", "surflare"),
                ("retired", "off", "blocked"),
                ("retired", "unset", "blocked"),
                ("unknown", "on", None),
                ("retired", "bogus", None),
            ]:
                with self.subTest(session=session, request=request):
                    state.unlink(missing_ok=True)
                    if request != "unset":
                        state.write_text(request + "\n")
                    before = state.read_bytes() if state.exists() else None
                    script = (
                        mapping[0]
                        + "\n"
                        + control[0]
                        + (
                            "\nsession_mode() { printf '%s\\n"
                            '\' "$SESSION_MODE"; }\n'
                        )
                        + 'dns_mode_for_request "$REQUEST"\ncli=$?\n'
                        + "_smartdns_exit_mode\ncontroller=$?\n"
                        + 'printf \'rc=%s:%s\\n\' "$cli" "$controller"\n'
                    )
                    result = subprocess.run(
                        ["/bin/bash", "-c", script],
                        env={
                            "PATH": "/usr/bin:/bin",
                            "HOME": tmp,
                            "ZORO_STATE_FILE": str(state),
                            "SESSION_MODE": session,
                            "REQUEST": request,
                        },
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        result.stdout,
                        f"{expected}\n{expected}\nrc=0:0\n"
                        if expected
                        else "rc=3:3\n",
                    )
                    self.assertEqual(
                        state.read_bytes() if state.exists() else None, before
                    )

    def test_managed_probes_measure_domestic_and_blocked_foreign_answers(self):
        daemon = (ROOT / "surflare_watchdog.sh").read_text()
        definitions = []
        for name in ("_smartdns_probe", "_smartdns_probe_with_fallback"):
            matches = re.findall(
                r"^" + name + r"\(\) \{\n.*?^\}", daemon, re.M | re.S
            )
            self.assertEqual(len(matches), 1)
            definitions.append(matches[0])
        with ResolverServer(("127.0.0.1", 0), Resolver) as server:
            worker = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
            )
            worker.start()
            try:
                for target, answer, health, expected, fallback in [
                    ("blocked", "servfail", "OK", 0, 0),
                    ("blocked", "refused", "OK", 0, 0),
                    ("blocked", "positive", "OK", 2, 0),
                    ("blocked", "nxdomain", "OK", 2, 0),
                    ("blocked", "silent", "OK", 1, 0),
                    ("zoro", "positive", "OK", 0, 0),
                    ("zoro", "servfail", "OK", 2, 0),
                    ("zoro", "servfail", "PROXY_BROKEN", 0, 1),
                ]:
                    with self.subTest(
                        target=target, answer=answer, health=health
                    ):
                        domestic = qname("domestic.fixture") + b"\0\x01\0\x01"
                        foreign = qname("foreign.fixture") + b"\0\x01\0\x01"
                        server.modes_by_question = {
                            domestic: "positive",
                            foreign: answer,
                        }
                        before = len(server.seen)
                        script = (
                            "\n".join(definitions)
                            + (
                                '\nlog() { :; }\n'
                                '_smartdns_probe_with_fallback "$HEALTH"\n'
                            )
                            + (
                                "rc=$?\nprintf 'rc=%s fallback=%s\\n"
                                '\' "$rc" "$_SMARTDNS_USED_DOMESTIC_FB"\n'
                            )
                        )
                        result = subprocess.run(
                            ["/bin/bash", "-c", script],
                            env={
                                "PATH": "/usr/bin:/bin",
                                "HOME": "/tmp",
                                "_SMARTDNS_MANAGED": "1",
                                "_SMARTDNS_TARGET_MODE": target,
                                "_SMARTDNS_TRANSACTION_DEADLINE": "30",
                                "SMARTDNS_PORT": str(server.server_address[1]),
                                "SMARTDNS_DOMESTIC_PROBE_DOMAIN": (
                                    'domestic.fixture'
                                ),
                                "SMARTDNS_FOREIGN_PROBE_DOMAIN": (
                                    'foreign.fixture'
                                ),
                                "SMARTDNS_EXIT_HELPER": str(
                                    ROOT / "router/lib/smartdns_exit.py"
                                ),
                                "HEALTH": health,
                            },
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(
                            result.stdout,
                            f"rc={expected} fallback={fallback}\n",
                        )
                        self.assertEqual(
                            [q[12:] for q in server.seen[before:]],
                            [domestic, foreign],
                        )
            finally:
                server.shutdown()
                worker.join(2)

    def test_both_zoro_verdict_consumers_hand_dns_back_without_paging(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = (ROOT / "surflare_watchdog.sh").read_text()
        body = module.function(source, "_zoro_mode_loss_alert")
        with tempfile.TemporaryDirectory(prefix="sdns-handoff-") as tmp:
            td = Path(tmp)
            tool = td / "zoro"
            tool.write_text((
                '#!/bin/bash\ncase "$1" in\nstatus) printf \'mode=lost\\n'
                'dns=missing\\nroute=ok\\norder=missing\\n'
                "xray_listening=yes\\n'; exit 1 ;;\nensure)\n"
                '    if [ "$HANDOFF" = repair ]; then\n'
                "        printf 'health=deferred\\nreason=xray\\n'; exit 4\n"
                "    fi ;;\nesac\nprintf 'health=deferred\\nreason=dns\\n'\n"
                'exit 4\n'
            ))
            tool.chmod(0o755)
            for handoff in ("ensure", "repair"):
                with self.subTest(handoff=handoff):
                    case = td / handoff
                    case.mkdir()
                    (case / "state").write_text("on\n")
                    (case / "zoro_busy.count").write_text("lock 19\n")
                    script = (
                        body
                        + """
log() { printf '%s\\n' "$*"; }
_deliver_alert() { printf 'UNEXPECTED-PAGE\\n'; }
_zoro_mode_loss_alert
wait
"""
                    )
                    result = subprocess.run(
                        ["/bin/bash", "-c", script],
                        env={
                            "PATH": "/usr/bin:/bin",
                            "HOME": tmp,
                            "ZORO_STATE_FILE": str(case / "state"),
                            "ZORO_ALERT_STAMP_DIR": str(case),
                            "ZORO_EXIT_BIN": str(tool),
                            "HANDOFF": handoff,
                        },
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("DNS handoff", result.stdout)
                    self.assertNotIn("UNEXPECTED-PAGE", result.stdout)
                    self.assertFalse(
                        (case / "zoro_mode_restore.stamp").exists()
                    )
                    self.assertFalse((case / "zoro_busy.count").exists())

    def test_pending_activation_uses_recovery_budget_and_separate_refusal_page(
        self,
    ):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        with tempfile.TemporaryDirectory(
            prefix="sdns-budget-selection-"
        ) as tmp:
            td = Path(tmp)
            ca = td / "ca.pem"
            ca.write_bytes(TEST_CA)
            prelude = fixture.harness_prelude(td, 6053)
            conf = td / "etc_smartdns"
            (conf / "custom.conf").write_text(
                f"conf-file {conf}/selected-exit.conf\n"
            )
            events = td / "events"
            script = (
                prelude
                + (
                    '\nSESSION_MODE=surflare\nZORO_STATE_FILE='
                    f"{shlex.quote(str(td / 'request'))}"
                    '\nSURFLARE_NFT_LOCK='
                    f"{shlex.quote(str(td / 'switch.lock'))}"
                    '\nSMARTDNS_CA_FILE='
                    f'{shlex.quote(str(ca))}'
                    '\n_smartdns_live_identities() { echo 200:77; }\n'
                    '_smartdns_probe() { return 0; }\n'
                    '_smartdns_probe_with_fallback() { '
                    '_SMARTDNS_USED_DOMESTIC_FB=0; return 0; }\n'
                    "_smartdns_bounce_and_flush() {\n    printf 'bounce\\n' >>"
                    f'{shlex.quote(str(events))}'
                    '\n    _SMARTDNS_LAST_POST_IDS=200:77\n'
                    '    _SMARTDNS_LAST_POST_RC=2\n    return 1\n}\n'
                    'printf \'on\\n\' >"$ZORO_STATE_FILE"\n'
                    '# Invalid configuration refuses without consuming any '
                    "attempt.\nprintf 'server 8.8.8.8\\n"
                    '\' >>"$SMARTDNS_CONF_DIR/custom.conf"\n'
                    'rc=0; _manage_smartdns OK || rc=$?\n'
                    "printf 'refused=%s attempts=%s\\n"
                    '\' "$rc" "$_smartdns_episode_attempts"\n'
                    'sed -i \'$d\' "$SMARTDNS_CONF_DIR/custom.conf"\n'
                    'for i in 1 2 3 4; do _manage_smartdns OK || true; done\n'
                    "wait\nprintf 'attempts=%s exhausted=%s\\n"
                    '\' "$_smartdns_episode_attempts" '
                    '"$_smartdns_budget_exhausted"\n'
                )
            )
            result = fixture.run_shell(script)
            self.assertEqual(
                result.returncode, 0, result.stdout + result.stderr
            )
            self.assertIn("refused=3 attempts=0", result.stdout)
            self.assertIn("attempts=3 exhausted=1", result.stdout)
            self.assertEqual(events.read_text().splitlines(), ["bounce"] * 3)
            self.assertEqual(
                result.stdout.count(
                    "alert:SmartDNS configuration/activation refused"
                ),
                1,
            )
            self.assertEqual(
                result.stdout.count(
                    "alert:SmartDNS recovery budget exhausted"
                ),
                1,
            )
            self.assertFalse((td / "state/activation.json").exists())

    def test_stable_preflight_refusal_does_not_become_pending_activation(
        self,
    ):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        for cause in (
            "uci_disabled", "invalid_uci_port", "missing_rendered_bind"
        ):
            with self.subTest(cause=cause):
                with tempfile.TemporaryDirectory(
                    prefix="sdns-refused-"
                ) as tmp:
                    td = Path(tmp)
                    prelude = fixture.harness_prelude(td, 6053)
                    conf = td / "etc_smartdns"
                    (conf / "custom.conf").write_text(
                        f"conf-file {conf}/selected-exit.conf\n"
                    )
                    ca = td / "ca.pem"
                    ca.write_bytes(TEST_CA)
                    state = td / "state"
                    state.mkdir()
                    receipt = state / "activation.json"
                    receipt.write_text("preserve-before-refusal\n")
                    (td / "request").write_text("on\n")
                    setup = prelude + f"""
SESSION_MODE=surflare
ZORO_STATE_FILE={shlex.quote(str(td / "request"))}
SURFLARE_NFT_LOCK={shlex.quote(str(td / "switch.lock"))}
SMARTDNS_CA_FILE={shlex.quote(str(ca))}
_smartdns_exit_ctl prepare zoro || exit 90
"""
                    seeded = fixture.run_shell(setup)
                    self.assertEqual(seeded.returncode, 0, seeded.stderr)
                    if cause == "missing_rendered_bind":
                        (td / "var_smartdns.conf").write_text(
                            f"conf-file {conf}/custom.conf\n"
                        )
                    else:
                        value = (
                            "enabled '0'"
                            if cause == "uci_disabled"
                            else "port '0'"
                        )
                        (td / "etc_config_smartdns").write_text(
                            f"config smartdns\n option {value}\n"
                        )
                    protected = {
                        p: p.read_bytes()
                        for p in (
                            receipt,
                            conf / "selected-exit.conf",
                            td / "etc_config_smartdns",
                            td / "var_smartdns.conf",
                        )
                    }
                    events = td / "events"
                    script = setup.rsplit("_smartdns_exit_ctl prepare", 1)[0]
                    script += (
                        '\n_smartdns_live_identities() { echo 200:77; }\n'
                        '_smartdns_probe() { return 0; }\n'
                        '_smartdns_probe_with_fallback() { return 0; }\n'
                        '_smartdns_bounce_and_flush() { echo bounce >>'
                        f'{shlex.quote(str(events))}'
                        '; }\n_smartdns_misses=1\n'
                        '_smartdns_episode_attempts=1\n'
                        '_SMARTDNS_RECOVERY_TIMES=10000\nfor i in 1 2; do\n   '
                        ' rc=0; _manage_smartdns OK || rc=$?\n    printf '
                        '\'rc=%s misses=%s attempts=%s times=%s\\n\' "$rc"    '
                        '     "$_smartdns_misses" '
                        '"$_smartdns_episode_attempts" '
                        '"$_SMARTDNS_RECOVERY_TIMES"\ndone\nwait\n'
                    )
                    result = fixture.run_shell(script)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        result.stdout.count(
                            "rc=3 misses=1 attempts=1 times=10000"
                        ),
                        2,
                        result.stdout,
                    )
                    self.assertIn(cause, result.stdout)
                    self.assertEqual(
                        result.stdout.count(
                            "alert:SmartDNS configuration/activation refused"
                        ),
                        1,
                        result.stdout,
                    )
                    self.assertNotIn(
                        "recovery budget exhausted", result.stdout
                    )
                    self.assertFalse(events.exists())
                    self.assertEqual(
                        {p: p.read_bytes() for p in protected}, protected
                    )

    def test_healthy_again_dnsmasq_restart_keeps_the_managed_ten_second_cap(
        self,
    ):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        for supplied, expected in (("999", "10"), ("0", "10"), ("7", "7")):
            with self.subTest(supplied=supplied):
                with tempfile.TemporaryDirectory(
                    prefix="sdns-flush-cap-"
                ) as tmp:
                    td = Path(tmp)
                    prelude = fixture.harness_prelude(td, 6053)
                    init = td / "init_dnsmasq.sh"
                    init.write_text("#!/bin/sh\nexit 0\n")
                    init.chmod(0o755)
                    events = td / "events"
                    result = fixture.run_shell(prelude + f"""
_SMARTDNS_MANAGED=1
_SMARTDNS_TARGET_MODE=zoro
_SMARTDNS_ACTIVATION_PENDING=0
_SMARTDNS_TRANSACTION_DEADLINE=$((SECONDS + 150))
DNSMASQ_INIT_TIMEOUT={supplied}
_smartdns_episode_attempts=1
_smartdns_live_identities() {{ echo 200:77; }}
_smartdns_probe() {{ return 0; }}
_smartdns_probe_with_fallback() {{ return 0; }}
_smartdns_config_ctl() {{ return 0; }}
timeout() {{ printf '%s\\n' "$*" >>{shlex.quote(str(events))}; return 0; }}
_manage_smartdns_body OK
""")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        events.read_text().splitlines(),
                        [f"-k 1 {expected} {init} restart"],
                    )

    def test_managed_recovery_records_activation_only_after_real_lifecycle(
        self,
    ):
        import importlib.util
        import os

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        with tempfile.TemporaryDirectory(
            prefix="sdns-managed-lifecycle-"
        ) as tmp:
            td = Path(tmp)
            ca = td / "ca.pem"
            ca.write_bytes(TEST_CA)
            server = module.DNSServer([], default_mode="ok")
            worker = threading.Thread(
                target=server.serve_forever, args=(0.02,), daemon=True
            )
            worker.start()
            try:
                prelude = fixture.harness_prelude(td, server.server_address[1])
                conf = td / "etc_smartdns"
                (conf / "custom.conf").write_text(
                    f"conf-file {conf}/selected-exit.conf\nserve-expired no\n"
                )
                rendered = td / "var_smartdns.conf"
                argv = ["/usr/sbin/smartdns", "-f", "-c", str(rendered)]
                module.make_fake_proc_entry(
                    td / "proc", 200, argv, starttime=77
                )
                module.make_fake_proc_entry(
                    td / "next", 201, argv, starttime=88
                )
                events = td / "events"
                for name in ("smartdns", "dnsmasq"):
                    init = td / f"init_{name}.sh"
                    script = (
                        (
                            '#!/bin/bash\nprintf "'
                            f'{name}'
                            ':%s\\n" "$1" >>"'
                            f'{events}'
                            '"\nfor fd in 8 9 200; do\n'
                            '  [ ! -e "/proc/$$/fd/$fd" ] || echo "LEAK:$fd" '
                            '>>"'
                            f'{events}'
                            '"\ndone\n'
                        )
                    )
                    if name == "smartdns":
                        script += (
                            (
                                'if [ "$1" = stop ]; then rmdir "'
                                f'{td}'
                                '/proc/200" 2>/dev/null || rm "'
                                f'{td}'
                                '/proc/200/stat" "'
                                f'{td}'
                                '/proc/200/cmdline"; rmdir "'
                                f'{td}'
                                '/proc/200" 2>/dev/null || true; fi\n'
                                'if [ "$1" = start ]; then cp -r "'
                                f'{td}'
                                '/next/201" "'
                                f'{td}'
                                '/proc/"; touch "'
                                f'{rendered}'
                                '"; fi\n'
                            )
                        )
                    init.write_text(script + "exit 0\n")
                    init.chmod(0o755)
                os.utime(rendered, None)
                script = (
                    prelude
                    + f"""
SESSION_MODE=surflare
ZORO_STATE_FILE={shlex.quote(str(td / "request"))}
SURFLARE_NFT_LOCK={shlex.quote(str(td / "switch.lock"))}
SMARTDNS_CA_FILE={shlex.quote(str(ca))}
SMARTDNS_DOMESTIC_PROBE_DOMAIN=example.com
SMARTDNS_FOREIGN_PROBE_DOMAIN=example.com
_ensure_smartdns_loader_fix() {{ :; }}
printf 'on\\n' >"$ZORO_STATE_FILE"
rc=0; _manage_smartdns OK || rc=$?
printf 'first=%s attempts=%s\\n' "$rc" "$_smartdns_episode_attempts"
_smartdns_exit_ctl check zoro || exit 91
rc=0; _manage_smartdns OK || rc=$?
printf 'second=%s attempts=%s\\n' "$rc" "$_smartdns_episode_attempts"
flock -n "$SURFLARE_NFT_LOCK" true || exit 92
"""
                )
                result = fixture.run_shell(script)
                self.assertEqual(
                    result.returncode, 0, result.stdout + result.stderr
                )
                self.assertIn("first=0 attempts=0", result.stdout)
                self.assertIn("second=0 attempts=0", result.stdout)
                self.assertEqual(
                    events.read_text().splitlines(),
                    ["smartdns:stop", "smartdns:start", "dnsmasq:restart"],
                )
                import json

                receipt = json.loads(
                    (td / "state/activation.json").read_text()
                )
                self.assertEqual(receipt["processes"], "201:88")
                self.assertEqual(receipt["mode"], "zoro")
            finally:
                server.shutdown()
                worker.join(2)
                server.server_close()

    def test_failed_start_cannot_certify_activation_with_new_process(
        self,
    ):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        for entry in ("_manage_smartdns OK", "_smartdns_switch_exit zoro"):
            with self.subTest(entry=entry):
                with tempfile.TemporaryDirectory(
                    prefix="sdns-start-result-"
                ) as tmp:
                    td = Path(tmp)
                    server = module.DNSServer([], default_mode="ok")
                    worker = threading.Thread(
                        target=server.serve_forever, args=(0.02,), daemon=True
                    )
                    worker.start()
                    try:
                        prelude = fixture.harness_prelude(
                            td, server.server_address[1]
                        )
                        conf = td / "etc_smartdns"
                        (conf / "custom.conf").write_text(
                            f"conf-file {conf}/selected-exit.conf\n"
                        )
                        ca = td / "ca.pem"
                        ca.write_bytes(TEST_CA)
                        rendered = td / "var_smartdns.conf"
                        argv = [
                            "/usr/sbin/smartdns", "-f", "-c", str(rendered)
                        ]
                        module.make_fake_proc_entry(
                            td / "proc", 200, argv, starttime=77
                        )
                        module.make_fake_proc_entry(
                            td / "next", 201, argv, starttime=88
                        )
                        events = td / "events"
                        init = td / "init_smartdns.sh"
                        init.write_text((
                            '#!/bin/sh\nprintf \'smartdns:%s\\n\' "$1" >>'
                            f'{shlex.quote(str(events))}'
                            '\nif [ "$1" = stop ]; then\n    rm '
                            f"{shlex.quote(str(td / 'proc/200/stat'))}"
                            ' '
                            f"{shlex.quote(str(td / 'proc/200/cmdline'))}"
                            '\n    rmdir '
                            f"{shlex.quote(str(td / 'proc/200'))}"
                            '\nfi\nif [ "$1" = start ]; then\n    cp -r '
                            f"{shlex.quote(str(td / 'next/201'))}"
                            ' '
                            f"{shlex.quote(str(td / 'proc'))}"
                            '\n    touch '
                            f'{shlex.quote(str(rendered))}'
                            '\n    exit 9\nfi\nexit 0\n'
                        ))
                        init.chmod(0o755)
                        dnsmasq = td / "init_dnsmasq.sh"
                        dnsmasq.write_text(
                            "#!/bin/sh\nprintf 'dnsmasq:%s\\n' \"$1\" >>"
                            + shlex.quote(str(events)) + "\n"
                        )
                        dnsmasq.chmod(0o755)
                        (td / "request").write_text("on\n")
                        script = prelude + f"""
SESSION_MODE=surflare
ZORO_STATE_FILE={shlex.quote(str(td / "request"))}
SURFLARE_NFT_LOCK={shlex.quote(str(td / "switch.lock"))}
SMARTDNS_CA_FILE={shlex.quote(str(ca))}
SMARTDNS_DOMESTIC_PROBE_DOMAIN=example.com
SMARTDNS_FOREIGN_PROBE_DOMAIN=example.com
_ensure_smartdns_loader_fix() {{ :; }}
rc=0; {entry} || rc=$?
printf 'activation=%s\\n' "$rc"
"""
                        result = fixture.run_shell(script)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("activation=1", result.stdout)
                        self.assertFalse(
                            (td / "state/activation.json").exists()
                        )
                        self.assertEqual(
                            events.read_text().splitlines(),
                            ["smartdns:stop", "smartdns:start"],
                        )
                        self.assertTrue((td / "proc/201/stat").is_file())
                    finally:
                        server.shutdown()
                        worker.join(2)
                        server.server_close()

    def test_failed_stop_uses_verified_termination_before_start(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        for still_alive in (False, True):
            with self.subTest(still_alive=still_alive):
                with tempfile.TemporaryDirectory(
                    prefix="sdns-stop-result-"
                ) as tmp:
                    td = Path(tmp)
                    prelude = fixture.harness_prelude(td, 6053)
                    init = td / "init_smartdns.sh"
                    events = td / "events"
                    init.write_text(
                        "#!/bin/sh\nprintf '%s\\n' \"$1\" >>"
                        + shlex.quote(str(events))
                        + '\n[ "$1" != stop ] || exit 9\nexit 0\n'
                    )
                    init.chmod(0o755)
                    dnsmasq = td / "init_dnsmasq.sh"
                    dnsmasq.write_text("#!/bin/sh\nexit 0\n")
                    dnsmasq.chmod(0o755)
                    script = prelude + """
_SMARTDNS_MANAGED=1
_SMARTDNS_TARGET_MODE=zoro
_SMARTDNS_TRANSACTION_DEADLINE=$((SECONDS + 150))
_smartdns_exit_ctl() { return 0; }
_smartdns_live_identities() { echo 200:77; }
_smartdns_probe_with_fallback() { return 0; }
_ensure_smartdns_loader_fix() { :; }
kill() { :; }
sleep() { :; }
"""
                    script += (
                        "_smartdns_pid_still_matches() { return "
                        + ("0" if still_alive else "1") + "; }\n"
                    )
                    script += """
rc=0; _smartdns_bounce_and_flush OK || rc=$?
printf 'bounce=%s\\n' "$rc"
"""
                    result = fixture.run_shell(script)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    expected = "bounce=1" if still_alive else "bounce=0"
                    self.assertIn(expected, result.stdout)
                    self.assertEqual(
                        events.read_text().splitlines(),
                        ["stop"] if still_alive else ["stop", "start"],
                    )

    def test_managed_lock_and_expired_deadline_do_not_start_operations(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        with tempfile.TemporaryDirectory(prefix="sdns-deadline-") as tmp:
            td = Path(tmp)
            prelude = fixture.harness_prelude(td, 6053)
            (td / "etc_smartdns/custom.conf").write_text(
                f"conf-file {td}/etc_smartdns/selected-exit.conf\n"
            )
            events = td / "events"
            script = (
                prelude
                + (
                    '\nSESSION_MODE=surflare\nSURFLARE_NFT_LOCK='
                    f"{shlex.quote(str(td / 'switch.lock'))}"
                    '\nexec 9>>"$SURFLARE_NFT_LOCK"\nflock -n 9 || exit 90\n'
                    'rc=0; _manage_smartdns OK || rc=$?\n'
                    "printf 'busy=%s attempts=%s\\n"
                    '\' "$rc" "$_smartdns_episode_attempts"\nexec 9>&-\n'
                    '_SMARTDNS_MANAGED=1\n'
                    '_SMARTDNS_TRANSACTION_DEADLINE=$((SECONDS - 1))\n'
                    "rc=0; _smartdns_bounded_command 999 /bin/sh -c 'printf "
                    '"called\\n" >>"$1"\' _ '
                    f'{shlex.quote(str(events))}'
                    ' || rc=$?\nprintf \'expired=%s\\n\' "$rc"\n'
                )
            )
            result = fixture.run_shell(script)
            self.assertEqual(
                result.returncode, 0, result.stdout + result.stderr
            )
            self.assertIn("busy=4 attempts=0", result.stdout)
            self.assertIn("expired=1", result.stdout)
            self.assertFalse(events.exists())
            self.assertFalse((td / "state/activation.json").exists())

    def test_unmanaged_controller_and_pending_activation_have_no_restart(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load controller fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        source = (ROOT / "surflare_watchdog.sh").read_text()
        names = (
            "_smartdns_exit_ctl",
            "_smartdns_ensure_exit",
            "_smartdns_exit_mode",
        )
        for name in names:
            if not re.search(r"^" + name + r"\(\)", source, re.M):
                self.fail("controller selection interface missing: " + name)
        definitions = "\n".join(
            module.function(source, name) for name in names
        )
        with tempfile.TemporaryDirectory(
            prefix="sdns-controller-selection-"
        ) as tmp:
            td = Path(tmp)
            prelude = fixture.harness_prelude(td, 6053)
            state = td / "request"
            state.write_text("on\n")
            script = (
                prelude
                + "\n"
                + definitions
                + f"\nZORO_STATE_FILE={shlex.quote(str(state))}\n"
                + "SESSION_MODE=surflare\n_smartdns_exit_mode\n"
                + "_smartdns_ensure_exit zoro\n"
            )
            result = fixture.run_shell(script)
            self.assertEqual(
                result.returncode, 0, result.stdout + result.stderr
            )
            self.assertIn("zoro\n", result.stdout)
            self.assertFalse((td / "init_smartdns.sh").exists())
            conf = td / "etc_smartdns"
            (conf / "custom.conf").write_text(
                f"conf-file {conf}/selected-exit.conf\n"
            )
            ca = td / "ca.pem"
            ca.write_bytes(TEST_CA)
            pending = fixture.run_shell(
                definitions
                + "\n"
                + module.function(source, "_smartdns_config_ctl")
                + "\n_smartdns_ensure_exit zoro\n",
                env={
                    "SMARTDNS_CONF_DIR": str(conf),
                    "SMARTDNS_STATE_DIR": str(td / "state"),
                    "SMARTDNS_RENDERED_CONF": str(td / "var_smartdns.conf"),
                    "SMARTDNS_UCI_CONF": str(td / "etc_config_smartdns"),
                    "SMARTDNS_CA_FILE": str(ca),
                },
            )
            self.assertEqual(
                pending.returncode, 4, pending.stdout + pending.stderr
            )
            self.assertFalse((td / "state/activation.json").exists())


class ConfigurationRecovery(unittest.TestCase):
    def test_restore_does_not_enroll_near_names_or_parse_unowned_syntax(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        for shape in ("near-name", "unowned-quote"):
            with self.subTest(shape=shape):
                with tempfile.TemporaryDirectory(
                    prefix="sdns-restore-unowned-"
                ) as tmp:
                    td = Path(tmp)
                    prelude = fixture.harness_prelude(td, 6053)
                    conf = td / "etc_smartdns"
                    custom = conf / "custom.conf"
                    if shape == "near-name":
                        custom.write_text(
                            f"conf-file {conf}/other-selected-exit.conf\n"
                        )
                        (conf / "other-selected-exit.conf").write_text(
                            "server 223.5.5.5\n"
                        )
                    else:
                        custom.write_text("unowned-rule 'native-syntax\n")
                    original = custom.read_bytes()
                    import os

                    rendered = td / "var_smartdns.conf"
                    latest = max(p.stat().st_mtime_ns for p in conf.iterdir())
                    os.utime(rendered, ns=(latest + 1000000, latest + 1000000))
                    snapshot = fixture.run_shell(
                        prelude
                        + '\n_smartdns_config_ctl snapshot "200:77" 10000\n'
                    )
                    self.assertEqual(snapshot.returncode, 0, snapshot.stdout)
                    custom.write_bytes(original + b"# later edit\n")
                    restored = fixture.run_shell(
                        prelude.split("CLOCK=", 1)[0]
                        + module.function(
                            (ROOT / "surflare_watchdog.sh").read_text(),
                            "_smartdns_config_ctl",
                        )
                        + "\n_smartdns_config_ctl restore\n",
                        env={
                            "SMARTDNS_STATE_DIR": str(td / "state"),
                            "SMARTDNS_UCI_CONF": str(
                                td / "etc_config_smartdns"
                            ),
                            "SMARTDNS_CONF_DIR": str(conf),
                            "SMARTDNS_RENDERED_CONF": str(rendered),
                        },
                    )
                    self.assertEqual(
                        restored.returncode, 0,
                        restored.stdout + restored.stderr
                    )
                    self.assertEqual(custom.read_bytes(), original)
                    self.assertFalse((conf / "selected-exit.conf").exists())

    def test_restore_cannot_overwrite_derived_outlet_or_remove_enrollment(
        self,
    ):
        import importlib.util
        import os

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        with tempfile.TemporaryDirectory(
            prefix="sdns-restore-selection-"
        ) as td_name:
            td = Path(td_name)
            prelude = fixture.harness_prelude(td, 6053)
            conf = td / "etc_smartdns"
            custom = conf / "custom.conf"
            rendered = td / "var_smartdns.conf"
            # A valid pre-enrollment snapshot must be refused after enrollment.
            result = fixture.run_shell(
                prelude + '\n_smartdns_config_ctl snapshot "200:77" 10000\n'
            )
            self.assertEqual(
                result.returncode, 0, result.stdout + result.stderr
            )
            custom.write_text(
                "serve-expired no\n" + f"conf-file {conf}/selected-exit.conf\n"
            )
            selected = conf / "selected-exit.conf"
            selected.write_text("selected-zoro\n")
            receipt = td / "state/activation.json"
            receipt.write_text("preserve-receipt\n")
            originals = {
                p: p.read_bytes()
                for p in (custom, selected, receipt, rendered)
            }
            ctl = module.function(
                (ROOT / "surflare_watchdog.sh").read_text(),
                "_smartdns_config_ctl",
            )
            env = {
                "SMARTDNS_STATE_DIR": str(td / "state"),
                "SMARTDNS_UCI_CONF": str(td / "etc_config_smartdns"),
                "SMARTDNS_CONF_DIR": str(conf),
                "SMARTDNS_RENDERED_CONF": str(rendered),
            }
            rejected = fixture.run_shell(
                ctl + "\n_smartdns_config_ctl restore\n", env=env
            )
            self.assertEqual(
                rejected.returncode, 5, rejected.stdout + rejected.stderr
            )
            self.assertEqual({p: p.read_bytes() for p in originals}, originals)
            # Compatible snapshots exclude derived data from both restores.
            os.utime(rendered, ns=(custom.stat().st_mtime_ns + 1000000,) * 2)
            self.assertEqual(
                fixture.run_shell(
                    ctl + '\n_smartdns_config_ctl snapshot "201:88" 10001\n',
                    env=env,
                ).returncode,
                0,
            )
            custom.write_text(custom.read_text() + "# later edit\n")
            selected.write_text("selected-surflare\n")
            restored = fixture.run_shell(
                ctl + "\n_smartdns_config_ctl restore\n", env=env
            )
            self.assertEqual(
                restored.returncode, 0, restored.stdout + restored.stderr
            )
            self.assertTrue(
                selected.is_file(), "restore deleted the selected outlet"
            )
            self.assertEqual(selected.read_text(), "selected-surflare\n")
            self.assertFalse(receipt.exists())
            import tarfile

            with tarfile.open(td / "state/last-good.tar.gz") as archive:
                self.assertNotIn("conf/selected-exit.conf", archive.getnames())

    def test_legacy_archive_validates_then_ignores_the_derived_member(self):
        import hashlib
        import importlib.util
        import io
        import json
        import os
        import tarfile

        spec = importlib.util.spec_from_file_location(
            "recovery_fixture", ROOT / "tests/test_smartdns_recovery.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load recovery fixture")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.SmartDNSRecoveryTests()
        with tempfile.TemporaryDirectory(
            prefix="sdns-legacy-selection-"
        ) as tmp:
            td = Path(tmp)
            prelude = fixture.harness_prelude(td, 6053)
            conf = td / "etc_smartdns"
            custom = conf / "custom.conf"
            custom.write_text(f"conf-file {conf}/selected-exit.conf\n")
            selected = conf / "selected-exit.conf"
            selected.write_text("current-outlet\n")
            rendered = td / "var_smartdns.conf"
            stamp = custom.stat().st_mtime_ns + 1000000
            os.utime(rendered, ns=(stamp, stamp))
            saved = fixture.run_shell(
                prelude + '\n_smartdns_config_ctl snapshot "200:77" 10000\n'
            )
            self.assertEqual(saved.returncode, 0, saved.stdout + saved.stderr)
            archive_path = td / "state/last-good.tar.gz"
            meta_path = td / "state/last-good.json"
            with tarfile.open(archive_path) as archive:
                payloads = {}
                for member in archive.getmembers():
                    stream = archive.extractfile(member)
                    if stream is None:
                        self.fail("archive member has no readable payload")
                    payloads[member.name] = stream.read()
            meta = json.loads(meta_path.read_bytes())
            derived = "conf/selected-exit.conf"
            payloads[derived] = b"archived-unselected-outlet\n"
            meta["files"][derived] = {
                "sha256": hashlib.sha256(payloads[derived]).hexdigest(),
                "mode": 0o644,
                "size": len(payloads[derived]),
            }
            buffer = io.BytesIO()
            digest = hashlib.sha256()
            with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
                for name, data in sorted(payloads.items()):
                    mode = meta["files"][name]["mode"]
                    member = tarfile.TarInfo(name)
                    member.size, member.mode = len(data), mode
                    archive.addfile(member, io.BytesIO(data))
                    digest.update(f"{name}\0{len(data)}\0{mode}\0".encode())
                    digest.update(data)
            archive_path.write_bytes(buffer.getvalue())
            meta["tar_sha256"] = hashlib.sha256(buffer.getvalue()).hexdigest()
            meta["digest"] = digest.hexdigest()
            meta_path.write_text(json.dumps(meta))
            receipt = td / "state/activation.json"
            receipt.write_text("keep-until-actual-restore\n")
            ctl = module.function(
                (ROOT / "surflare_watchdog.sh").read_text(),
                "_smartdns_config_ctl",
            )
            env = {
                "SMARTDNS_STATE_DIR": str(td / "state"),
                "SMARTDNS_UCI_CONF": str(td / "etc_config_smartdns"),
                "SMARTDNS_CONF_DIR": str(conf),
                "SMARTDNS_RENDERED_CONF": str(rendered),
            }
            same = fixture.run_shell(
                ctl + "\n_smartdns_config_ctl restore\n", env=env
            )
            self.assertEqual(same.returncode, 3, same.stdout + same.stderr)
            self.assertEqual(selected.read_text(), "current-outlet\n")
            self.assertEqual(
                receipt.read_text(), "keep-until-actual-restore\n"
            )
            original_custom = custom.read_bytes()
            custom.write_bytes(original_custom + b"# changed\n")
            originals = {
                p: p.read_bytes()
                for p in (custom, selected, receipt, rendered)
            }
            meta["files"][derived]["sha256"] = "0" * 64
            meta_path.write_text(json.dumps(meta))
            bad = fixture.run_shell(
                ctl + "\n_smartdns_config_ctl restore\n", env=env
            )
            self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)
            self.assertIn("member_sha_mismatch", bad.stdout)
            self.assertEqual({p: p.read_bytes() for p in originals}, originals)
            meta["files"][derived]["sha256"] = hashlib.sha256(
                payloads[derived]
            ).hexdigest()
            meta_path.write_text(json.dumps(meta))
            restored = fixture.run_shell(
                ctl + "\n_smartdns_config_ctl restore\n", env=env
            )
            self.assertEqual(
                restored.returncode, 0, restored.stdout + restored.stderr
            )
            self.assertEqual(custom.read_bytes(), original_custom)
            self.assertEqual(selected.read_text(), "current-outlet\n")
            self.assertFalse(receipt.exists())


class SelectedExit(unittest.TestCase):
    def test_helper_ships_in_the_manifest_and_the_core_release(self):
        row = (
            "router/lib/smartdns_exit.py:"
            "/usr/local/lib/surflare/smartdns_exit.py:644"
        )
        self.assertIn(
            row,
            (ROOT / "scripts/installed-files.list").read_text().splitlines(),
        )
        deploy = (ROOT / "scripts/surflare_deploy.sh").read_text()
        keys = re.search(r"^CORE_BUNDLE_KEYS=\(\n.*?^\)", deploy, re.M | re.S)
        if keys is None:
            self.fail("core bundle key declaration missing")
        predicate = re.search(
            r"^_is_core_entry\(\) \{\n.*?^\}", deploy, re.M | re.S
        )
        if predicate is None:
            self.fail("core bundle membership predicate missing")
        result = subprocess.run(
            [
                "/bin/bash",
                "-c",
                keys.group()
                + "\n"
                + predicate.group()
                + "\n_is_core_entry router/lib/smartdns_exit.py\n",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def setUp(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "smartdns_exit", ROOT / "router/lib/smartdns_exit.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load selected DNS helper")
        self.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.helper)
        self.tmp = tempfile.TemporaryDirectory(prefix="selected-dns-")
        self.addCleanup(self.tmp.cleanup)
        self.conf = Path(self.tmp.name) / "conf"
        self.conf.mkdir()
        self.ca = Path(self.tmp.name) / "ca.pem"
        self.ca.write_bytes(TEST_CA)
        self.custom = self.conf / "custom.conf"
        self.custom.write_text(
            "serve-expired no\n"
            "server 223.5.5.5 -group domestic -exclude-default-group\n"
        )

    def enroll(self):
        with self.custom.open("a") as stream:
            stream.write(f"conf-file {self.conf}/selected-exit.conf\n")

    def test_unmanaged_is_a_true_noop(self):
        before = self.custom.read_bytes()
        self.assertEqual(
            self.helper.prepare(self.conf, "zoro", self.ca), "unmanaged"
        )
        self.assertEqual(self.custom.read_bytes(), before)
        self.assertFalse((self.conf / "selected-exit.conf").exists())

    def test_render_pins_two_tls_names_to_the_selected_socks_port(self):
        for mode, port in [("zoro", 7890), ("surflare", 10808)]:
            with self.subTest(mode=mode):
                text = self.helper.render(mode, str(self.ca)).decode()
                self.assertIn(
                    f"socks5://127.0.0.1:{port} -name selected", text
                )
                self.assertIn(
                    "https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1",
                    text,
                )
                self.assertIn(
                    "https://dns.google/dns-query -host-ip 8.8.8.8", text
                )
                self.assertEqual(text.count("-proxy selected"), 2)
                self.assertNotIn("-no-check-certificate", text)
        blocked = self.helper.render("blocked", str(self.ca)).decode()
        self.assertNotIn("server-https", blocked)
        self.assertNotIn("proxy-server", blocked)
        self.assertIn("serve-expired no", blocked)

    def dual_model(self):
        return {
            "policy_epoch": 7,
            "pins": {
                "first": {"exit": "dmit", "labels": ["fixed_b"]},
                "second": {"exit": "zoro", "labels": ["fixed_a"]},
            },
            "protected_domains": {
                "fixed_a": ["alpha.example"],
                "fixed_b": ["beta.example", "app.example"],
            },
            "diversion": {"state": "NONE"},
            "overrides": [],
        }

    def test_dual_pins_survive_diversion(self):
        model = self.dual_model()
        self.assertTrue(callable(getattr(self.helper, "render_dual", None)),
                        "a single selected proxy cannot represent both pins")
        pins = ["nameserver /alpha.example/pin_zoro",
                "nameserver /app.example/pin_dmit",
                "nameserver /beta.example/pin_dmit"]
        for state, target in [("NONE", "zoro"), ("ACTIVE", "dmit"),
                              ("DIVERT_HOLD", "dmit")]:
            with self.subTest(state=state):
                model["diversion"]["state"] = state
                data = self.helper.render_dual(model, str(self.ca))
                lines = data.decode("ascii").splitlines()
                self.assertEqual(lines[:3], ["# dual-policy-epoch=7",
                                             "serve-expired no", f"ca-file {self.ca}"])
                self.assertEqual(lines[-3:], pins)
                self.assertEqual(lines[10:-3], [
                    "cache-persist no",
                    "domain-rules /./ -no-serve-expired",
                    "domain-rules /alpha.example/ -no-serve-expired -no-cache",
                    "domain-rules /app.example/ -no-serve-expired -no-cache",
                    "domain-rules /beta.example/ -no-serve-expired -no-cache",
                ])
                self.assertEqual(len(lines), 18)
                self.assertTrue(data.endswith(b"\n"))
                self.assertNotIn(b":10808", data)
                for index, name in enumerate(("zoro", "dmit")):
                    self.assertTrue(lines[3 + index].endswith(
                        f":{7890 + index} -name proxy_{name}"))
                    self.assertTrue(lines[5 + index].endswith(
                        f"-group pin_{name} -exclude-default-group -proxy proxy_{name}"))
                for line in lines[7:9]:
                    self.assertTrue(line.endswith(
                        f"-group general_{target} -proxy proxy_{target}"))
                self.assertTrue(lines[9].endswith(
                    f"-group foreign -exclude-default-group -proxy proxy_{target}"))

    def test_worker_uses_one_exit_even_when_general_changes(self):
        model = self.dual_model()
        self.assertTrue(hasattr(self.helper, "ResolverRoutes"),
                        "dual fragment still gives each worker both proxies")
        routes = self.helper.ResolverRoutes(model, str(self.ca))
        for name, other, port, pin in (("zoro", "dmit", 7890, "alpha"),
                                       ("dmit", "zoro", 7891, "beta")):
            with self.subTest(exit=name):
                fragment = routes.fragment(name)
                rows = fragment.decode().splitlines()
                self.assertNotIn("proxy_" + other, fragment.decode(), "foreign proxy in worker")
                proxy, = [row for row in rows if row.startswith("proxy-server ")]
                self.assertTrue(proxy.endswith(f":{port} -name proxy_{name}"))
                upstreams = [row for row in rows if row.startswith("server-")]
                self.assertEqual(len(upstreams), 4)
                self.assertTrue(all(row.endswith("-proxy proxy_" + name) for row in upstreams))
                self.assertEqual(sum(" -exclude-default-group " not in row for row in upstreams), 2)
                self.assertIn(f"nameserver /{pin}.example/pin_{name}", rows)
                self.assertIn(f"domain-rules /{pin}.example/ -no-serve-expired -no-cache", rows)
                self.assertIn("cache-persist no", rows)
                self.assertIn("domain-rules /./ -no-serve-expired", rows)
                self.assertEqual(routes.destination(f"API.{pin.upper()}.EXAMPLE."), name)
        for state in ("ACTIVE", "DIVERT_HOLD"):
            model["policy_epoch"] += 1
            model["diversion"]["state"] = state
            moved = self.helper.ResolverRoutes(model, str(self.ca))
            for name in ("zoro", "dmit"):
                self.assertEqual(moved.fragment(name), routes.fragment(name),
                                 "diversion replaced a resolver")
            self.assertEqual(routes.destination("notbeta.example"), "zoro")
            self.assertEqual(moved.destination("notalpha.example"), "dmit")
            self.assertEqual(moved.destination("alpha.example"), "zoro")
            self.assertEqual(moved.destination("beta.example"), "dmit")

    def test_worker_rejects_unencodable_pins_before_startup(self):
        model = self.dual_model()
        suffixes = model["protected_domains"]["fixed_b"]
        longest = ".".join(["a" * 63] * 3 + ["z" * 61])
        suffixes.append(longest)
        routes = self.helper.ResolverRoutes(model, str(self.ca))
        self.assertEqual(routes.classify(longest), ("dmit", True))
        self.assertEqual(len(self.helper.build_dns_query(longest, "A", 1)), 12 + 255 + 4)
        for suffix in ("b" * 64, "pin." + "b" * 64 + ".example"):
            with self.subTest(suffix=suffix):
                suffixes[-1] = suffix
                self.assertIn(suffix.encode(), self.helper.render_dual(model, str(self.ca)))
                with self.assertRaises(ValueError):
                    self.helper.build_dns_query(suffix, "A", 1)
                with self.assertRaises(ValueError, msg="unencodable pin enrolled"):
                    self.helper.ResolverRoutes(model, str(self.ca))

    def test_worker_does_not_route_malformed_names_as_general(self):
        model = self.dual_model()
        model["protected_domains"]["fixed_b"].append("api.alpha.example")
        routes = self.helper.ResolverRoutes(model, str(self.ca))
        self.assertEqual(routes.destination("v1.api.alpha.example"), "dmit")
        self.assertEqual(routes.destination("v1.api2.alpha.example"), "zoro")
        for name in ("", ".", ".alpha.example", "App..beta.example", "b\xe9ta.example",
                     "beta.example..", "beta.example ", "a" * 64, "a." * 127 + "a", None):
            with self.subTest(name=name), self.assertRaises(ValueError):
                routes.destination(name)

    def test_dual_account_conflicts(self):
        model = self.dual_model()
        pins = model["pins"]
        # A shared label must fail even without a second label for the same suffix.
        pins["second"]["labels"] = ["fixed_a", "fixed_b"]
        with self.assertRaisesRegex(ValueError, "pin_domain_overlap"):
            self.helper.render_dual(model, str(self.ca))
        pins["second"]["labels"] = ["fixed_a"]
        pins["third"] = {"exit": "dmit", "labels": ["fixed_b"]}
        domains = model["protected_domains"]
        domains["other"] = ["app.example"]
        pins["third"]["labels"].append("other")
        self.assertEqual(self.helper.compute_pin_domain_groups(model), {
            "alpha.example": "pin_zoro", "app.example": "pin_dmit",
            "beta.example": "pin_dmit",
        })
        for labels, reason in [(["fixed_a", "fixed_b"], "pin_domain_overlap"),
                               (["fixed_a", "other"], "pin_domain_overlap"),
                               (["unknown"], "unknown_protected_label"),
                               ([], "unmapped_protected_label")]:
            with self.subTest(labels=labels):
                pins["second"]["labels"] = labels
                with self.assertRaisesRegex(ValueError, reason):
                    self.helper.render_dual(model, str(self.ca))
        pins["second"]["labels"] = ["fixed_a"]
        domains["other"] = ["alpha.example"]
        with self.assertRaisesRegex(ValueError, "pin_domain_overlap"):
            self.helper.render_dual(model, str(self.ca))

    def test_dual_domain_validation_order(self):
        model = self.dual_model()
        model["pins"]["second"]["labels"] = ["fixed_b"]
        with self.assertRaisesRegex(ValueError, "unmapped_protected_label"):
            self.helper.compute_pin_domain_groups(model)
        model["pins"]["second"]["labels"].append("missing")
        with self.assertRaisesRegex(ValueError, "unknown_protected_label"):
            self.helper.compute_pin_domain_groups(model)
        model["pins"]["second"]["labels"] = ["fixed_a", "fixed_a"]
        with self.assertRaisesRegex(ValueError, "invalid pin labels"):
            self.helper.compute_pin_domain_groups(model)
        model["pins"]["second"]["labels"] = ["fixed_a"]
        model["protected_domains"]["fixed_a"] = ["a", "b" * 253]
        model["policy_epoch"] = 2**53 - 1
        self.assertEqual(self.helper.render_dual(model, str(self.ca)).splitlines()[0],
                         f"# dual-policy-epoch={2**53 - 1}".encode())

    def test_dual_invalid_projection(self):
        for name, values in {
            "pins": [None, [], {"x": None}, {"x": {"exit": "unknown", "labels": []}}],
            "protected_domains": [None, [], {"fixed_a": ["a..b"]}],
            "diversion": [None, {}, {"state": "other"}],
            "overrides": [None, {}, [None], [{"target_exit": "other"}],
                          [{"target_exit": "zoro"}] * 2],
            "policy_epoch": [None, True, 1.0, 0, -1, 2**53],
        }.items():
            for value in values:
                with self.subTest(key=name, value=value):
                    model = self.dual_model()
                    model[name] = value
                    with self.assertRaises(ValueError):
                        self.helper.render_dual(model, str(self.ca))
        for suffixes in ([], ["a", "a"], ["x/other"], ["X"], [""], ["-a"],
                         ["x."], ["a" * 254], [chr(233)], [1], [["x"]], "abc"):
            with self.subTest(suffixes=suffixes):
                model = self.dual_model()
                model["protected_domains"]["fixed_a"] = suffixes
                with self.assertRaisesRegex(ValueError, "invalid_protected_suffix"):
                    self.helper.render_dual(model, str(self.ca))
        for ca in ("", None, "/tmp/bad file", "bad#name", "ca\nserver", "a\x00", "a'", 'a"'):
            with self.subTest(ca=ca), self.assertRaises(ValueError):
                self.helper.render_dual(self.dual_model(), ca)

    def test_dual_selection_uses_committed_routing_not_health(self):
        model = self.dual_model()
        model["exit_state"] = {"zoro": {"ipv4": {"health": "CONFIRMED_LOSS"}}}
        self.assertEqual(self.helper.select_general_group(model), "general_zoro")
        for target in ("zoro", "dmit"):
            model["overrides"] = [{"target_exit": target}]
            for state in ("NONE", "ACTIVE", "DIVERT_HOLD"):
                with self.subTest(state=state, target=target):
                    model["diversion"]["state"] = state
                    chosen = target if state == "NONE" else "dmit"
                    group = self.helper.select_general_group(model)
                    self.assertEqual(group, "general_" + chosen)
                    payload = self.helper.render_dual(model, str(self.ca))
                    self.assertIn(f"-group {group} -proxy proxy_{chosen}\n".encode(), payload)
        model["diversion"]["state"] = "NONE"
        model["overrides"] = []
        self.assertEqual(self.helper.select_general_group(model), "general_zoro")

    def test_dual_fragment_readback(self):
        from unittest.mock import patch

        model = self.dual_model()
        self.assertTrue(callable(getattr(self.helper, "verify_dual_fragment", None)),
                        "the selected include needs an independent readback")
        payload = self.helper.render_dual(model, str(self.ca))
        mirror = b"".join(line for line in payload.splitlines(keepends=True)
                          if line.startswith(b"nameserver "))
        verify = self.helper.verify_dual_fragment
        for group in ("NONE", "DIVERT_HOLD"):
            model["diversion"]["state"] = group
            payload = self.helper.render_dual(model, str(self.ca))
            groups, servers = verify(model, str(self.ca), payload, mirror)
            self.assertEqual(set(servers), {"proxy_zoro", "proxy_dmit"})
            general = "general_zoro" if group == "NONE" else "general_dmit"
            self.assertEqual(set(groups), {"pin_zoro", "pin_dmit", "foreign", general})
            self.assertEqual(len(groups[general]), 2)
            self.assertEqual(groups["pin_dmit"][0]["proxy"], "proxy_dmit")
            self.assertEqual(set(groups["pin_zoro"][0]), {"proxy", "host_ip", "url"})
            with self.assertRaises(ValueError):
                verify(model, str(self.ca), payload, b"")
            with self.assertRaises(ValueError):
                verify(model, str(self.ca), payload + b"serve-expired yes\n", mirror)
            for old, new in [(b"-proxy proxy_zoro", b"-proxy proxy_dmit"),
                             (b"-proxy proxy_dmit", b"-proxy proxy_zoro"),
                             (b":7890 ", b":7891 "), (b"epoch=7", b"epoch=9"),
                             (b"serve-expired no", b"serve-expired yes"),
                             (b"/alpha.example/ -no-serve-expired", b"/other.example/ -no-serve-expired"),
                             (b" -no-serve-expired", b""),
                             (b" -no-cache", b""),
                             (b"domain-rules /./ -no-serve-expired\n", b""),
                             (b"cache-persist no", b"cache-persist yes"),
                             (b"cache-persist no\n", b""),
                             (b"-exclude-default-group ", b""),
                             (b"/alpha.example/pin_zoro", b"/alpha.example/pin_dmit"),
                             (b"-group foreign", b"-group other"),
                             (b"https://dns.google/", b"https://wrong.example/")]:
                with self.subTest(group=group, defect=old):
                    bad = payload.replace(old, new, 1)
                    self.assertNotEqual(bad, payload)
                    with patch.object(self.helper, "render_dual", return_value=bad):
                        with self.assertRaises(ValueError):
                            verify(model, str(self.ca), bad, mirror)

    def test_dual_proxy_groups_do_not_accept_an_alternate_path(self):
        from unittest.mock import patch

        model = self.dual_model()
        mirror = self.helper.render_domain_groups(model)
        for state, target in (("NONE", "zoro"), ("ACTIVE", "dmit")):
            model["diversion"]["state"] = state
            wrong = "dmit" if target == "zoro" else "zoro"
            data = self.helper.render_dual(model, str(self.ca))
            for line in (7, 8, 9):
                with self.subTest(state=state, line=line):
                    lines = data.splitlines(keepends=True)
                    original = lines[line]
                    lines[line] = original.replace(
                        f"proxy_{target}".encode(), f"proxy_{wrong}".encode()
                    )
                    self.assertNotEqual(lines[line], original)
                    bad = b"".join(lines)
                    with patch.object(self.helper, "render_dual", return_value=bad):
                        with self.assertRaisesRegex(ValueError, "pin proxy group mismatch"):
                            self.helper.verify_dual_fragment(model, str(self.ca), bad, mirror)

    def test_dual_empty_domain_mirror(self):
        model = dict(self.dual_model(), pins={}, protected_domains={})
        self.assertTrue(hasattr(self.helper, "dns_domain_groups_path"))
        self.assertEqual(self.helper.dns_domain_groups_path(self.conf / "policy.json"),
                         self.conf / "dns-domain-groups.conf")
        self.assertEqual(self.helper.render_domain_groups(model), b"")
        data = self.helper.render_dual(model, str(self.ca))
        self.assertNotIn(b"nameserver ", data)
        self.helper.verify_dual_fragment(model, str(self.ca), data, b"")

    def read_pair(self, model, rendered, policy, *, uid=0, gid=0, change=False, opener=None):
        import os
        from types import SimpleNamespace
        from unittest.mock import patch

        def metadata(fd):
            info = os.fstat(fd)
            return SimpleNamespace(
                st_mode=info.st_mode, st_uid=uid, st_gid=gid,
                st_nlink=info.st_nlink, st_dev=info.st_dev, st_ino=info.st_ino,
                st_ctime_ns=info.st_ctime_ns + int(change),
            )

        def check():
            return self.helper.read_dual_fragment(
                model, self.conf, self.ca, rendered, policy
            )

        if not (uid or gid or change or opener or os.geteuid() or os.getegid()):
            return check()
        # Only the resolver sees the simulated owner or metadata change.
        with patch.object(self.helper, "os", wraps=os) as local:
            local.O_RDONLY = os.O_RDONLY
            local.O_NOFOLLOW = os.O_NOFOLLOW
            local.O_NONBLOCK = os.O_NONBLOCK
            local.fstat.side_effect = metadata
            if opener:
                local.open.side_effect = opener
            return check()

    def test_dual_enrollment_and_files(self):
        import os

        model = self.dual_model()
        selected = self.conf / "selected-exit.conf"
        store = self.conf.parent / "store"
        store.mkdir()
        policy = store / "policy.json"
        policy.write_bytes(b"not a policy to load here")
        mirror = store / "dns-domain-groups.conf"
        rendered = self.conf.parent / "rendered.conf"
        rendered.write_text(f"conf-file {self.custom}\n")
        self.assertTrue(hasattr(self.helper, "read_dual_fragment"),
                        "enrollment alone cannot validate the two files")

        def read(**kwargs):
            return self.read_pair(model, rendered, policy, **kwargs)

        self.enroll()
        custom = self.custom.read_bytes()
        payload = self.helper.render_dual(model, str(self.ca))
        groups = self.helper.render_domain_groups(model)
        selected.write_bytes(payload)
        mirror.write_bytes(groups)
        selected.chmod(0o600)
        mirror.chmod(0o644)
        for fault in ({"uid": 1}, {"gid": 1}, {"change": True}):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                read(**fault)
        # Reading can update the access time without a configuration change.
        for path in (selected, mirror):
            os.utime(path, ns=(0, path.stat().st_mtime_ns))
        try:
            valid = read()
        except ValueError as error:
            changed = [file.name for file in (selected, mirror) if file.stat().st_atime_ns]
            self.fail(f"stable files rejected after read: {error}; atime changes: {changed}")
        self.assertEqual(valid[:2], (payload, groups))
        self.assertEqual(valid[2:], self.helper.verify_dual_fragment(
            model, str(self.ca), payload, groups
        ))
        self.assertEqual(self.custom.read_bytes(), custom)
        for bad in (b"", custom * 2, b"group-begin partial\n" + custom + b"group-end\n",
                    custom + b"server-https https://unmanaged.example/dns-query\n"):
            with self.subTest(site=bad):
                self.custom.write_bytes(bad)
                with self.assertRaisesRegex(ValueError, "^resolver is not enrolled$"):
                    read()
                self.assertEqual(self.custom.read_bytes(), bad)
        self.custom.write_bytes(custom)
        for path in (selected, mirror):
            saved = path.read_bytes()
            other = path.with_suffix(".old")
            for defect in ("drift", "same-size", "symlink", "hardlink", "missing", "fifo", "mode"):
                with self.subTest(path=path.name, defect=defect):
                    path.replace(other)
                    if defect in ("drift", "same-size"):
                        path.write_bytes(saved + b"\n" if defect == "drift" else b"?" + saved[1:])
                        path.chmod(0o600 if path == selected else 0o644)
                    elif defect == "symlink":
                        path.symlink_to(other)
                    elif defect == "hardlink":
                        path.hardlink_to(other)
                    elif defect == "fifo":
                        os.mkfifo(path)
                    elif defect == "mode":
                        path.write_bytes(saved)
                        path.chmod(0o644 if path == selected else 0o600)
                    try:
                        expected = OSError if defect in ("symlink", "missing") else ValueError
                        with self.assertRaises(expected):
                            read()
                    finally:
                        path.unlink(missing_ok=True)
                        other.replace(path)
                    self.assertEqual(read(), valid)
        self.assertEqual(policy.read_bytes(), b"not a policy to load here")

    def dual_site(self):
        model = self.dual_model()
        selected = self.conf / "selected-exit.conf"
        policy = self.conf / "policy.json"
        mirror = self.conf / "dns-domain-groups.conf"
        selected.write_bytes(self.helper.render_dual(model, str(self.ca)))
        mirror.write_bytes(self.helper.render_domain_groups(model))
        selected.chmod(0o600)
        mirror.chmod(0o644)
        rendered = self.conf.parent / "rendered.conf"
        rendered.write_text(f"conf-file {self.custom}\n")
        return model, rendered, policy

    def test_dual_site_examples(self):
        model, rendered, policy = self.dual_site()
        for name in ("custom", "force-foreign", "gmail-smtp", "surflare-control"):
            example = ROOT / "router/smartdns" / (name + ".conf.example")
            text = example.read_text().replace("/etc/smartdns/", str(self.conf) + "/")
            (self.conf / (name + ".conf")).write_text(text)
        domestic = self.conf / "domain-set/cn_domains.conf"
        domestic.parent.mkdir()
        domestic.write_text("nameserver /local.example/domestic\n")
        rendered.write_text(
            "server-name smartdns\nlog-level error\nlog-size 64K\nlog-num 1\n"
            "dualstack-ip-selection no\nforce-qtype-SOA 28 65\ncache-persist no\n"
            "resolv-file /tmp/resolv.conf.d/resolv.conf.auto\n"
            f"conf-file '{self.custom}'\n"
        )
        self.read_pair(model, rendered, policy)

    def test_dual_read_checks_outside_routes(self):
        self.enroll()
        model, rendered, policy = self.dual_site()
        site = self.conf / "site.conf"
        previous = self.custom.read_text()
        self.custom.write_text(previous + "conf-file site.conf\n")
        upstream = "server-https https://resolver.example/dns-query -exclude-default-group"
        safe = [
            upstream + " -group domestic",
            "nameserver /notalpha.example/domestic",
            "nameserver /unrelated.example/foreign",
            "domain-rules /cdn.example/ -speed-check-mode none",
            "domain-rules /mail.example/ -speed-check-mode none -nftset #4:inet#test#mail",
            "server resolver.example -bootstrap-dns -exclude-default-group",
            "cache-persist no",
            "bind :6053 -no-speed-check",
            "bind-tcp [::]:6053",
            "domain-rules /one.example/ -address #",
            "# nameserver /alpha.example/domestic",
        ]
        site.write_text("\n".join(safe) + "\n")
        self.read_pair(model, rendered, policy)
        conflicts = [
            upstream + " -group pin_zoro -proxy proxy_dmit",
            upstream + " -group fallback",
            upstream + " -group=pin_dmit",
            upstream + " -group domestic -g foreign",
            upstream + " -ggeneral_dmit",
            upstream + " --group=general_zoro",
            upstream + " -gr fallback",
            "server-http3 https://resolver.example/dns-query",
            "server-h3 https://resolver.example/dns-query -exclude-default-group -g pin_zoro",
            "group-begin fallback\n" + upstream + "\ngroup-end",
            "proxy-server socks5://other.example:9999 -name proxy_zoro",
            "nameserver /alpha.example/pin_dmit",
            "nameserver /sub.App.Example./domestic",
            "nameserver /beta.example/foreign",
            "domain-rules /alpha.example/ -nameserver domestic",
            "domain-rules /login.beta.example/ -n foreign",
            "domain-rules /alpha.example/ -delete",
            "nameserver /domain-set:undetermined/foreign",
            "nameserver /*.beta.example/domestic",
            "nameserver /-alpha.example/domestic",
            "nameserver /-.alpha.example/domestic",
            "cache-persist yes",
            "cache-persist auto",
            "cache-file /var/cache/other",
            "hosts-file /tmp/synthetic.hosts",
            "dnsmasq-lease-file /tmp/synthetic.leases",
            "odhcpd-lease-file /tmp/synthetic.leases",
            "https-record /alpha.example/target=other.example",
            "srv-record /_service._tcp.alpha.example/other.example,443",
            "txt-record /alpha.example/local",
            "ca-file /tmp/other.pem",
            "ca-path /tmp/other",
            "unrecognized-setting yes",
            "bind -N",
            "server -group=fallback -exclude-default-group",
            "domain-rules /example/ -enable-cache",
            "domain-rules /example/ -address #",
            "cname /example/other.example",
            "address /example/#",
            "nameserver /alpha.example/-",
            "bind :6053 -no-rule-nameserver",
            "bind-tcp :6053 -no-rules",
            "client-rules client.example -group other",
            "nameserver /child.alpha.example/domestic",
            "domain-rules /app.example/ -group other",
            "group-match -domain alpha.example -group other",
            "nameserver /unrelated.example/pin_zoro",
            "server-https https://resolver.example/ -exclude-default-group # -group fallback",
        ]
        for text in conflicts:
            with self.subTest(text=text):
                site.write_text(text + "\n")
                self.assertTrue(self.helper.inspect_enrollment(self.conf, rendered=rendered))
                with self.assertRaisesRegex(ValueError, "conflicting dual DNS route"):
                    self.read_pair(model, rendered, policy)
                self.assertEqual(site.read_text(), text + "\n")

    def test_dual_read_rejects_replaced_path(self):
        import os

        self.enroll()
        model = self.dual_model()
        selected = self.conf / "selected-exit.conf"
        policy = self.conf / "policy.json"
        mirror = self.conf / "dns-domain-groups.conf"
        mirror.write_bytes(self.helper.render_domain_groups(model))
        mirror.chmod(0o644)
        replacement = self.conf / "replacement"
        selected.write_bytes(self.helper.render_dual(model, str(self.ca)))
        selected.chmod(0o600)
        replacement.write_bytes(b"other configuration\n")
        replacement.chmod(0o600)

        def replace_at_mirror(path, flags):
            if path == mirror:
                replacement.replace(selected)
            return os.open(path, flags)

        with self.assertRaisesRegex(ValueError, "resolver fragment changed"):
            self.read_pair(model, self.custom, policy, opener=replace_at_mirror)
        self.assertEqual(selected.read_bytes(), b"other configuration\n")

    def test_dual_directory_requires_real_enrollment(self):
        from unittest.mock import patch

        self.assertTrue(hasattr(self.helper, "read_dual_fragment"))
        selected = self.conf / "selected-exit.conf"
        model = self.dual_model()
        with patch.object(self.helper, "inspect_enrollment", return_value=False) as inspect:
            with self.assertRaisesRegex(ValueError, "resolver is not enrolled"):
                self.helper.read_dual_fragment(
                    model, self.conf, self.ca, self.custom, self.conf / "policy.json"
                )
            inspect.assert_called_once_with(self.conf, rendered=self.custom, prior=False)
        with patch.object(self.helper, "inspect_enrollment", side_effect=PermissionError):
            with self.assertRaisesRegex(ValueError, "^resolver is not enrolled$") as error:
                self.helper.read_dual_fragment(
                    model, self.conf, self.ca, self.custom, self.conf / "policy.json"
                )
            self.assertIsInstance(error.exception.__cause__, PermissionError)
        self.assertFalse(selected.exists())

    def test_prepare_is_idempotent_and_does_not_edit_site_rules(self):
        self.enroll()
        before = self.custom.read_bytes()
        self.assertEqual(
            self.helper.prepare(self.conf, "zoro", self.ca), "changed"
        )
        selected = self.conf / "selected-exit.conf"
        self.assertEqual(
            selected.read_bytes(), self.helper.render("zoro", str(self.ca))
        )
        stamp = selected.stat().st_mtime_ns
        self.assertEqual(
            self.helper.prepare(self.conf, "zoro", self.ca), "unchanged"
        )
        self.assertEqual(selected.stat().st_mtime_ns, stamp)
        self.assertEqual(self.custom.read_bytes(), before)

    def test_system_ca_symlink_is_valid_but_broken_or_bad_ca_is_refused(self):
        self.enroll()
        linked = self.ca.with_name("system-ca.pem")
        linked.symlink_to(self.ca)
        self.assertEqual(
            self.helper.prepare(self.conf, "zoro", linked), "changed"
        )
        chain = self.ca.with_name("chain-ca.pem")
        chain.symlink_to(linked)
        self.assertEqual(
            self.helper.prepare(self.conf, "zoro", chain), "changed"
        )
        before = (self.conf / "selected-exit.conf").read_bytes()
        self.ca.unlink()
        with self.assertRaises((OSError, ValueError)):
            self.helper.prepare(self.conf, "surflare", chain)
        self.assertEqual(
            (self.conf / "selected-exit.conf").read_bytes(), before
        )
        self.ca.write_text("not a certificate\n")
        with self.assertRaises((OSError, ValueError)):
            self.helper.prepare(self.conf, "surflare", linked)
        self.assertEqual(
            (self.conf / "selected-exit.conf").read_bytes(), before
        )

    def test_invalid_mode_or_ca_keeps_the_working_fragment(self):
        self.enroll()
        self.helper.prepare(self.conf, "zoro", self.ca)
        selected = self.conf / "selected-exit.conf"
        before = selected.read_bytes()
        for mode, ca in [
            ("unknown", self.ca),
            ("surflare", self.ca.with_name("absent")),
        ]:
            with self.subTest(mode=mode):
                with self.assertRaises((OSError, ValueError)):
                    self.helper.prepare(self.conf, mode, ca)
                self.assertEqual(selected.read_bytes(), before)

    def test_lost_or_conditional_or_duplicate_enrollment_is_refused(self):
        self.enroll()
        self.helper.prepare(self.conf, "zoro", self.ca)
        ref = f"conf-file {self.conf}/selected-exit.conf\n"
        for text in [
            "serve-expired no\n",
            ref * 2,
            "group-begin foreign\n" + ref + "group-end\n",
        ]:
            with self.subTest(text=text):
                self.custom.write_text(text)
                with self.assertRaises(ValueError):
                    self.helper.prepare(self.conf, "surflare", self.ca)

    def test_activation_binds_loaded_process_config_ca_and_fragment(self):
        import os

        self.enroll()
        rendered = Path(self.tmp.name) / "rendered.conf"
        rendered.write_text(f"bind [::]:6053\nconf-file {self.custom}\n")
        proc = Path(self.tmp.name) / "proc"
        (proc / "200").mkdir(parents=True)
        (proc / "200/cmdline").write_bytes(
            b"/usr/sbin/smartdns\0-f\0-c\0" + os.fsencode(rendered) + b"\0"
        )
        fields = ["S", "1", "200", "200"] + ["0"] * 15 + ["77", "0"]
        (proc / "200/stat").write_text("200 (smartdns) " + " ".join(fields))
        state = Path(self.tmp.name) / "state"
        self.helper.prepare(self.conf, "zoro", self.ca, rendered=rendered)
        identity = self.helper.activation_identity(
            self.conf, "zoro", self.ca, rendered, "stable-one", "200:77", proc
        )
        self.assertFalse(self.helper.check_activation(state, identity))
        self.helper.record_activation(state, identity)
        self.assertTrue(self.helper.check_activation(state, identity))
        for key in ("stable", "ca", "processes", "fragment", "mode"):
            altered = dict(identity, **{key: "different"})
            self.assertFalse(self.helper.check_activation(state, altered), key)
        self.helper.invalidate_activation(state)
        self.assertFalse(self.helper.check_activation(state, identity))
        (proc / "200/cmdline").write_bytes(
            b"/usr/sbin/smartdns\0-c\0/other.conf\0"
        )
        with self.assertRaises(ValueError):
            self.helper.activation_identity(
                self.conf,
                "zoro",
                self.ca,
                rendered,
                "stable-one",
                "200:77",
                proc,
            )

    def test_activation_refuses_invalid_process_evidence(self):
        import os

        self.enroll()
        rendered = Path(self.tmp.name) / "rendered.conf"
        rendered.write_text(f"conf-file {self.custom}\n")
        self.helper.prepare(self.conf, "zoro", self.ca, rendered=rendered)
        proc = Path(self.tmp.name) / "proc"
        for pid in (200, 201):
            directory = proc / str(pid)
            directory.mkdir(parents=True)
            (directory / "cmdline").write_bytes(
                b"/usr/sbin/smartdns\0-c\0" + os.fsencode(rendered) + b"\0"
            )

        def stat(state="S", ticks="77"):
            fields = [state, "1", "200", "200"] + ["0"] * 15 + [ticks, "0"]
            return "200 (smartdns) " + " ".join(fields)

        (proc / "200/stat").write_text(stat())
        (proc / "201/stat").write_text(stat(ticks="88"))
        valid = self.helper.activation_identity(
            self.conf,
            "zoro",
            self.ca,
            rendered,
            "stable",
            "201:88 200:77",
            proc,
        )
        self.assertEqual(valid["processes"], "200:77 201:88")
        for tokens in (
            "",
            "1:77",
            "0:77",
            "200:bad",
            "bad:77",
            "200",
            "200:77:88",
            "200:78",
            "200:77 201:89",
        ):
            with self.subTest(tokens=tokens):
                with self.assertRaises((ValueError, OSError)):
                    self.helper.activation_identity(
                        self.conf,
                        "zoro",
                        self.ca,
                        rendered,
                        "stable",
                        tokens,
                        proc,
                    )
        for state in ("Z", "X", "x"):
            with self.subTest(state=state):
                (proc / "200/stat").write_text(stat(state))
                with self.assertRaises(ValueError):
                    self.helper.activation_identity(
                        self.conf,
                        "zoro",
                        self.ca,
                        rendered,
                        "stable",
                        "200:77",
                        proc,
                    )
        (proc / "200/stat").write_text(stat())
        (proc / "200/cmdline").write_bytes(
            b"/usr/sbin/smartdns\0-c\0"
            + os.fsencode(rendered)
            + b"\0-c\0"
            + os.fsencode(rendered)
            + b"\0"
        )
        with self.assertRaises(ValueError):
            self.helper.activation_identity(
                self.conf, "zoro", self.ca, rendered, "stable", "200:77", proc
            )

    def test_activation_hashes_the_same_fragment_bytes_it_validates(self):
        import hashlib
        import os
        from unittest.mock import patch

        self.enroll()
        rendered = Path(self.tmp.name) / "rendered.conf"
        rendered.write_text(f"conf-file {self.custom}\n")
        proc = Path(self.tmp.name) / "proc"
        (proc / "200").mkdir(parents=True)
        (proc / "200/cmdline").write_bytes(
            b"/usr/sbin/smartdns\0-c\0" + os.fsencode(rendered) + b"\0"
        )
        fields = ["S", "1", "200", "200"] + ["0"] * 15 + ["77", "0"]
        (proc / "200/stat").write_text("200 (smartdns) " + " ".join(fields))
        self.helper.prepare(self.conf, "zoro", self.ca, rendered=rendered)
        selected = self.conf / "selected-exit.conf"
        payload = selected.read_bytes()
        original = Path.read_bytes
        reads = []

        def read(path):
            if path == selected:
                reads.append(path)
                return (
                    payload if len(reads) == 1 else b"unvalidated-fragment\n"
                )
            return original(path)

        with patch.object(Path, "read_bytes", read):
            identity = self.helper.activation_identity(
                self.conf, "zoro", self.ca, rendered, "stable", "200:77", proc
            )
        self.assertEqual(
            identity["fragment"], hashlib.sha256(payload).hexdigest()
        )
        self.assertEqual(len(reads), 1)

    def test_rendered_include_is_required_and_cannot_bypass_custom(self):
        self.enroll()
        rendered = Path(self.tmp.name) / "rendered.conf"
        for text in [
            "bind [::]:6053\n",
            f"conf-file {self.custom}\n" * 2,
            f"conf-file {self.custom}\nserver 8.8.8.8\n",
        ]:
            with self.subTest(text=text):
                rendered.write_text(text)
                with self.assertRaises(ValueError):
                    self.helper.prepare(
                        self.conf, "zoro", self.ca, rendered=rendered
                    )
        rendered.write_text(f"conf-file {self.custom}\n")
        self.assertEqual(
            self.helper.prepare(self.conf, "zoro", self.ca, rendered=rendered),
            "changed",
        )

    def test_include_cannot_escape_through_a_symlinked_parent(self):
        self.enroll()
        self.helper.prepare(self.conf, "zoro", self.ca)
        selected = self.conf / "selected-exit.conf"
        before = selected.read_bytes()
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        (outside / "extra.conf").write_text("serve-expired no\n")
        (self.conf / "linked").symlink_to(outside, target_is_directory=True)
        with self.custom.open("a") as stream:
            stream.write("conf-file linked/extra.conf\n")
        with self.assertRaises(ValueError):
            self.helper.prepare(self.conf, "surflare", self.ca)
        self.assertEqual(selected.read_bytes(), before)

    def test_unenrolled_unrelated_syntax_remains_untouched(self):
        for data in (
            b"address /local/1.2.3.4 # quote '\n",
            b"# site note \xff\n",
            b"address /local/'unfinished\n",
        ):
            with self.subTest(data=data):
                self.custom.write_bytes(data)
                self.assertEqual(
                    self.helper.prepare(self.conf, "zoro", self.ca),
                    "unmanaged",
                )
                self.assertEqual(self.custom.read_bytes(), data)
                self.assertFalse((self.conf / "selected-exit.conf").exists())

    def test_ca_token_characters_are_refused_before_fragment_changes(self):
        self.enroll()
        self.helper.prepare(self.conf, "zoro", self.ca)
        selected = self.conf / "selected-exit.conf"
        before = selected.read_bytes()
        for character in ("'", '"', "\\"):
            with self.subTest(character=character):
                ca = self.ca.with_name("bad" + character + "ca.pem")
                ca.write_bytes(self.ca.read_bytes())
                with self.assertRaises(ValueError):
                    self.helper.prepare(self.conf, "surflare", ca)
                self.assertEqual(selected.read_bytes(), before)

    def test_competing_default_upstream_is_refused_before_writing(self):
        self.enroll()
        with self.custom.open("a") as stream:
            stream.write("server 8.8.8.8 -group foreign\n")
        with self.assertRaises(ValueError):
            self.helper.prepare(self.conf, "zoro", self.ca)
        self.assertFalse((self.conf / "selected-exit.conf").exists())


class ResolverProcesses(unittest.TestCase):
    def setUp(self):
        import runpy

        self.runtime = runpy.run_path(str(ROOT / "router/lib/primary_listeners.py"))
        self.assertIn("ResolverProcesses", tuple(self.runtime), "no managed DNS child")
        helper = runpy.run_path(str(ROOT / "router/lib/smartdns_exit.py"))
        self.routes = helper["ResolverRoutes"](SelectedExit.dual_model(self), "/test/ca.pem")
        self.owner = self.runtime["ResolverProcesses"](self.routes)

    def test_worker_owner_requires_launch_and_retirement_support(self):
        import fcntl
        import os
        import signal
        from unittest.mock import patch

        owner = self.runtime["ResolverProcesses"]
        with patch.object(tempfile, "mkdtemp") as create, patch.object(subprocess, "Popen") as launch:
            for module, attribute in ((os, "memfd_create"), (os, "MFD_ALLOW_SEALING"),
                                      (fcntl, "F_ADD_SEALS"), (os, "pidfd_open"),
                                      (signal, "pidfd_send_signal"), (socket, "AF_NETLINK")):
                with self.subTest(missing=attribute), patch.object(module, attribute):
                    delattr(module, attribute)
                    with self.assertRaisesRegex(OSError, "resolver runtime", msg="unsupported owner accepted"):
                        owner(self.routes)
            create.assert_not_called()
            launch.assert_not_called()

    def test_worker_owner_probes_self_and_releases_descriptors(self):
        import fcntl
        import os
        import signal
        from unittest.mock import patch

        owner = self.runtime["ResolverProcesses"]
        for module, method in ((fcntl, "fcntl"), (os, "pidfd_open"),
                               (signal, "pidfd_send_signal"), (socket, "socket")):
            with self.subTest(denied=method), patch.object(module, method, side_effect=PermissionError):
                before = set(os.listdir("/proc/self/fd"))
                with self.assertRaisesRegex(OSError, "resolver runtime", msg="unusable operation accepted"):
                    owner(self.routes)
                self.assertEqual(set(os.listdir("/proc/self/fd")), before, "leaked preflight descriptor")

        with patch.object(os, "pidfd_open", wraps=os.pidfd_open) as handle, \
                patch.object(signal, "pidfd_send_signal") as send:
            before = set(os.listdir("/proc/self/fd"))
            owner(self.routes)
            handle.assert_called_once_with(os.getpid())
            send.assert_called_once()
            self.assertEqual(send.call_args.args[1], 0, "preflight delivered a signal")
            self.assertEqual(set(os.listdir("/proc/self/fd")), before, "leaked preflight descriptor")

    def test_lost_retirement_permission_keeps_admission_closed(self):
        import os
        from unittest.mock import Mock, patch

        child, pool = Mock(pid=31), Mock()
        child.poll.return_value = None
        pool.close.return_value = child
        record = Mock(pid=31, child=child)
        self.owner._starts["zoro"] = record
        with patch.object(os, "pidfd_open", side_effect=PermissionError("no handle")):
            with self.assertRaisesRegex(PermissionError, "no handle"):
                self.owner.retire(pool, "zoro", child, protected=True)
        pool.close.assert_called_once_with("zoro")
        self.assertIs(self.owner._starts["zoro"], record)
        record.directory.rmdir.assert_not_called()

    def test_worker_start_requires_protection_and_free_port(self):
        from unittest.mock import patch

        with patch.object(subprocess, "Popen") as launch:
            for flag in (False, None, 1):
                with self.assertRaises(PermissionError, msg="started without protection"):
                    self.owner.start("zoro", protected=flag)
            with self.assertRaises(ValueError, msg="started an unknown worker"):
                self.owner.start("home", protected=True)
            for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                with self.subTest(kind=kind), socket.socket(socket.AF_INET, kind) as busy:
                    busy.bind(self.owner.address("dmit"))
                    if kind == socket.SOCK_STREAM:
                        busy.listen()
                    with self.assertRaises(PermissionError, msg="started over an occupied port"):
                        self.owner.start("dmit", protected=True)
            launch.assert_not_called()

    def test_worker_gets_only_its_own_sealed_input(self):
        import fcntl
        import os
        from unittest.mock import patch

        addresses = set()

        def inspect(argv, *, stdin, **kwargs):
            self.assertEqual(argv[1:], ["-f", "-x", "-p", "-", "-c", "/proc/self/fd/0"])
            self.assertTrue(kwargs["close_fds"] and kwargs["start_new_session"])
            self.assertEqual(set(kwargs["env"]), {"PATH", "LC_ALL"})
            seals = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
            self.assertEqual(fcntl.fcntl(stdin, fcntl.F_GET_SEALS) & seals, seals, "mutable input")
            data = os.pread(stdin, os.fstat(stdin).st_size, 0)
            self.assertTrue(data.endswith(self.routes.fragment(name)), "wrong worker fragment")
            self.assertEqual(data.count(b"proxy-server "), 1)
            host, port = self.owner.address(name)
            self.assertEqual(host, self.runtime["_LOOPBACK"])
            self.assertNotIn(port, (53, 6053, 7890, 7891))
            self.assertEqual([s for s in data.splitlines() if s.startswith(b"bind")],
                             [f"bind {host}:{port}".encode()])
            addresses.add((host, port))
            raise OSError("launch refused")

        with patch.object(subprocess, "Popen", side_effect=inspect):
            for name in ("zoro", "dmit"):
                with self.assertRaisesRegex(OSError, "launch refused"):
                    self.owner.start(name, protected=True)
        self.assertEqual(len(addresses), 2, "workers share one port")

    def test_worker_identity_requires_the_registered_child(self):
        from unittest.mock import Mock

        self.assertTrue(hasattr(self.owner, "identify"), "missing worker identity check")
        child = Mock(pid=3)
        with self.assertRaises(PermissionError, msg="accepted an inherited process"):
            self.owner.identify("dmit", child, self.routes.fragment("dmit"))
        child.poll.assert_not_called()

    def test_worker_cannot_inherit_a_replaced_input(self):
        from unittest.mock import Mock, patch

        child = Mock(pid=31)
        child.poll.return_value = None
        fragment = self.routes.fragment("dmit")
        proc = self.owner.identify.__globals__
        record = Mock(pid=31, child=child, fragment=fragment, config=Mock(st_dev=5, st_ino=13))
        same = Mock(st_dev=5, st_ino=13)
        different = Mock(st_dev=5, st_ino=14)
        self.owner._starts["dmit"] = record
        with patch.object(self.owner, "_listener", return_value=7), patch.dict(
                proc, _process_identity=lambda *args: (31, 8)):
            with patch.object(Path, "stat", return_value=same):
                initial = self.owner.identify("dmit", child, fragment)
                self.assertTrue(initial)
                with self.assertRaises(PermissionError, msg="accepted wrong fragment"):
                    self.owner.identify("dmit", child, b"different")
                other = Mock(pid=child.pid)
                other.poll.return_value = None
                with self.assertRaises(PermissionError, msg="accepted wrong handle"):
                    self.owner.identify("dmit", other, fragment)
                other.poll.assert_not_called()
            for samples in ([different, same], [same, different]):
                with self.subTest(inputs=samples), patch.object(Path, "stat", side_effect=samples):
                    with self.assertRaises(PermissionError, msg="accepted different input"):
                        self.owner.identify("dmit", child, fragment)
            with patch.object(Path, "stat", return_value=same), patch.dict(
                    proc, _process_identity=Mock(side_effect=[(31, 8), (31, 9)])):
                with self.assertRaises(PermissionError, msg="accepted changed child"):
                    self.owner.identify("dmit", child, fragment)

    def test_failed_retirement_keeps_the_registration(self):
        import os
        from unittest.mock import Mock, patch

        child = Mock(pid=31)
        child.poll.return_value = None
        pool = Mock()
        record = Mock(pid=31, child=child, fragment=self.routes.fragment("zoro"))
        self.owner._starts["zoro"] = record
        events = []

        def refuse(*args):
            events.append("retire")
            raise PermissionError("unconfirmed transport")

        def close(name):
            events.append("close")
            return child

        pool.close.side_effect = close
        with patch.object(os, "pidfd_open", create=True, return_value=97), patch.object(os, "close") as release, \
                patch.object(self.runtime["signal"], "pidfd_send_signal", create=True) as send, \
                patch.object(self.owner, "identify", side_effect=lambda *args: events.append("identify")), \
                patch.dict(self.owner.retire.__globals__, _resolver_streams=lambda *args: [(30333, 3)],
                           _retire_stream=refuse):
            with self.assertRaises(PermissionError, msg="unprotected retirement"):
                self.owner.retire(pool, "zoro", child, protected=1)
            self.assertEqual(events, [], "revoked before checking protection")
            with self.assertRaises(PermissionError, msg="ignored retirement failure"):
                self.owner.retire(pool, "zoro", child, protected=True)
            self.assertEqual(events, ["close", "identify", "retire"], "unsafe retirement order")
            send.assert_not_called()
            release.assert_called_once_with(97)
            self.assertIs(self.owner._starts["zoro"], record)
            with self.assertRaises(PermissionError, msg="replacement after failed cleanup"):
                self.owner.start("zoro", protected=True)

    def test_worker_refuses_an_unverified_signal_target(self):
        import os
        from unittest.mock import Mock, patch

        child = Mock(pid=31)
        child.poll.return_value = None
        pool = Mock()
        pool.close.return_value = child
        record = Mock(pid=31, child=child, fragment=self.routes.fragment("zoro"))
        self.owner._starts["zoro"] = record
        with patch.object(os, "pidfd_open", create=True, return_value=97), patch.object(os, "close"), \
                patch.object(self.runtime["signal"], "pidfd_send_signal", create=True) as send, \
                patch.dict(self.owner.retire.__globals__, _resolver_streams=lambda *args: [],
                           _process_identity=Mock(side_effect=PermissionError("wrong executable"))):
            with self.assertRaisesRegex(PermissionError, "wrong executable", msg="unchecked process signalled"):
                self.owner.retire(pool, "zoro", child, protected=True)
            send.assert_not_called()
            self.assertIs(self.owner._starts["zoro"], record)

    def test_retirement_checks_the_caller_before_signalling(self):
        from unittest.mock import Mock

        self.assertTrue(hasattr(self.owner, "retire"), "no worker shutdown")
        pool, peer = Mock(), Mock(pid=37)
        with self.assertRaises(PermissionError, msg="retired unknown process"):
            self.owner.retire(pool, "zoro", peer, protected=True)
        pool.close.assert_not_called()
        peer.poll.assert_not_called()

    def test_retirement_preserves_unverified_directory_and_allows_recheck(self):
        import os
        from unittest.mock import Mock, patch

        child = Mock(pid=31)
        child.poll.return_value = 0
        pool = Mock()
        pool.close.return_value = child
        record = Mock(pid=31, child=child, created=Mock(st_dev=5, st_ino=13))
        record.directory.lstat.side_effect = [Mock(st_dev=5, st_ino=14), record.created]
        self.owner._starts["dmit"] = record
        with patch.object(os, "pidfd_open", create=True) as signal_target:
            with self.assertRaises(PermissionError, msg="removed unrelated directory"):
                self.owner.retire(pool, "dmit", child, protected=True)
            record.directory.rmdir.assert_not_called()
            self.assertIs(self.owner._starts["dmit"], record)
            self.owner.retire(pool, "dmit", child, protected=True)
            record.directory.rmdir.assert_called_once_with()
            signal_target.assert_not_called()
        self.assertNotIn("dmit", self.owner._starts)
        self.assertEqual(pool.close.call_count, 2)

    def test_retirement_requires_an_exact_kernel_acknowledgement(self):
        from unittest.mock import patch

        diag = self.runtime["_diag"]
        src = socket.inet_aton(self.runtime["_LOOPBACK"])
        flow = struct.pack("!HH4s12x4s16x", 30997, self.routes.proxy_port("zoro"), src, src)
        cookie = b"abcd5678"
        request = struct.pack("=IHHII", 72, 21, 5, 1, 0)
        ok = struct.pack("=IHHIIi", 36, 2, 256, 1, 73, 0) + request
        with patch.object(socket, "socket") as create:
            channel = create.return_value.__enter__.return_value
            channel.getsockname.return_value = (73, 0)
            channel.sendto.return_value = 72
            with self.assertRaises(PermissionError, msg="unspecified cookie reached socket"):
                diag(flow, b"\xff" * 8)
            create.assert_not_called()
            for reply, sender in ((ok, (17, 0)), (ok[:-1], (0, 0)), (ok[:16], (0, 0)),
                                  (ok[:16] + struct.pack("=i", -1) + request, (0, 0))):
                channel.recvfrom.return_value = reply, sender
                with self.assertRaises(PermissionError, msg="unverified kernel reply"):
                    diag(flow, cookie)
            for index in (4, 8, 12, 24):
                reply = bytearray(ok)
                reply[index] ^= 1
                channel.recvfrom.return_value = bytes(reply), (0, 0)
                with self.assertRaises(PermissionError, msg="unmatched acknowledgement"):
                    diag(flow, cookie)
            channel.recvfrom.return_value = ok, (0, 0)
            self.assertEqual(diag(flow, cookie), b"")
            packet, target = channel.sendto.call_args.args
            self.assertEqual(target, (0, 0))
            self.assertEqual(packet[:16], request)
            self.assertEqual(packet[24:], flow + cookie, "unbound retirement request")

    def test_retirement_selects_only_owned_loopback_clients(self):
        from unittest.mock import patch

        self.assertIn("_resolver_streams", self.runtime, "no exclusive stream selection")
        streams = self.runtime["_resolver_streams"]
        port = self.routes.proxy_port("zoro")
        local = self.runtime["_LOOPBACK"]
        rows = [(local, 30001, local, port, 51), (local, 30002, local, port, 52),
                (local, 30003, local, port, 53), (local, port, local, 30001, 54),
                (local, 30004, local, port + 1, 55), (local, 30005, "other", port, 56),
                ("other", 30006, local, port, 57)]
        owners = {f"socket:[{ino}]": {13} for *_, ino in rows}
        owners.update({"socket:[52]": {14}, "socket:[53]": {13, 14}})
        with patch.dict(streams.__globals__, _established=lambda: iter(rows),
                        _holders=lambda sockets: owners):
            self.assertEqual(streams(13, port), [(30001, 51)], "unowned transport selected")
            self.assertEqual(streams(14, port), [(30002, 52)])
            owners.pop("socket:[51]")
            self.assertEqual(streams(13, port), [], "unknown owner accepted")

    def test_retirement_refuses_uncorrelated_socket(self):
        from unittest.mock import Mock, patch

        self.assertIn("_retire_stream", self.runtime, "no socket generation check")
        retire = self.runtime["_retire_stream"]
        proxy = self.routes.proxy_port("zoro")
        addr = socket.inet_aton(self.runtime["_LOOPBACK"])
        flow = struct.pack("!HH4s12x4s16x", 32100, proxy, addr, addr)
        cookie = b"12345678"
        client = Mock(pid=31)
        client.poll.return_value = None
        owner = {"socket:[123]": {31}}
        valid = (bytes([socket.AF_INET, 1, 0, 0]) + flow + cookie + bytes(16)
                 + struct.pack("=I", 123))
        for bad in (valid[:-1], valid[:-4] + struct.pack("=I", 124),
                    valid[:44] + b"\xff" * 8 + valid[52:], valid[:4] + bytes(40) + valid[44:],
                    bytes([socket.AF_INET, 2]) + valid[2:], bytes([socket.AF_INET6]) + valid[1:]):
            exchange = Mock(return_value=bad)
            with self.subTest(sample=bad), patch.dict(retire.__globals__, _diag=exchange,
                                                      _holders=lambda sockets: owner):
                with self.assertRaises(PermissionError, msg="wrong kernel identity accepted"):
                    retire(client, proxy, 32100, 123)
                self.assertEqual(exchange.call_count, 1, "destroy requested after failed check")
        for holders in ({"socket:[123]": {31, 32}}, {"socket:[123]": {32}}, {}):
            exchange = Mock(return_value=valid)
            with patch.dict(retire.__globals__, _diag=exchange, _holders=lambda sockets: holders):
                with self.assertRaises(PermissionError, msg="changed socket owner accepted"):
                    retire(client, proxy, 32100, 123)
                self.assertEqual(exchange.call_count, 1)
        exchange = Mock(side_effect=[valid, b""])
        with patch.dict(retire.__globals__, _diag=exchange, _holders=lambda sockets: owner):
            retire(client, proxy, 32100, 123)
        self.assertEqual(exchange.call_args_list[0].args, (flow, None))
        self.assertEqual(exchange.call_args_list[1].args, (flow, cookie), "lost socket cookie")

    def test_worker_rejects_socket_drift(self):
        import os
        from unittest.mock import patch

        self.assertTrue(hasattr(self.owner, "identify"), "missing worker identity check")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            host, port = self.owner.address("zoro")
            sock.bind((host, port))
            expected = os.fstat(sock.fileno()).st_ino
            inspect = self.owner._listener
            with patch.dict(inspect.__globals__, _holders=lambda rows: {"holder": {13}}):
                self.assertEqual(inspect("zoro", 13), expected)
                with self.assertRaises(PermissionError, msg="foreign listener accepted"):
                    inspect("zoro", 14)
            with patch.dict(inspect.__globals__, _holders=lambda rows: {"holder": {13, 14}}):
                with self.assertRaises(PermissionError, msg="shared listener accepted"):
                    inspect("zoro", 13)
            read = inspect.__globals__["_listeners"]
            rows = read({port}, dns=True)
            address, inode = rows[port]
            for first, last in ((type(address)(0), inode), (address, inode + 1)):
                samples = iter([{port: (first, inode)}, {port: (first, last)}])
                with patch.dict(inspect.__globals__, _listeners=lambda *a, **kw: next(samples),
                                _holders=lambda rows: {"holder": {13}}):
                    with self.assertRaises(PermissionError, msg="listener drift accepted"):
                        inspect("zoro", 13)


class ResolverOwnership(unittest.TestCase):
    class Child:
        def __init__(self, pid):
            self.pid = pid
            self.status = None

        def poll(self):
            return self.status

    def setUp(self):
        import runpy
        from io import StringIO
        from unittest.mock import patch

        helper = runpy.run_path(str(ROOT / "router/lib/smartdns_exit.py"))
        admission = runpy.run_path(str(ROOT / "router/lib/local_outlets.py"))
        self.tables = {
            Path("/proc/net/tcp"): "sl local_address rem_address st\n",
            Path("/proc/net/tcp6"): "sl local_address remote_address st\n",
        }
        original = Path.open

        def inventory(path, *args, **kwargs):
            if path in self.tables:
                return StringIO(self.tables[path])
            return original(path, *args, **kwargs)

        proc = patch.object(Path, "open", inventory)
        proc.start()
        self.addCleanup(proc.stop)
        self.assertIn("ResolverController", tuple(admission), "no resolver retirement boundary")
        self.routes = helper["ResolverRoutes"]
        self.dns = helper
        self.model = SelectedExit.dual_model(self)
        self.owners = {}
        self.children = {"zoro": self.Child(11), "dmit": self.Child(12)}
        self.calls = []
        self.pool = admission["ResolverController"](self.policy(), identify=self.identify)

    def identify(self, name, child, fragment):
        owner, data, stamp = self.owners[name]
        if child is not owner or data != fragment:
            raise PermissionError("wrong owner or config")
        return stamp

    def policy(self):
        return self.routes(self.model, "/test/ca.pem")

    def attach(self, name, child):
        self.owners[name] = child, self.policy().fragment(name), str(child.pid).encode()
        self.pool.attach(name, child, protected=True)

    def observe(self, name, child, sequence, protected=True):
        return self.pool.observe(name, child, sequence, identity_ok=True,
                                 protected=protected, service_ready=True)

    def start_pair(self):
        for name, child in self.children.items():
            self.attach(name, child)
            self.assertFalse(self.observe(name, child, 1))
            self.assertTrue(self.observe(name, child, 2))

    def sent(self, name, child):
        self.calls.append((name, child.pid))

    def channel(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind((self.dns["_LOOPBACK"], 0))
        sock.settimeout(1)
        return sock

    def entry(self, **options):
        self.start_pair()
        self.front = self.channel()
        self.front.setblocking(False)
        self.workers = {name: self.channel() for name in self.children}
        self.assertIn("ResolverEntry", self.dns.keys(), "no datagram entry for the controller")
        entry = self.dns["ResolverEntry"](
            self.front, self.pool, address=lambda name: self.workers[name].getsockname(), **options
        )
        self.addCleanup(entry.close)
        return entry

    def dispatch(self, entry, packet):
        client = self.channel()
        client.connect(self.front.getsockname())
        client.send(packet)
        entry.step(0.1)
        return client

    @staticmethod
    def answer(request, marker):
        return (request[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + request[12:]
                + struct.pack("!HHHIH4B", 0xc00c, 1, 1, 12, 4, 192, 0, 2, marker))

    def test_entry_routes_the_wire_question_and_keeps_clients_separate(self):
        entry = self.entry()
        pending = []
        cases = (("x.Beta.Example", "dmit"), ("y.alpha.example", "zoro"),
                 ("x.Beta.Example", "dmit"), ("other.example", "zoro"))
        for i, (domain, name) in enumerate(cases, 1):
            packet = self.dns["build_dns_query"](domain, "A", 42)
            client = self.channel()
            client.sendto(packet, self.front.getsockname())
            entry.step(0.1)
            worker = self.workers[name]
            self.assert_quiet(*(sock for sock in self.workers.values() if sock is not worker))
            query, target = worker.recvfrom(4096)
            self.assertEqual(query[2:], packet[2:], "question changed during dispatch")
            pending.append((client, worker, target, query, packet, i))
        self.assertEqual(len({p[2] for p in pending}), 4, "client queries share a socket")
        for client, worker, target, query, packet, i in reversed(pending):
            worker.sendto(self.answer(query, i), target)
            entry.step(0.1)
            self.assert_quiet(*(p[0] for p in pending if p[0] is not client))
            self.assertEqual(client.recvfrom(4096), (self.answer(packet, i), self.front.getsockname()),
                             "reply went to wrong client")

    def assert_quiet(self, *sockets):
        import select

        unexpected = [sock.recvfrom(65535) for sock in select.select(sockets, [], [], 0)[0]]
        self.assertEqual(unexpected, [], "unexpected datagram")

    def test_entry_checks_wire_labels_and_query_framing_before_admission(self):
        from unittest.mock import patch

        entry = self.entry()
        q = self.dns["build_dns_query"]("beta.example", "A", 62)
        opt = struct.pack("!BHHIH", 0, 41, 1232, 0x8000, 0)
        single = q[:10] + b"\0\1" + q[12:]
        bad = [q[:11], q[:-1], q + b"\0", q[:12] + b"\0" + q[-4:],
               q[:12] + b"\x0cbeta.example\0" + q[-4:],
               q[:12] + b"\x40" + b"a" * 64 + q[12:], q[:12] + b"\xc0\x0c" + q[-4:],
               q[:12] + b"\x01\xff" + q[12:], q[:12] + b"\x01 " + q[12:],
               q[:12] + (b"\x3f" + b"z" * 63) * 4 + b"\0" + q[-4:],
               q[:-2] + b"\0\3", q[:-4] + b"\0\0\0\1", q[:-4] + b"\0\xfc\0\1",
               q[:4] + b"\0\2" + q[6:] + q[12:], q[:6] + b"\0\1" + q[8:],
               q[:8] + b"\0\1" + q[10:], single, single + opt[:-1],
               single + opt + b"x", single + b"\0\0\1" + opt[3:],
               single + opt[:-2] + b"\0\3abc", single + opt[:-2] + b"\0\4\0\1\0\1"]
        bad.extend(q[:2] + struct.pack("!H", flags) + q[4:]
                   for flags in (0x8100, 0x0900, 0x0300, 0x0140, 0x0103))
        with patch.object(self.pool, "begin", wraps=self.pool.begin) as admit:
            for index, packet in enumerate(bad):
                with self.subTest(index=index):
                    client = self.dispatch(entry, packet)
                    self.assert_quiet(client, *self.workers.values())
            self.assertEqual(admit.call_count, 0, "malformed query reached admission")
        extended = single + opt[:-2] + b"\0\x06\0\x0c\0\x02\0\0"
        self.dispatch(entry, extended)
        self.assertEqual(self.workers["dmit"].recv(4096)[2:], extended[2:])

    def test_entry_matches_reply_to_socket_id_question_and_type(self):
        entry = self.entry()
        q = self.dns["build_dns_query"]("beta.example", "A", 55)
        resolver = self.workers["dmit"]
        variants = (lambda r: r[:10], lambda r: bytes([r[0] ^ 1]) + r[1:],
                    lambda r: r.replace(b"beta", b"zeta"), lambda r: r[:2] + q[2:],
                    lambda r: r[:4] + b"\0\2" + r[6:], lambda r: r[:2] + b"\x89\x80" + r[4:],
                    lambda r: r[:-1], lambda r: r + b"x",
                    lambda r: r[:len(q)-4] + b"\0!" + r[len(q)-2:],
                    lambda r: r[:len(q)-2] + b"\0!" + r[len(q):], None)
        for index, change in enumerate(variants):
            with self.subTest(index=index):
                client = self.dispatch(entry, q)
                wire, target = resolver.recvfrom(4096)
                ok = self.answer(wire, 33)
                if change is None:
                    self.workers["zoro"].sendto(ok, target)
                else:
                    resolver.sendto(change(ok), target)
                entry.step(0)
                self.assert_quiet(client)
                resolver.sendto(ok.replace(b"beta", b"BETA"), target)
                entry.step(0.1)
                self.assertEqual(client.recv(4096), self.answer(q, 33).replace(b"beta", b"BETA"))

    def test_entry_returns_negative_and_non_address_replies(self):
        entry = self.entry()
        for rcode, kind in ((0, 65), (3, 28), (2, 1), (5, 16)):
            with self.subTest(rcode=rcode, kind=kind):
                packet = struct.pack("!6H", 99, 0x0110, 1, 0, 0, 0) + qname("x.alpha.example")
                packet += struct.pack("!HH", kind, 1)
                client = self.dispatch(entry, packet)
                server = self.workers["zoro"]
                query, target = server.recvfrom(4096)
                answer = struct.pack("!H", 0x8190 | rcode) + packet[4:]
                server.sendto(query[:2] + answer, target)
                entry.step(0.1)
                self.assertEqual(client.recv(4096), packet[:2] + answer)

    def assert_refused(self, client, packet):
        import select

        self.assertTrue(select.select([client], [], [], 0)[0], "no explicit failure")
        expected = packet[:2] + struct.pack("!5H", 0x8182, 1, 0, 0, 0) + packet[12:]
        self.assertEqual(client.recv(4096), expected, "stale answer reached client")
        self.assert_quiet(client)

    def test_entry_refuses_closed_and_replaced_workers(self):
        entry = self.entry()
        for name, domain in (("dmit", "beta.example"), ("zoro", "alpha.example")):
            q = self.dns["build_dns_query"](domain, "A", 42)
            client = self.dispatch(entry, q)
            server = self.workers[name]
            wire, source = server.recvfrom(4096)
            self.pool.close(name).status = 0
            blocked = self.dispatch(entry, q)
            self.assert_refused(blocked, q)
            self.assert_quiet(*self.workers.values())
            new = self.Child(100 + self.children[name].pid)
            self.attach(name, new)
            self.assertFalse(self.observe(name, new, 3))
            self.assert_refused(self.dispatch(entry, q), q)
            self.assertTrue(self.observe(name, new, 4))
            server.sendto(self.answer(wire, 1), source)
            entry.step(0.1)
            self.assert_refused(client, q)
            fresh = self.dispatch(entry, q)
            wire, source = server.recvfrom(4096)
            server.sendto(self.answer(wire, 2), source)
            entry.step(0.1)
            self.assertEqual(fresh.recv(4096), self.answer(q, 2))

    def test_entry_checks_policy_during_both_writes(self):
        from unittest.mock import patch

        entry = self.entry()
        ordinary = self.dns["build_dns_query"]("ordinary.example", "A", 44)
        fixed = self.dns["build_dns_query"]("alpha.example", "A", 44)
        server = self.workers["zoro"]
        first = self.dispatch(entry, ordinary)
        sent, old = server.recvfrom(4096)
        peer = self.dispatch(entry, fixed)
        pinned, addr = server.recvfrom(4096)
        begin = self.pool.begin

        def change(domain):
            pending = begin(domain)
            self.model["policy_epoch"] += 1
            self.model["diversion"]["state"] = "ACTIVE"
            self.pool.publish(self.policy())
            return pending

        with patch.object(self.pool, "begin", side_effect=change):
            self.assert_refused(self.dispatch(entry, ordinary), ordinary)
        self.assert_quiet(*self.workers.values())
        server.sendto(self.answer(sent, 1), old)
        server.sendto(self.answer(pinned, 2), addr)
        entry.step(0.1)
        self.assert_refused(first, ordinary)
        self.assertEqual(peer.recv(4096), self.answer(fixed, 2), "pin interrupted by diversion")
        self.dispatch(entry, ordinary)
        self.assertEqual(self.workers["dmit"].recv(4096)[2:], ordinary[2:])

    def test_entry_caps_each_exit_and_reclaims_expired_sockets(self):
        from unittest.mock import patch

        clock = [1.0]
        entry = self.entry(limit=1, timeout=2, clock=lambda: clock[0])
        q = self.dns["build_dns_query"]("alpha.example", "A", 82)
        first = self.dispatch(entry, q)
        server = self.workers["zoro"]
        request, target = server.recvfrom(4096)
        self.assert_refused(self.dispatch(entry, q), q)
        self.assert_quiet(*self.workers.values())
        other = self.dns["build_dns_query"]("beta.example", "A", 83)
        client = self.dispatch(entry, other)
        peer = self.workers["dmit"]
        wire, addr = peer.recvfrom(4096)
        peer.sendto(self.answer(wire, 3), addr)
        entry.step(0.1)
        self.assertEqual(client.recv(4096), self.answer(other, 3))
        clock[0] = 2.9
        with patch.object(entry._events, "select", return_value=[]) as wait:
            entry.step(5)
            self.assertAlmostEqual(wait.call_args.args[0], .1)
        server.sendto(self.answer(request, 4), target)
        clock[0] = 3.0
        entry.step(0)
        self.assert_refused(first, q)
        self.assert_quiet(server)
        self.dispatch(entry, q)
        self.assertEqual(server.recv(4096)[2:], q[2:], "expired slot not reclaimed")

    def test_entry_rechecks_deadline_after_identity(self):
        from unittest.mock import patch

        clock = [1.0]
        entry = self.entry(timeout=1, clock=lambda: clock[0])
        q = self.dns["build_dns_query"]("beta.example", "A", 42)
        server = self.workers["dmit"]

        def slow_check(*args):
            clock[0] += 1
            return self.identify(*args)

        with patch.object(self.pool, "_identify", side_effect=slow_check):
            self.assert_refused(self.dispatch(entry, q), q)
        self.assert_quiet(server)
        client = self.dispatch(entry, q)
        wire, addr = server.recvfrom(4096)
        server.sendto(self.answer(wire, 3), addr)
        with patch.object(self.pool, "_identify", side_effect=slow_check):
            entry.step(0.1)
        self.assert_refused(client, q)

    def test_entry_requires_separate_local_nonblocking_endpoints(self):
        factory = self.dns["ResolverEntry"]
        loopback = self.dns["_LOOPBACK"]
        front = self.channel()
        address = {"zoro": (loopback, 16053), "dmit": (loopback, 16054)}.get

        def reject(listener, lookup, **options):
            with self.assertRaises(ValueError, msg="unsafe entry accepted"):
                entry = factory(listener, self.pool, address=lookup, **options)
                entry.close()

        reject(front, address)
        front.setblocking(False)
        for target in ((loopback, 16054), (loopback, 6053), front.getsockname(),
                       ("localhost", 16053), (loopback, 0), (loopback, True)):
            with self.subTest(target=target):
                reject(front, lambda name: target if name == "zoro" else address(name))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wildcard:
            wildcard.bind(("", 0))
            wildcard.setblocking(False)
            reject(wildcard, address)
        for option, values in (("timeout", [False, 0, -1, float("nan"), float("inf"), 31]),
                               ("limit", [True, 0, 1.5, 257])):
            for value in values:
                with self.subTest(option=option, value=value):
                    reject(front, address, **{option: value})
        front.connect(address("zoro"))
        reject(front, address)

    def test_entry_silent_worker_timeout_and_close(self):
        now = [0.0]
        entry = self.entry(timeout=2, clock=lambda: now[0])
        q = self.dns["build_dns_query"]("beta.example", "AAAA", 7)
        first = self.dispatch(entry, q)
        server = self.workers["dmit"]
        wire, target = server.recvfrom(4096)
        now[0] = 2
        entry.step(0)
        self.assert_refused(first, q)
        server.sendto(wire[:2] + b"\x81\x83" + wire[4:], target)
        entry.step(0)
        self.assert_quiet(first)
        self.dispatch(entry, q)
        _, port = server.recvfrom(4096)
        entry.close()
        entry.close()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            check.bind(port)
        self.assertGreaterEqual(self.front.fileno(), 0, "closed the caller's listener")

    def test_entry_expired_slot_does_not_refuse_a_fresh_request(self):
        now = [0.0]
        entry = self.entry(limit=1, timeout=2, clock=lambda: now[0])
        q = self.dns["build_dns_query"]("alpha.example", "A", 77)
        stale = self.dispatch(entry, q)
        server = self.workers["zoro"]
        server.recv(4096)
        now[0] = 2
        fresh = self.dispatch(entry, q)
        self.assert_refused(stale, q)
        self.assert_quiet(fresh)
        wire, target = server.recvfrom(4096)
        server.sendto(self.answer(wire, 6), target)
        entry.step(.1)
        self.assertEqual(fresh.recv(4096), self.answer(q, 6))

    def test_entry_ignores_malformed_records_before_a_valid_answer(self):
        entry = self.entry()
        q = self.dns["build_dns_query"]("beta.example", "A", 80)
        server = self.workers["dmit"]
        opt = struct.pack("!BHHIH", 0, 41, 1232, 0, 0)
        reply = self.answer(q, 1)
        extra = reply[:10] + b"\0\1" + reply[12:]
        for index, malformed in enumerate((reply[:-6] + b"\0\3abc",
                                           extra + opt[:-2] + b"\0\4\0\1\0\1",
                                           extra + b"\xc0\x0c" + opt[1:],
                                           reply[:10] + b"\0\2" + reply[12:] + opt * 2,
                                           reply[:len(q)] + opt)):
            with self.subTest(index=index):
                client = self.dispatch(entry, q)
                wire, target = server.recvfrom(4096)
                server.sendto(wire[:2] + malformed[2:], target)
                entry.step(0.1)
                self.assert_quiet(client)
                server.sendto(self.answer(wire, 1), target)
                entry.step(0.1)
                self.assertEqual(client.recv(4096), reply)

    def test_entry_preserves_complete_referrals_and_binary_types(self):
        import select

        entry = self.entry()
        server = self.workers["zoro"]
        packet = struct.pack("!6H", 81, 0x0100, 1, 0, 0, 0)
        packet += qname("alpha.example") + struct.pack("!HH", 65, 1)
        client = self.dispatch(entry, packet)
        wire, target = server.recvfrom(4096)
        # Type 65 and 97 differ only in the ASCII case bit. Only names may fold.
        server.sendto(wire[:2] + b"\x81\x83" + wire[4:-4] + struct.pack("!HH", 97, 1), target)
        entry.step(0.1)
        self.assert_quiet(client)
        answer = struct.pack("!5H", 0x8180, 1, 0, 1, 1) + packet[12:]
        target_name = b"\x02ns\xc0\x0c"
        answer += struct.pack("!HHHIH", 0xc00c, 2, 1, 60, len(target_name))
        owner = 0xc000 + 2 + len(answer)
        answer += target_name + struct.pack("!HHHIH4B", owner, 1, 1, 60, 4, 192, 0, 2, 50)
        server.sendto(wire[:2] + answer, target)
        entry.step(0.1)
        self.assertTrue(select.select([client], [], [], 0)[0], "valid compressed reply lost")
        self.assertEqual(client.recv(4096), packet[:2] + answer)

    def test_entry_does_not_retry_an_uncertain_reply(self):
        from unittest.mock import patch

        entry = self.entry()
        q = self.dns["build_dns_query"]("beta.example", "A", 90)
        client = self.dispatch(entry, q)
        server = self.workers["dmit"]
        wire, addr = server.recvfrom(4096)
        server.sendto(self.answer(wire, 1), addr)
        with patch.object(socket.socket, "sendto", side_effect=BlockingIOError) as send:
            entry.step(0.1)
            entry.step(0)
            self.assertEqual(send.call_count, 1, "uncertain delivery retried")
        self.assert_quiet(client, server)
        self.assertFalse(entry._pending, "uncertain reply retained")

    def test_entry_reports_failure_without_echoing_extensions(self):
        entry = self.entry()
        q = self.dns["build_dns_query"]("alpha.example", "A", 19)
        opt = struct.pack("!BHHIH", 0, 41, 1232, 0x8000, 0)
        query = q[:2] + b"\x01\x30" + q[4:10] + b"\0\1" + q[12:] + opt
        client = self.dispatch(entry, query)
        server = self.workers["zoro"]
        request, addr = server.recvfrom(4096)
        reply = request[:2] + b"\x81\x90" + request[4:]
        server.sendto(reply, addr)
        entry.step(0.1)
        self.assertEqual(client.recv(4096), q[:2] + reply[2:])
        self.pool.close("zoro")
        blocked = self.dispatch(entry, query)
        self.assertEqual(blocked.recv(4096), q[:2] + b"\x81\x92" + q[4:], "invalid failure header")
        self.assert_quiet(*self.workers.values())

    def test_entry_fails_an_unreachable_worker_without_losing_the_peer(self):
        entry = self.entry(limit=1)
        q = self.dns["build_dns_query"]("alpha.example", "A", 12)
        self.workers["zoro"].close()
        client = self.dispatch(entry, q)
        entry.step(0.2)
        self.assert_refused(client, q)
        self.assertFalse(entry._pending, "failed worker socket retained")
        other = self.dns["build_dns_query"]("beta.example", "A", 12)
        client = self.dispatch(entry, other)
        peer = self.workers["dmit"]
        wire, addr = peer.recvfrom(4096)
        peer.sendto(self.answer(wire, 9), addr)
        entry.step(0.1)
        self.assertEqual(client.recv(4096), self.answer(other, 9))

    def test_exit_must_retire_before_replacement(self):
        self.start_pair()
        old = self.children["dmit"]
        new = self.Child(13)
        self.assertIs(self.pool.close("dmit"), old)
        with self.assertRaises(PermissionError, msg="closed worker accepted a pin"):
            self.pool.begin("beta.example")
        # Make the replacement independently valid while its predecessor is alive.
        with self.assertRaisesRegex(PermissionError, "prior resolver not retired",
                                    msg="replaced a live worker"):
            self.attach("dmit", new)
        self.pool.begin("alpha.example").send(self.sent)
        old.status = 0
        self.attach("dmit", new)
        self.assertFalse(self.observe("dmit", old, 3), "late result advanced replacement")
        self.assertFalse(self.observe("dmit", new, 4), "inherited a good round")
        self.assertFalse(self.observe("dmit", new, 5, protected=False))
        self.assertFalse(self.observe("dmit", new, 6))
        self.assertTrue(self.observe("dmit", new, 7))
        self.pool.begin("beta.example").send(self.sent)
        self.assertEqual(self.calls, [("zoro", 11), ("dmit", 13)])

    def test_lookup_consumes_each_write_once(self):
        self.start_pair()
        lookup = self.pool.begin("beta.example")
        lookup.send(self.sent)
        with self.assertRaises(PermissionError, msg="question sent twice"):
            lookup.send(self.sent)
        lookup.reply(self.sent)
        with self.assertRaises(PermissionError, msg="answer sent twice"):
            lookup.reply(self.sent)
        with self.assertRaises(PermissionError, msg="answer without a question"):
            self.pool.begin("beta.example").reply(self.sent)

        def uncertain(name, child):
            raise OSError("unknown send outcome")

        lookup = self.pool.begin("alpha.example")
        with self.assertRaises(OSError):
            lookup.send(uncertain)
        for action in (lookup.send, lookup.reply):
            with self.assertRaises(PermissionError, msg="retried an uncertain write"):
                action(self.sent)
        self.assertEqual(self.calls, [("dmit", 12)] * 2)

    def test_surviving_transport_blocks_only_its_exit(self):
        import ipaddress

        def address(text):
            raw = ipaddress.ip_address(text).packed
            return "".join(f"{word:08X}" for word, in struct.iter_unpack("=I", raw))

        self.start_pair()
        self.pool.close("zoro").status = 0
        new = self.Child(14)
        empty = self.tables.copy()
        tcp, tcp6 = self.tables
        for table, ip in ((tcp, "127.0.0.1"), (tcp6, "::1"), (tcp6, "::ffff:127.0.0.1")):
            for local, remote in ((7890, 51234), (51234, 7890)):
                a = f"{address(ip)}:{local:04X}"
                b = f"{address(ip)}:{remote:04X}"
                self.tables[table] = empty[table] + f"0: {a} {b} 01 0:0 0:0 0 0 0 123\n"
                with self.assertRaisesRegex(PermissionError, "transport not retired",
                                            msg="surviving connection accepted"):
                    self.attach("zoro", new)
                self.pool.begin("beta.example").send(self.sent)
                self.tables.update(empty)
        self.tables[tcp] += f"0: 00000000:CAFE {address('192.0.2.1')}:1ED2 01 0:0 0:0 0 0 0 123\n"
        self.attach("zoro", new)
        self.assertFalse(self.observe("zoro", new, 3))
        self.tables[tcp] += "1: 00000000:1ED2 00000000:CAFE 01 0:0 0:0 0 0 0 123\n"
        with self.assertRaisesRegex(PermissionError, "transport not retired",
                                    msg="transport appeared before release"):
            self.observe("zoro", new, 4)
        with self.assertRaises(PermissionError):
            self.pool.begin("alpha.example")
        self.tables.update(empty)
        self.assertFalse(self.observe("zoro", new, 5))
        self.assertTrue(self.observe("zoro", new, 6))
        self.assertEqual(self.calls, [("dmit", 12)] * 6)

    def test_mapped_peer_without_implicit_ipv4_classification(self):
        from ipaddress import IPv6Address
        from unittest.mock import patch

        # Some runtimes classify only the native IPv6 loopback. Do not let
        # the host's implicit delegation hide the mapped-address check.
        peer = IPv6Address((0xffff << 32) + 0x7f000001)
        raw = "".join(f"{word:08X}" for word, in struct.iter_unpack("=I", peer.packed))
        self.tables[Path("/proc/net/tcp6")] += (
            f"0: {'0'*32}:CAFE {raw}:1ED3 01 0:0 0:0 0 0 0 123\n"
        )
        native_only = property(lambda ip: int(ip) == 1)
        with patch.object(IPv6Address, "is_loopback", native_only):
            self.assertFalse(peer.is_loopback)
            self.assertTrue(peer.ipv4_mapped.is_loopback)
            with self.assertRaisesRegex(PermissionError, "transport not retired",
                                        msg="mapped resolver connection accepted"):
                self.attach("dmit", self.children["dmit"])
            self.attach("zoro", self.children["zoro"])

    def test_unknown_inventory_is_not_idle(self):
        tcp, tcp6 = self.tables
        header = self.tables[tcp6]
        for bad in ("", "sl local_address other st\n", header + "0: truncated\n",
                    header + f"0: {'0'*32}:CAFE broken 01 0 0 0 0 0 123\n",
                    header + f"0: {'0'*32}:CAFE {'0'*32}:1ED3 ?? 0 0 0 0 0 123\n"):
            self.tables[tcp6] = bad
            with self.assertRaisesRegex(PermissionError, "inventory", msg="unknown inventory accepted"):
                self.attach("dmit", self.children["dmit"])
        self.tables[tcp6] = header
        self.tables[tcp] += "0: 00000000:1ED3 00000000:0000 0A 0 0 0 0 0 123\n"
        self.tables[tcp] += "1: 00000000:1ED3 00000000:CAFE 06 0 0 0 0 0 0\n"
        self.start_pair()

    def test_owner_change_closes_pending_writes(self):
        self.start_pair()
        for name, suffix, stage in (("zoro", "alpha", "send"), ("dmit", "beta", "reply")):
            key = suffix + ".example"
            request = self.pool.begin(key)
            if stage == "reply":
                request.send(self.sent)
            child, fragment, stamp = self.owners[name]
            self.owners[name] = child, fragment, stamp + b"changed"
            with self.assertRaisesRegex(PermissionError, "changed", msg="stale listener used"):
                getattr(request, stage)(self.sent)
            self.owners[name] = child, fragment, stamp
            with self.assertRaises(PermissionError, msg="identity restored without retirement"):
                self.pool.begin(key)
        self.assertEqual(self.calls, [("dmit", 12)])

    def test_worker_registration_and_recovery_boundaries(self):
        child = self.children["zoro"]
        self.owners["zoro"] = child, self.policy().fragment("zoro"), b"generation"
        with self.assertRaises(PermissionError, msg="unprotected start"):
            self.pool.attach("zoro", child, protected=1)
        self.attach("zoro", child)
        with self.assertRaisesRegex(PermissionError, "shared", msg="duplicate owner"):
            self.attach("dmit", self.Child(child.pid))
        for seq in (1, 1, 2, 4):
            self.assertFalse(self.observe("zoro", child, seq), "stale or skipped interval")
            with self.assertRaises(PermissionError, msg="premature release"):
                self.pool.begin("alpha.example")
        self.assertFalse(self.pool.observe("zoro", child, 5, identity_ok=True, protected=True,
                                           service_ready=1), "non-boolean readiness")
        self.assertFalse(self.observe("zoro", child, 6))
        self.assertTrue(self.observe("zoro", child, 7))
        child.status = 0
        with self.assertRaises(PermissionError, msg="exited resolver accepted"):
            self.pool.begin("alpha.example")

    def test_policy_publication_rejects_stale_or_changed_inputs(self):
        self.start_pair()
        pending = self.pool.begin("ordinary.example")
        self.model["policy_epoch"] -= 1
        with self.assertRaisesRegex(ValueError, "stale", msg="stale policy accepted"):
            self.pool.publish(self.policy())
        self.model["policy_epoch"] += 1
        self.model["overrides"] = [{"target_exit": "dmit"}]
        with self.assertRaisesRegex(ValueError, "conflicting", msg="same epoch rerouted"):
            self.pool.publish(self.policy())
        self.model["policy_epoch"] += 1
        self.model["overrides"].clear()
        self.pool.publish(self.policy())
        self.model["protected_domains"]["fixed_b"].append("ordinary.example")
        with self.assertRaisesRegex(ValueError, "configuration", msg="changed pin set accepted"):
            self.pool.publish(self.policy())
        pending.send(self.sent)
        self.pool.begin("ordinary.example").send(self.sent)
        self.assertEqual(self.calls, [("zoro", 11)] * 2)

    def test_installed_snapshot_cannot_change_outside_publication(self):
        routes = self.policy()
        self.pool.publish(routes)
        self.start_pair()
        for field, value in (("general", "dmit"), ("epoch", 1)):
            with self.subTest(field=field), self.assertRaises(AttributeError, msg="mutable DNS snapshot"):
                setattr(routes, field, value)
        self.pool.begin("ordinary.example").send(self.sent)
        self.assertEqual(self.calls, [("zoro", 11)])

    def test_lookup_cannot_cross_replacement(self):
        self.start_pair()
        queued = self.pool.begin("alpha.example")
        sent = self.pool.begin("alpha.example")
        sent.send(self.sent)
        peer = self.pool.begin("beta.example")
        self.pool.close("zoro").status = 0
        new = self.Child(13)
        self.attach("zoro", new)
        self.assertFalse(self.observe("zoro", new, 3))
        self.assertTrue(self.observe("zoro", new, 4))
        with self.assertRaises(PermissionError, msg="old request crossed retirement"):
            queued.send(self.sent)
        self.assertTrue(hasattr(sent, "reply"), "missing reply check")
        with self.assertRaises(PermissionError, msg="old reply crossed retirement"):
            sent.reply(self.sent)
        peer.send(self.sent)
        self.pool.begin("alpha.example").send(self.sent)
        self.assertEqual(self.calls, [("zoro", 11), ("dmit", 12), ("zoro", 13)])

    def test_diversion_round_trip_preserves_only_pins(self):
        self.start_pair()
        queued = self.pool.begin("ordinary.example")
        sent = self.pool.begin("compat.example")
        sent.send(self.sent)
        pin = self.pool.begin("alpha.example")
        self.assertTrue(hasattr(self.pool, "publish"), "missing committed change")
        for state in ("ACTIVE", "NONE"):
            self.model["diversion"]["state"] = state
            self.model["policy_epoch"] += 1
            self.pool.publish(self.policy())
            self.pool.begin("ordinary.example").send(self.sent)
        for action in (queued.send, sent.reply):
            with self.assertRaises(PermissionError, msg="general route changed twice"):
                action(self.sent)
        pin.send(self.sent)
        self.assertEqual(self.calls, [("zoro", 11), ("dmit", 12), ("zoro", 11), ("zoro", 11)])


if __name__ == "__main__":
    unittest.main(verbosity=2)
