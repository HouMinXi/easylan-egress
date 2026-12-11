#!/usr/bin/env python3
"""Shared SmartDNS outlet and semantic DNS-response helpers."""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from typing import Any

QTYPE_MAP = {"A": 1, "AAAA": 28}


def parse_dns_response(
    packet: bytes, expected_txid: int, expected_qname: str, expected_qtype: str
) -> dict[str, Any]:
    """Validate questions and declared answers before following aliases."""
    expected_code = QTYPE_MAP[expected_qtype.upper()]
    result = {
        "ok": False,
        "rcode": None,
        "addresses": [],
        "cnames": [],
        "min_ttl": None,
        "tc": False,
        "error": "short_header",
    }
    question = build_dns_query(expected_qname, expected_qtype, expected_txid)[
        12:
    ]
    end = 12 + len(question)
    if len(packet) < end:
        return result
    if packet[:2] != struct.pack(">H", expected_txid):
        result["error"] = "txid_mismatch"
        return result
    if packet[12:end].lower() != question.lower():
        result["error"] = "question_mismatch"
        return result
    flags, questions, answers = struct.unpack_from(">3H", packet, 2)
    result["rcode"] = flags & 15
    result["tc"] = bool(flags & 0x0200)
    if flags & 0xF800 != 0x8000 or questions != 1:
        result["error"] = "invalid_header"
        return result
    if flags & 0x020F or not answers:
        result["error"] = "dns_error_or_empty_answer"
        return result
    names = {}

    def read_name(pos, limit):
        labels, offsets = [], []
        while True:
            if pos >= limit:
                raise ValueError("incomplete name")
            start = pos
            size = packet[pos]
            pos += 1
            if size & 0xC0 == 0xC0:
                if pos >= limit:
                    raise ValueError("incomplete pointer")
                target = ((size & 0x3F) << 8) | packet[pos]
                if target >= start or target not in names:
                    raise ValueError("pointer is not a prior name boundary")
                offsets.append((start, len(labels)))
                labels.extend(names[target])
                pos += 1
                break
            if size > 63 or pos + size > limit:
                raise ValueError("invalid label")
            offsets.append((start, len(labels)))
            if not size:
                break
            labels.append(packet[pos:pos + size].lower())
            pos += size
        if sum(len(label) + 1 for label in labels) + 1 > 255:
            raise ValueError("expanded name too long")
        name = tuple(labels)
        for offset, index in offsets:
            names[offset] = name[index:]
        return name, pos

    try:
        queried, question_end = read_name(12, end - 4)
        if question_end != end - 4:
            raise ValueError("invalid question name")
        pos = end
        addresses, aliases = {}, {}
        for _ in range(answers):
            owner, pos = read_name(pos, len(packet))
            if pos + 10 > len(packet):
                raise ValueError("incomplete record header")
            kind, cls, ttl, size = struct.unpack_from(">HHIH", packet, pos)
            pos += 10
            data_end = pos + size
            if data_end > len(packet):
                raise ValueError("incomplete record data")
            if cls == 1 and kind == expected_code:
                if size != (4 if kind == 1 else 16):
                    raise ValueError("invalid address record size")
                address = str(ipaddress.ip_address(packet[pos:data_end]))
                addresses.setdefault(owner, []).append((address, ttl))
            elif cls == 1 and kind == 5:
                target, target_end = read_name(pos, data_end)
                if target_end != data_end:
                    raise ValueError("trailing CNAME data")
                if owner in aliases and aliases[owner] != target:
                    raise ValueError("conflicting CNAME targets")
                aliases[owner] = target
            pos = data_end
        if addresses.keys() & aliases.keys():
            raise ValueError("CNAME owner also has an address record")
        current, seen = queried, set()
        while current in aliases:
            if current in seen:
                raise ValueError("CNAME cycle")
            seen.add(current)
            current = aliases[current]
            result["cnames"].append(b".".join(current).decode("ascii"))
        records = addresses.get(current, [])
    except (ValueError, UnicodeError) as exc:
        result["error"] = "malformed_answer:" + str(exc)
        return result
    result["addresses"] = [row[0] for row in records]
    result["min_ttl"] = min((row[1] for row in records), default=None)
    result["ok"] = bool(records)
    result["error"] = "" if records else "no_matching_answer_records"
    return result


def build_dns_query(qname: str, qtype: str, txid: int) -> bytes:
    """Build one recursive DNS query after validating its wire-name bounds."""
    kind = qtype.upper()
    if kind not in QTYPE_MAP:
        raise ValueError(f"unsupported DNS query type: {qtype!r}")
    labels = qname.strip().rstrip(".").split(".")
    if not labels or any(not label for label in labels):
        raise ValueError("empty DNS label")
    encoded = bytearray()
    for label in labels:
        raw = label.encode("ascii", errors="strict")
        if len(raw) > 63:
            raise ValueError("DNS label exceeds 63 octets")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    if len(encoded) > 255:
        raise ValueError("DNS wire name exceeds 255 octets")
    return (
        struct.pack(">6H", txid, 0x0100, 1, 0, 0, 0)
        + bytes(encoded)
        + struct.pack(">HH", QTYPE_MAP[kind], 1)
    )


def probe_udp(
    server: str,
    port: int,
    qname: str,
    qtype: str,
    timeout_s: float,
    sent_path: str | None = None,
) -> dict[str, Any]:
    """Send one UDP query and return the semantic parser's result."""
    address = str(ipaddress.ip_address(server))
    if not 1 <= port <= 65535:
        raise ValueError("DNS port out of range")
    if timeout_s <= 0 or timeout_s > 30:
        raise ValueError("DNS timeout out of range")
    txid = struct.unpack(">H", os.urandom(2))[0]
    query = build_dns_query(qname, qtype, txid)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout_s)
        sock.connect((address, port))
        sock.send(query)
        if sent_path:
            with open(sent_path, "w", encoding="ascii") as marker:
                marker.write("sent")
        reply = sock.recv(65535)
    return parse_dns_response(reply, txid, qname, qtype)


def render(mode: str, ca_file: str) -> bytes:
    """Derive the default encrypted upstreams without changing site rules."""
    if mode not in {"zoro", "surflare", "blocked"}:
        raise ValueError("unknown selected DNS mode")
    if not ca_file or any(
        char.isspace() or char in "#'\"\\" for char in ca_file
    ):
        raise ValueError("unsupported CA path")
    lines = [
        "# Derived from the requested exit; do not edit.",
        "serve-expired no",
    ]
    if mode != "blocked":
        port = 7890 if mode == "zoro" else 10808
        lines.extend(
            [
                f"ca-file {ca_file}",
                f"proxy-server socks5://127.0.0.1:{port} -name selected",
                (
                    'server-https https://cloudflare-dns.com/dns-query '
                    '-host-ip 1.1.1.1 -group foreign -proxy selected'
                ),
                "server-https https://dns.google/dns-query -host-ip 8.8.8.8"
                " -group foreign -proxy selected",
            ]
        )
    return ("\n".join(lines) + "\n").encode("utf-8")


def config_lines(data: bytes):
    """Read the supported, unconditional SmartDNS line syntax."""
    import shlex

    for line in data.decode("utf-8", errors="strict").splitlines():
        words = shlex.split(line, comments=True)
        if words:
            yield words


def enrollment_requested(
    custom_data: bytes, selected_present: bool, prior: bool = False
) -> bool:
    """Detect ownership without parsing unrelated site configuration."""
    from pathlib import Path

    mentions = False
    for line in custom_data.splitlines():
        # Enrollment detection must not parse unrelated, unowned site syntax.
        if (
            line.split(None, 1)[:1] != [b"conf-file"]
            or b"selected-exit.conf" not in line
        ):
            continue
        mentions = any(
            Path(word).name == "selected-exit.conf"
            for words in config_lines(line)
            for word in words[1:]
        )
        if mentions:
            break
    return prior or mentions or selected_present


def inspect_enrollment(
    conf_dir, files=None, rendered=None, prior=False
) -> bool:
    """Validate the include tree before treating a site as managed."""
    from pathlib import Path

    conf_dir = Path(conf_dir).absolute()
    selected = conf_dir / "selected-exit.conf"
    custom = conf_dir / "custom.conf"

    def read(path):
        if files is not None:
            key = (
                "rendered"
                if path == rendered
                else "conf/" + str(path.relative_to(conf_dir))
            )
            if key not in files:
                raise ValueError("missing included configuration: " + key)
            return files[key]
        if path.is_symlink() or not path.is_file():
            raise ValueError(
                "included configuration must be a regular file: " + str(path)
            )
        return path.read_bytes()

    def exists(path):
        if files is not None:
            return "conf/" + str(path.relative_to(conf_dir)) in files
        return path.exists() or path.is_symlink()

    custom_data = read(custom) if exists(custom) else b""
    if not enrollment_requested(custom_data, exists(selected), prior):
        return False
    selected_count = 0
    custom_count = 0
    stack = set()

    def walk(path, depth=0, in_group=False):
        nonlocal selected_count, custom_count
        if depth > 32 or path in stack:
            raise ValueError("recursive configuration include")
        if path == selected:
            if in_group:
                raise ValueError("selected exit include is conditional")
            selected_count += 1
            return
        if path == custom:
            if in_group:
                raise ValueError("custom configuration include is conditional")
            custom_count += 1
        stack.add(path)
        group = in_group
        for words in config_lines(read(path)):
            key = words[0]
            if key == "group-begin":
                if group:
                    raise ValueError(
                        "nested query-rule groups are unsupported"
                    )
                group = True
            elif key == "group-end":
                if not group:
                    raise ValueError("unmatched query-rule group end")
                group = False
            elif key == "conf-file":
                if len(words) != 2 or any(c in words[1] for c in "*?[]"):
                    raise ValueError("unsupported configuration include")
                included = Path(words[1])
                if not included.is_absolute():
                    included = path.parent / included
                included = Path(os.path.normpath(included))
                if not included.is_relative_to(conf_dir):
                    raise ValueError(
                        "include escapes managed configuration directory"
                    )
                if files is None and not included.parent.resolve(
                    strict=True
                ).is_relative_to(conf_dir.resolve(strict=True)):
                    raise ValueError(
                        "include escapes managed configuration directory"
                    )
                walk(included, depth + 1, group)
            elif key in {
                "server",
                "server-tcp",
                "server-tls",
                "server-https",
                "server-quic",
            }:
                if "-exclude-default-group" not in words:
                    raise ValueError(
                        "competing default upstream outside selected exit"
                    )
            elif key == "serve-expired" and words[1:] != ["no"]:
                raise ValueError(
                    "expired answers conflict with selected exit policy"
                )
        if group != in_group:
            raise ValueError("unclosed query-rule group")
        stack.remove(path)

    walk(Path(rendered) if rendered is not None else custom)
    if selected_count != 1 or custom_count != 1:
        raise ValueError(
            "selected exit requires one unconditional custom/include chain"
        )
    return True


def atomic_write(path, data: bytes, mode: int = 0o644):
    """Replace a derived file only after writing the complete payload."""
    import tempfile
    from pathlib import Path

    path = Path(path)
    fd, name = tempfile.mkstemp(
        prefix="." + path.name + ".tmp.", dir=path.parent
    )
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), mode)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def prepare(conf_dir, mode: str, ca_file, rendered=None, prior=False) -> str:
    """Write the owned fragment; leave unenrolled installations alone."""
    from pathlib import Path
    import ssl

    if mode not in {"zoro", "surflare", "blocked"}:
        raise ValueError("unknown selected DNS mode")
    if not inspect_enrollment(conf_dir, rendered=rendered, prior=prior):
        return "unmanaged"
    ca = Path(ca_file)
    if not ca.is_file():
        raise ValueError("CA bundle missing or not a regular file")
    ssl.create_default_context(cafile=str(ca))
    payload = render(mode, str(ca))
    selected = Path(conf_dir) / "selected-exit.conf"
    if selected.is_symlink():
        raise ValueError("selected exit fragment must not be a symlink")
    if selected.is_file() and selected.read_bytes() == payload:
        return "unchanged"
    atomic_write(selected, payload)
    return "changed"


def activation_identity(
    conf_dir, mode, ca_file, rendered, stable, processes, proc_root
):
    """Bind checked configuration to the process instances loading it."""
    import hashlib
    from pathlib import Path

    if not inspect_enrollment(conf_dir, rendered=rendered, prior=True):
        raise ValueError("resolver is not enrolled")
    fragment = Path(conf_dir) / "selected-exit.conf"
    if fragment.is_symlink():
        raise ValueError("selected fragment differs from requested mode")
    payload = fragment.read_bytes()
    if payload != render(mode, str(ca_file)):
        raise ValueError("selected fragment differs from requested mode")
    tokens = sorted(processes.split())
    if not stable or not tokens:
        raise ValueError("missing stable configuration or process identity")
    for token in tokens:
        pid, ticks = token.split(":")
        if not pid.isdigit() or int(pid) <= 1 or not ticks.isdigit():
            raise ValueError("invalid process identity")
        directory = Path(proc_root) / pid
        fields = (directory / "stat").read_text().rsplit(") ", 1)[1].split()
        argv = (directory / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
        configs = [
            argv[i + 1] for i, word in enumerate(argv[:-1]) if word == b"-c"
        ]
        if fields[0] in {"Z", "X", "x"} or fields[19] != ticks:
            raise ValueError("resolver process identity changed")
        if configs != [os.fsencode(rendered)]:
            raise ValueError(
                "resolver does not select the rendered configuration"
            )
    return {
        "mode": mode,
        "stable": stable,
        "processes": " ".join(tokens),
        "fragment": hashlib.sha256(payload).hexdigest(),
        "ca": hashlib.sha256(Path(ca_file).read_bytes()).hexdigest(),
    }


def invalidate_activation(state_dir):
    """Invalidate before lifecycle or restored configuration takes effect."""
    from pathlib import Path

    (Path(state_dir) / "activation.json").unlink(missing_ok=True)


def check_activation(state_dir, identity):
    """Absence or drift cannot be upgraded to a successful restart witness."""
    import json
    from pathlib import Path

    try:
        path = Path(state_dir) / "activation.json"
        if path.is_symlink():
            return False
        return json.loads(path.read_bytes()) == identity
    except (OSError, ValueError):
        return False


def record_activation(state_dir, identity):
    """Called after the controller bounces, checks and flushes DNS."""
    import json
    from pathlib import Path

    state = Path(state_dir)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write(
        state / "activation.json",
        json.dumps(identity, sort_keys=True).encode() + b"\n",
        0o600,
    )


def main(argv: list[str] | None = None) -> int:
    """Shell parser/probe interface; output contains no resolver secrets."""
    import argparse

    from pathlib import Path

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    control = subparsers.add_parser("ctl")
    control.add_argument(
        "action",
        choices=(
            "inspect",
            "prepare",
            "invalidate",
            "check",
            "record",
            "identity",
        ),
    )
    control.add_argument("conf_dir", type=Path)
    control.add_argument("state_dir", type=Path)
    control.add_argument("rendered", type=Path)
    control.add_argument("ca", type=Path)
    control.add_argument("mode")
    control.add_argument("stable")
    control.add_argument("processes")
    control.add_argument("proc_root", type=Path)
    parse_parser = subparsers.add_parser("parse-dns")
    parse_parser.add_argument("txid", type=lambda value: int(value, 0))
    parse_parser.add_argument("qname")
    parse_parser.add_argument("qtype", choices=("A", "AAAA"))
    parse_parser.add_argument("packet_hex")
    probe_parser = subparsers.add_parser("probe")
    probe_parser.add_argument("server")
    probe_parser.add_argument("port", type=int)
    probe_parser.add_argument("qname")
    probe_parser.add_argument("qtype", choices=("A", "AAAA"))
    probe_parser.add_argument("timeout_s", type=float)
    probe_parser.add_argument("--sent-file")
    probe_parser.add_argument("--expect-unavailable", action="store_true")
    validate_parser = subparsers.add_parser("validate")
    validate_parser.add_argument("server")
    validate_parser.add_argument("port", type=int)
    validate_parser.add_argument("qname")
    validate_parser.add_argument("qtype", choices=("A", "AAAA"))
    args = parser.parse_args(argv)
    if args.command == "ctl":
        try:
            prior = (args.state_dir / "activation.json").exists()
            if args.action == "invalidate":
                invalidate_activation(args.state_dir)
                return 0
            if not inspect_enrollment(
                args.conf_dir, rendered=args.rendered, prior=prior
            ):
                print("unmanaged")
                return 0
            if args.action == "inspect":
                print("managed")
                return 0
            if args.action == "prepare":
                print(
                    prepare(
                        args.conf_dir, args.mode, args.ca, args.rendered, prior
                    )
                )
                return 0
            if args.action == "identity":
                import hashlib
                import json
                import ssl

                ssl.create_default_context(cafile=str(args.ca))
                fragment = args.conf_dir / "selected-exit.conf"
                if fragment.is_symlink():
                    raise ValueError(
                        "selected fragment differs from requested mode"
                    )
                payload = fragment.read_bytes()
                if payload != render(args.mode, str(args.ca)):
                    raise ValueError(
                        "selected fragment differs from requested mode"
                    )
                print(
                    json.dumps(
                        {
                            "stable": args.stable,
                            "ca": hashlib.sha256(
                                args.ca.read_bytes()
                            ).hexdigest(),
                            "fragment": hashlib.sha256(payload).hexdigest(),
                        },
                        sort_keys=True,
                    )
                )
                return 0
            identity = activation_identity(
                args.conf_dir,
                args.mode,
                args.ca,
                args.rendered,
                args.stable,
                args.processes,
                args.proc_root,
            )
            if args.action == "record":
                record_activation(args.state_dir, identity)
            elif not check_activation(args.state_dir, identity):
                return 4
            print("active")
            return 0
        except (OSError, ValueError, IndexError) as exc:
            print("activation_refused=" + str(exc))
            return 3
    try:
        if args.command == "parse-dns":
            parsed = parse_dns_response(
                bytes.fromhex(args.packet_hex),
                args.txid,
                args.qname,
                args.qtype,
            )
        elif args.command == "validate":
            str(ipaddress.ip_address(args.server))
            if not 1 <= args.port <= 65535:
                raise ValueError("DNS port out of range")
            build_dns_query(args.qname, args.qtype, 0)
            print("dns_probe=valid")
            return 0
        else:
            parsed = probe_udp(
                args.server,
                args.port,
                args.qname,
                args.qtype,
                args.timeout_s,
                args.sent_file,
            )
    except socket.timeout:
        print("dns_probe=timeout")
        return 1
    except OSError as exc:
        print(
            (
                'dns_probe=transport-error errno='
                f'{exc.errno or type(exc).__name__}'
            )
        )
        return 1
    except (ValueError, struct.error) as exc:
        print(f"dns_probe=invalid error={type(exc).__name__}")
        return 3
    if args.command == "probe" and args.expect_unavailable:
        if parsed["error"] == "dns_error_or_empty_answer" and parsed[
            "rcode"
        ] in {2, 5}:
            print("dns_answer=unavailable")
            return 0
        print("dns_answer=unexpected")
        return 2
    if parsed["ok"]:
        print("dns_answer=valid")
        return 0
    print(
        f"dns_answer=invalid rcode={parsed['rcode']} error={parsed['error']}"
    )
    if parsed["error"] in {
        "txid_mismatch",
        "question_mismatch",
        "short_header",
        "invalid_header",
    }:
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
