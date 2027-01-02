#!/usr/bin/env python3
"""Shared SmartDNS outlet and semantic DNS-response helpers."""

from __future__ import annotations

import errno
import ipaddress
import os
import re
import selectors
import socket
import struct
import time
from typing import Any, NamedTuple

QTYPE_MAP = {"A": 1, "AAAA": 28}
_LABEL = re.compile(r"[a-z0-9_-]{1,63}")


def _read_name(packet, pos, limit, names):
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


def _record(packet, pos, names):
    owner, pos = _read_name(packet, pos, len(packet), names)
    if pos + 10 > len(packet):
        raise ValueError("incomplete record header")
    kind, cls, ttl, size = struct.unpack_from(">HHIH", packet, pos)
    pos += 10
    if pos + size > len(packet):
        raise ValueError("incomplete record data")
    return owner, kind, cls, ttl, pos, pos + size


def _same_question(packet, question):
    # Only the labels are case insensitive. Type and class are binary fields.
    end = 12 + len(question)
    return (packet[12:end - 4].lower() == question[:-4].lower()
            and packet[end - 4:end] == question[-4:])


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
    if not _same_question(packet, question):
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

    try:
        queried, question_end = _read_name(packet, 12, end - 4, names)
        if question_end != end - 4:
            raise ValueError("invalid question name")
        pos = end
        addresses, aliases = {}, {}
        for _ in range(answers):
            owner, kind, cls, ttl, pos, data_end = _record(packet, pos, names)
            if cls == 1 and kind == expected_code:
                if data_end - pos != (4 if kind == 1 else 16):
                    raise ValueError("invalid address record size")
                address = str(ipaddress.ip_address(packet[pos:data_end]))
                addresses.setdefault(owner, []).append((address, ttl))
            elif cls == 1 and kind == 5:
                target, target_end = _read_name(packet, pos, data_end, names)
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


_LOOPBACK = "127.0.0.1"
_CF = "server-https https://cloudflare-dns.com/dns-query -host-ip 1.1.1.1"
_GOOGLE = "server-https https://dns.google/dns-query -host-ip 8.8.8.8"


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
                f"proxy-server socks5://{_LOOPBACK}:{port} -name selected",
                f"{_CF} -group foreign -proxy selected",
                f"{_GOOGLE} -group foreign -proxy selected",
            ]
        )
    return ("\n".join(lines) + "\n").encode("utf-8")


def compute_pin_domain_groups(model: dict) -> dict:
    """Derive account groups from labels, never from the names of the pins."""
    if not isinstance(model, dict) or not isinstance(model.get("pins"), dict):
        raise ValueError("invalid pins")
    domains = model.get("protected_domains")
    if not isinstance(domains, dict):
        raise ValueError("invalid protected domains")
    owners = {}
    for label, suffixes in domains.items():
        if not isinstance(label, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", label):
            raise ValueError("invalid protected label")
        if not isinstance(suffixes, list) or not suffixes:
            raise ValueError("invalid_protected_suffix")
        for suffix in suffixes:
            if (not isinstance(suffix, str) or len(suffix) > 253
                    or not suffix.isascii() or ".." in suffix):
                raise ValueError("invalid_protected_suffix")
            if not (re.fullmatch(r"^[a-z0-9]$", suffix)
                    or re.fullmatch(r"^[a-z0-9][a-z0-9.-]*[a-z0-9]$", suffix)):
                raise ValueError("invalid_protected_suffix")
        if len(set(suffixes)) != len(suffixes):
            raise ValueError("invalid_protected_suffix")
    for pin in model["pins"].values():
        if not isinstance(pin, dict) or pin.get("exit") not in ("zoro", "dmit"):
            raise ValueError("invalid pin exit")
        labels = pin.get("labels")
        if (not isinstance(labels, list) or not all(isinstance(x, str) for x in labels)
                or labels != sorted(set(labels))):
            raise ValueError("invalid pin labels")
        for label in labels:
            if label not in domains:
                raise ValueError("unknown_protected_label")
            owners.setdefault(label, set()).add(pin["exit"])
    if owners.keys() != domains.keys():
        raise ValueError("unmapped_protected_label")
    groups = {}
    for label, suffixes in domains.items():
        if len(owners[label]) != 1:
            raise ValueError("pin_domain_overlap")
        name = "pin_" + next(iter(owners[label]))
        for suffix in suffixes:
            if groups.setdefault(suffix, name) != name:
                raise ValueError("pin_domain_overlap")
    return groups


def select_general_group(model: dict) -> str:
    """Use a committed projection with expired overrides already removed."""
    if not isinstance(model, dict) or not isinstance(model.get("diversion"), dict):
        raise ValueError("invalid diversion")
    state = model["diversion"].get("state")
    overrides = model.get("overrides")
    if state not in ("NONE", "ACTIVE", "DIVERT_HOLD"):
        raise ValueError("invalid diversion")
    if not isinstance(overrides, list) or len(overrides) > 1:
        raise ValueError("invalid DNS overrides")
    target = "zoro"
    if overrides:
        if not isinstance(overrides[0], dict) or overrides[0].get("target_exit") not in ("zoro", "dmit"):
            raise ValueError("invalid DNS override")
        target = overrides[0]["target_exit"]
    if state != "NONE" or target == "dmit":
        return "general_dmit"
    return "general_zoro"


def _dual_settings(model, ca_file):
    from pathlib import Path

    if not isinstance(model, dict):
        raise ValueError("invalid DNS policy")
    epoch = model.get("policy_epoch")
    if type(epoch) is not int or not 1 <= epoch < 2**53:
        raise ValueError("invalid policy epoch")
    if (not isinstance(ca_file, str) or not ca_file or not ca_file.isascii()
            or not ca_file.isprintable() or any(c in ca_file for c in " #'\"\\")):
        raise ValueError("unsupported CA path")
    return epoch, str(Path(ca_file)), select_general_group(model), compute_pin_domain_groups(model)


_PROXIES = {"zoro": (7890, _CF), "dmit": (7891, _GOOGLE)}


def _resolver_fragment(ca_file, group, domains, exits):
    proxy = "proxy_" + group.removeprefix("general_")
    lines = ["serve-expired no", f"ca-file {ca_file}"]
    for name in exits:
        port, _ = _PROXIES[name]
        lines.append(f"proxy-server socks5://{_LOOPBACK}:{port} -name proxy_{name}")
    for name in exits:
        _, server = _PROXIES[name]
        lines.append(f"{server} -group pin_{name} -exclude-default-group -proxy proxy_{name}")
    lines.extend([
        f"{_CF} -group {group} -proxy {proxy}",
        f"{_GOOGLE} -group {group} -proxy {proxy}",
        f"{_CF} -group foreign -exclude-default-group -proxy {proxy}",
        "cache-persist no",
        "domain-rules /./ -no-serve-expired",
    ])
    # A cached account answer can outlive its proxy. Avoid populating the
    # cache and reject expired answers until the resolver evicts them.
    lines.extend(f"domain-rules /{s}/ -no-serve-expired -no-cache" for s in sorted(domains))
    return ("\n".join(lines) + "\n").encode("ascii") + _domain_mirror(domains)


def render_dual(model: dict, ca_file: str) -> bytes:
    """Render the committed policy without changing local resolver settings."""
    epoch, ca, group, domains = _dual_settings(model, ca_file)
    header = f"# dual-policy-epoch={epoch}\n".encode("ascii")
    return header + _resolver_fragment(ca, group, domains, _PROXIES)


class ResolverRoutes:
    """Snapshot the non-domestic routes of a validated, committed DNS policy."""

    __slots__ = ("_epoch", "_general", "_domains", "_fragments")

    def __init__(self, model, ca_file):
        from types import MappingProxyType

        self._epoch, ca, group, domains = _dual_settings(model, ca_file)
        # The combined format predates worker admission. Do not publish a
        # pin that the DNS encoder cannot put on the wire.
        for suffix in domains:
            build_dns_query(suffix, "A", 0)
        self._general = group.removeprefix("general_")
        self._domains = MappingProxyType(domains)
        fragments = {}
        for name in _PROXIES:
            owned = {s: g for s, g in domains.items() if g == "pin_" + name}
            # A diversion changes dispatch, not either running configuration.
            fragments[name] = _resolver_fragment(ca, "general_" + name, owned, (name,))
        self._fragments = MappingProxyType(fragments)

    @property
    def epoch(self):
        return self._epoch

    @property
    def general(self):
        return self._general

    def fragment(self, name):
        return self._fragments[name]

    def proxy_port(self, name):
        return _PROXIES[name][0]

    def classify(self, qname):
        """Return the assigned exit and whether the name is pinned."""
        if not isinstance(qname, str) or not qname.isascii():
            raise ValueError("invalid DNS name")
        suffix = qname.removesuffix(".").lower()
        if len(suffix) > 253 or any(not _LABEL.fullmatch(label) for label in suffix.split(".")):
            raise ValueError("invalid DNS name")
        while suffix:
            if suffix in self._domains:
                return self._domains[suffix].removeprefix("pin_"), True
            suffix = suffix.partition(".")[2]
        return self.general, False

    def destination(self, qname):
        return self.classify(qname)[0]


def _check_options(packet, pos, end):
    while pos < end:
        if pos + 4 > end:
            raise ValueError("short option")
        pos += 4 + struct.unpack_from("!H", packet, pos + 2)[0]
    if pos != end:
        raise ValueError("invalid option length")


def _wire_question(packet):
    if len(packet) < 12:
        raise ValueError("short query")
    flags, count, answers, authority, extra = struct.unpack_from("!5H", packet, 2)
    if flags & ~0x0130 or count != 1 or answers or authority or extra > 1:
        raise ValueError("invalid query header")
    labels, pos = _read_name(packet, 12, len(packet), {})
    # Validate each label before joining: a literal dot is not a suffix boundary.
    parts = [label.decode("ascii") for label in labels]
    if not parts or any(not _LABEL.fullmatch(part) for part in parts) or pos + 4 > len(packet):
        raise ValueError("invalid question")
    kind, cls = struct.unpack_from("!HH", packet, pos)
    if cls != 1 or kind in (0, 41, 249, 250, 251, 252, 253, 254, 65535):
        raise ValueError("unsupported question")
    pos += 4
    end = pos
    if extra:
        owner, kind, _, ttl, start, pos = _record(packet, pos, {})
        if owner or kind != 41 or ttl & ~0x8000:
            raise ValueError("invalid extension")
        _check_options(packet, start, pos)
    if pos != len(packet):
        raise ValueError("trailing query data")
    return ".".join(parts), end


def _check_record_data(packet, names, kind, start, end):
    if kind in (1, 28) and end - start != (4 if kind == 1 else 16):
        raise ValueError("invalid address record size")
    # A later owner may point into the preceding NS or MX record. Track
    # only actual name fields, never guess boundaries in opaque record data.
    if kind in (2, 5, 6, 12, 15, 33, 39):
        start += {15: 2, 33: 6}.get(kind, 0)
        _, pos = _read_name(packet, start, end, names)
        if kind == 6:
            _, pos = _read_name(packet, pos, end, names)
            pos += 20
        if pos != end:
            raise ValueError("invalid name record size")


def _matches_reply(reply, query, end):
    if len(reply) < end or reply[:2] != query[:2]:
        return False
    flags, count, answers, authority, extra = struct.unpack_from("!5H", reply, 2)
    if flags & 0xF840 != 0x8000 or count != 1:
        return False
    if not _same_question(reply, query[12:end]):
        return False
    names = {}
    _, pos = _read_name(reply, 12, end - 4, names)
    pos += 4
    seen_opt = False
    for index in range(answers + authority + extra):
        owner, kind, cls, _, start, pos = _record(reply, pos, names)
        if kind == 41:
            if owner or seen_opt or index < answers + authority:
                return False
            _check_options(reply, start, pos)
            seen_opt = True
        elif cls == 1:
            _check_record_data(reply, names, kind, start, pos)
    return pos == len(reply)


class _Pending(NamedTuple):
    lookup: Any
    client: tuple
    client_id: bytes
    query: bytes
    end: int
    deadline: float
    exit: str


class ResolverEntry:
    """Dispatch non-domestic queries from a caller-owned local datagram socket.

    A single event loop owns step and close. Use the same process owner for
    address and controller identification. Each exit has its own pending limit.
    """

    def __init__(self, listener, controller, *, address, timeout=5, limit=64, clock=time.monotonic):
        if type(timeout) not in (float, int) or not 0 < timeout <= 30:
            raise ValueError("invalid query timeout")
        if type(limit) is not int or not 1 <= limit <= 256:
            raise ValueError("invalid pending limit")
        if (listener.family != socket.AF_INET or listener.type != socket.SOCK_DGRAM
                or listener.getblocking()):
            raise ValueError("expected nonblocking IPv4 UDP listener")
        try:
            listener.getpeername()
        except OSError as exc:
            if exc.errno != errno.ENOTCONN:
                raise
        else:
            raise ValueError("connected listener")
        self._addresses = {name: address(name) for name in _PROXIES}
        ports = {6053}
        for endpoint in (listener.getsockname(), *self._addresses.values()):
            if (type(endpoint) is not tuple or len(endpoint) != 2 or endpoint[0] != _LOOPBACK
                    or type(endpoint[1]) is not int or not 1 <= endpoint[1] <= 65535
                    or endpoint[1] in ports):
                raise ValueError("expected distinct private DNS ports")
            ports.add(endpoint[1])
        self._front = listener
        self._pool = controller
        self._limit = limit
        self._timeout = timeout
        self._clock = clock
        self._pending = {}
        self._events = selectors.DefaultSelector()
        try:
            self._events.register(listener, selectors.EVENT_READ)
        except BaseException:
            self._events.close()
            raise

    def close(self):
        self._events.close()
        for upstream in self._pending:
            upstream.close()
        self._pending.clear()

    def _fail(self, client, original_id, query, end):
        # Echo only the question, RD and CD. Do not copy EDNS options.
        flags = 0x8082 | (struct.unpack_from("!H", query, 2)[0] & 0x0110)
        error = original_id + struct.pack("!5H", flags, 1, 0, 0, 0) + query[12:end]
        try:
            self._front.sendto(error, socket.MSG_DONTWAIT, client)
        except OSError:
            # A client may already have gone away. Never queue a second write.
            pass

    def _check_time(self, deadline):
        if not self._clock() < deadline:
            raise TimeoutError("expired DNS lookup")

    def _receive(self):
        try:
            packet, client = self._front.recvfrom(65535, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return
        deadline = self._clock() + self._timeout
        try:
            domain, end = _wire_question(packet)
        except ValueError:
            return

        def send(name, child):
            if sum(p.exit == name for p in self._pending.values()) >= self._limit:
                raise BlockingIOError("resolver busy")
            upstream.connect(self._addresses[name])
            self._check_time(deadline)
            if upstream.send(query) != len(query):
                raise OSError("short DNS request")
            return name

        upstream = None
        try:
            lookup = self._pool.begin(domain)
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.setblocking(False)
            query = os.urandom(2) + packet[2:]
            name = lookup.send(send)
            self._events.register(upstream, selectors.EVENT_READ)
            self._pending[upstream] = _Pending(lookup, client, packet[:2], query, end, deadline, name)
        except (OSError, ValueError):
            self._fail(client, packet[:2], packet, end)
        finally:
            if upstream is not None and upstream not in self._pending:
                upstream.close()

    def _remove(self, upstream):
        del self._pending[upstream]
        with upstream:
            self._events.unregister(upstream)

    def _finish(self, upstream):
        pending = self._pending[upstream]
        try:
            reply = upstream.recv(65535)
            if not _matches_reply(reply, pending.query, pending.end):
                return
        except (BlockingIOError, ValueError):
            return
        except OSError:
            reply = None
        self._remove(upstream)
        if reply is not None:
            answer = pending.client_id + reply[2:]
            attempted = False

            def deliver(name, child):
                nonlocal attempted
                self._check_time(pending.deadline)
                attempted = True
                self._front.sendto(answer, socket.MSG_DONTWAIT, pending.client)

            try:
                pending.lookup.reply(deliver)
                return
            except (OSError, ValueError):
                if attempted:
                    return
        self._fail(pending.client, pending.client_id, pending.query, pending.end)

    def _expire(self):
        now = self._clock()
        for upstream, pending in list(self._pending.items()):
            if not now < pending.deadline:
                self._remove(upstream)
                self._fail(pending.client, pending.client_id, pending.query, pending.end)

    def step(self, wait=0):
        """Process one readiness batch without waiting under the policy lock."""
        if self._pending:
            earliest = min(p.deadline for p in self._pending.values())
            wait = min(wait, max(0, earliest - self._clock()))
        events = self._events.select(wait)
        self._expire()
        for key, _ in events:
            if key.fileobj is self._front:
                self._receive()
            elif key.fileobj in self._pending:
                self._finish(key.fileobj)
        self._expire()


def dns_domain_groups_path(policy_store):
    from pathlib import Path

    return Path(policy_store).parent / "dns-domain-groups.conf"


def render_domain_groups(model: dict) -> bytes:
    return _domain_mirror(compute_pin_domain_groups(model))


def _domain_mirror(groups: dict) -> bytes:
    return "".join(f"nameserver /{s}/{groups[s]}\n" for s in sorted(groups)).encode("ascii")


def check_pin_proxy_groups(model: dict, groups: dict) -> None:
    """Check the parsed routes, independently of the fragment renderer."""
    general = select_general_group(model)
    default = "proxy_dmit" if general == "general_dmit" else "proxy_zoro"
    routes = {"pin_zoro": "proxy_zoro", "pin_dmit": "proxy_dmit",
              general: default, "foreign": default}
    if not isinstance(groups, dict) or groups.keys() != routes.keys():
        raise ValueError("pin proxy group mismatch")
    for name, proxy in routes.items():
        rows = groups[name]
        if (not isinstance(rows, list) or len(rows) != (2 if name == general else 1)
                or any(not isinstance(row, dict) or row.get("proxy") != proxy for row in rows)):
            raise ValueError("pin proxy group mismatch")


def verify_dual_fragment(model: dict, ca_file: str, payload: bytes, mirror: bytes):
    """Validate generated or installed bytes before accepting resolver state."""
    from pathlib import Path

    if (not isinstance(payload, bytes) or not isinstance(mirror, bytes)
            or payload != render_dual(model, ca_file)
            or mirror != render_domain_groups(model) or not payload.endswith(mirror)):
        raise ValueError("DNS fragment or domain mirror mismatch")
    lines = payload[:len(payload) - len(mirror)].decode("ascii").splitlines()
    suffixes = sorted(compute_pin_domain_groups(model))
    if lines[10:12] != ["cache-persist no", "domain-rules /./ -no-serve-expired"]:
        raise ValueError("invalid DNS cache policy")
    if lines[12:] != [f"domain-rules /{s}/ -no-serve-expired -no-cache" for s in suffixes]:
        raise ValueError("invalid account cache rules")
    if (len(lines) < 10 or lines[:3] != [f"# dual-policy-epoch={model['policy_epoch']}",
                                       "serve-expired no", f"ca-file {Path(ca_file)}"]):
        raise ValueError("invalid DNS header")
    servers = {}
    for line, name, port in zip(lines[3:5], ("proxy_zoro", "proxy_dmit"), (7890, 7891)):
        url = f"socks5://{_LOOPBACK}:{port}"
        if line.split() != ["proxy-server", url, "-name", name]:
            raise ValueError("invalid DNS proxy binding")
        servers[name] = url
    general = select_general_group(model)
    groups = {}
    layout = [("pin_zoro", _CF), ("pin_dmit", _GOOGLE),
              (general, _CF), (general, _GOOGLE), ("foreign", _CF)]
    for line, (name, endpoint) in zip(lines[5:10], layout):
        parts = line.split()
        prefix = [*endpoint.split(), "-group", name]
        if name != general:
            prefix.append("-exclude-default-group")
        if parts[:-1] != [*prefix, "-proxy"]:
            raise ValueError("invalid DNS upstream")
        groups.setdefault(name, []).append({
            "url": parts[1], "host_ip": parts[3], "proxy": parts[-1],
        })
    check_pin_proxy_groups(model, groups)
    return dict(sorted(groups.items())), dict(sorted(servers.items()))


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


def _check_dual_site(rendered, conf_dir, domains):
    """Check site directives outside the generated fragment under the policy lock."""
    import shlex
    from pathlib import Path

    # SmartDNS can retry a pinned query in the global fallback group. Its
    # option parser also accepts repeated, short and abbreviated group flags.
    # Only the site's explicit domestic and bootstrap forms are supported.
    upstreams = {"server", "server-tcp", "server-tls", "server-https",
                 "server-quic", "server-http3", "server-h3"}
    listeners = {"bind", "bind-tcp", "bind-tls", "bind-http", "bind-https"}
    site_options = {"-bootstrap-dns", "-exclude-default-group"}
    bind_options = {"-no-speed-check", "-no-cache", "-no-serve-expired",
                    "-no-dualstack-selection", "-force-aaaa-soa"}

    # Local host and lease records can answer a pinned name without using
    # its proxy. Admit only known site settings, even in nested includes.
    site_settings = {
        "server-name", "speed-check-mode", "dualstack-ip-selection", "response-mode",
        "cache-size", "cache-mem-size", "prefetch-domain", "resolv-file",
        "rr-ttl", "rr-ttl-min", "rr-ttl-max", "rr-ttl-reply-max",
        "force-AAAA-SOA", "force-qtype-SOA", "blacklist-ip",
        "log-file", "log-level", "log-size", "log-num",
    }

    ancestors = set()
    for domain in domains:
        while "." in domain:
            domain = domain.partition(".")[2]
            ancestors.add(domain)

    def supported(words):
        key, *args = words
        if key in upstreams or key in listeners:
            if not args or not args[0] or args[0].startswith("-"):
                return False
        if key in upstreams:
            options = args[1:]
            if "-exclude-default-group" not in options:
                return False
            if "-group" in options:
                i = options.index("-group")
                if options[i:i + 2] != ["-group", "domestic"]:
                    return False
                del options[i:i + 2]
            return set(options) <= site_options
        if key in listeners:
            return set(args[1:]) <= bind_options
        if key in {"cache-persist", "serve-expired"}:
            return args == ["no"]
        if key not in {"nameserver", "domain-rules", "address", "cname"}:
            return key in site_settings
        if not args or args[0].count("/") != 2 or not args[0].startswith("/"):
            return False
        _, suffix, value = args[0].split("/")
        suffix = suffix.lower().strip(".")
        if suffix.startswith("-") or not re.fullmatch(r"[a-z0-9_-]+(?:[.][a-z0-9_-]+)*", suffix):
            return False
        if key != "nameserver" and suffix in ancestors:
            return False
        # Walk labels rather than scanning every account for each site rule.
        while suffix:
            if suffix in domains:
                return False
            suffix = suffix.partition(".")[2]
        if key == "nameserver":
            return value in {"domestic", "foreign"} and len(args) == 1
        if key == "domain-rules":
            return not any(arg.startswith(("-n", "--n", "-g", "--g")) and
                           arg not in {"-nftset", "-no-serve-expired", "-no-cache"}
                           for arg in args[1:])
        return True

    # Enrollment already checked the include boundaries. Scan the same files
    # for route ownership without changing the single-exit enrollment rules.
    selected = conf_dir.absolute() / "selected-exit.conf"
    pending = [Path(rendered).absolute()]
    seen = set()
    while pending:
        path = pending.pop()
        if path == selected or path in seen:
            continue
        seen.add(path)
        if path.is_symlink() or not path.is_file():
            raise ValueError("untrusted DNS include")
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            # Inline '#' can start an nftset argument, not a comment.
            if "\\" in line or "\x00" in line:
                raise ValueError("unsupported dual DNS syntax")
            words = shlex.split(line)
            if words[0] == "conf-file":
                if len(words) != 2:
                    raise ValueError("unsupported dual DNS include")
                child = Path(os.path.normpath(path.parent / words[1]))
                if not child.resolve(strict=True).is_relative_to(conf_dir.resolve(strict=True)):
                    raise ValueError("untrusted DNS include")
                pending.append(child)
            elif not supported(words):
                raise ValueError("conflicting dual DNS route: " + words[0])


def read_dual_fragment(model: dict, conf_dir, ca_file, rendered, policy_store):
    """Read the enrolled files under the caller's policy lock, without activation."""
    from pathlib import Path
    import stat

    def identity(info):
        return info.st_dev, info.st_ino, info.st_ctime_ns

    def read(path, mode, size):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != mode
                    or info.st_uid or info.st_gid or info.st_nlink != 1):
                raise ValueError("untrusted resolver fragment")
            data = stream.read(size + 1)
            # A read can advance atime. The open descriptor pins the inode;
            # ctime changes on writes and on ownership, mode or link changes.
            if len(data) != size:
                raise ValueError("resolver fragment size changed")
            return data, identity(info)

    conf_dir = Path(conf_dir)
    try:
        enrolled = inspect_enrollment(conf_dir, rendered=Path(rendered), prior=False)
    except (ValueError, OSError) as error:
        raise ValueError("resolver is not enrolled") from error
    if enrolled is not True:
        raise ValueError("resolver is not enrolled")
    ca = str(ca_file)
    selected = conf_dir / "selected-exit.conf"
    domain_list = dns_domain_groups_path(policy_store)
    fragment, first = read(selected, 0o600, len(render_dual(model, ca)))
    mirror, second = read(domain_list, 0o644, len(render_domain_groups(model)))
    groups, servers = verify_dual_fragment(model, ca, fragment, mirror)
    _check_dual_site(rendered, conf_dir, compute_pin_domain_groups(model))
    if identity(selected.lstat()) != first or identity(domain_list.lstat()) != second:
        raise ValueError("resolver fragment changed during readback")
    return fragment, mirror, groups, servers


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
