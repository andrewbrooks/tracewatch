"""The logging resolver: packet parsing, pid attribution from /proc, and forwarding over loopback sockets.

Packets are built by hand so the tests do not depend on a DNS library. Nothing leaves the machine: the "upstream" is a
thread on a loopback port, and /proc is a fake tree under tmp_path."""

import json
import os
import socket
import struct
import threading
from pathlib import Path

import pytest

from tracewatch import clock, resolver
from tracewatch.resolver import DnsError, Forwarder, parse_query, parse_reply


def name_bytes(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode("latin-1") for p in name.split(".") if p) + b"\x00"


def query(name: str, qtype: int = 1, txid: int = 7) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + name_bytes(name) + struct.pack("!HH", qtype, 1)


def rr(rtype: int, rdata: bytes, name: bytes = b"\xc0\x0c") -> bytes:
    """An answer record; the default name is a compression pointer to the question at offset 12."""
    return name + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata


def reply(name: str, qtype: int, answers: list[bytes], rcode: int = 0, flags_extra: int = 0) -> bytes:
    flags = 0x8180 | rcode | flags_extra
    head = struct.pack("!HHHHHH", 7, flags, 1, len(answers), 0, 0)
    return head + name_bytes(name) + struct.pack("!HH", qtype, 1) + b"".join(answers)


# ---------------------------------------------------------------------------------------------------- parsing
def test_query_name_is_lowercased_and_type_named():
    assert parse_query(query("API.Example.COM", 28)) == ("api.example.com", "AAAA")
    assert parse_query(query("x.example", 99)) == ("x.example", "TYPE99")


def test_query_with_odd_bytes_is_escaped_not_dropped():
    name, _ = parse_query(query("a\x01b.example"))
    assert name == "a\\x01b.example"  # readable in a log line, and a literal backslash cannot be confused with it
    assert parse_query(query("a\\b.example"))[0] == "a\\x5cb.example"


@pytest.mark.parametrize(
    "packet",
    [b"", b"\x00" * 11, query("example.com")[:14], query("example.com")[:-3], struct.pack("!HHHHHH", 1, 0, 0, 0, 0, 0)],
)
def test_truncated_or_empty_queries_are_rejected(packet):
    with pytest.raises(DnsError):
        parse_query(packet)


def test_compression_loop_is_rejected():
    loop = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    with pytest.raises(DnsError, match="loop"):
        parse_query(loop)


def test_reply_a_aaaa_and_cname_answers():
    cname = rr(5, name_bytes("edge.example.net"))
    a = rr(1, socket.inet_aton("93.184.216.34"))
    aaaa = rr(28, socket.inet_pton(socket.AF_INET6, "2606:2800:220:1::1"))
    got = parse_reply(reply("www.example.com", 1, [cname, a, aaaa]))
    assert got.result == "ok" and got.rcode == 0 and not got.truncated
    assert got.answers == ["edge.example.net", "93.184.216.34", "2606:2800:220:1::1"]


def test_reply_txt_joins_strings_and_caps_length():
    txt = rr(16, b"\x05hello\x06 world")
    assert parse_reply(reply("t.example", 16, [txt])).answers == ["hello world"]
    long = rr(16, b"\xff" + b"a" * 255)
    assert parse_reply(reply("t.example", 16, [long])).answers == ["a" * resolver.MAX_TXT + "…"]


def test_reply_results():
    assert parse_reply(reply("gone.example", 1, [], rcode=3)).result == "nxdomain"
    servfail = parse_reply(reply("bad.example", 1, [], rcode=2))
    assert (servfail.result, servfail.rcode, servfail.answers) == ("error", 2, [])
    nodata = parse_reply(reply("v6only.example", 1, []))
    assert (nodata.result, nodata.answers) == ("ok", [])  # NOERROR with no records is still a successful lookup


def test_reply_truncation_flag():
    assert parse_reply(reply("big.example", 1, [], flags_extra=0x0200)).truncated


def test_reply_record_running_past_the_packet_is_rejected():
    bad = reply("a.example", 1, [rr(1, socket.inet_aton("1.2.3.4"))])[:-2]
    with pytest.raises(DnsError):
        parse_reply(bad)


def test_stamp_matches_the_recorders_clock_fields():
    assert resolver.stamp().keys() == clock.stamp().keys()


# ---------------------------------------------------------------------------------------------------- attribution
def hexaddr(ip: str, port: int) -> str:
    return f"{socket.inet_aton(ip)[::-1].hex().upper()}:{port:04X}"


def fake_proc(tmp_path: Path, proto: str, ip: str, port: int, inode: int, pid: int | None) -> Path:
    """A /proc with one socket row, and (if pid is given) a process holding that inode on fd 5, plus a decoy process."""
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

    def row(n: int, addr: str, uid: int, ino: int) -> str:
        return (
            f"   {n}: {addr} 00000000:0000 07 00000000:00000000 00:00000000 00000000 {uid:5}        0 {ino} 2 0 0 0\n"
        )

    other = row(1, hexaddr("10.0.0.9", 5353), 0, 111)
    mine = row(0, hexaddr(ip, port), 1000, inode)
    (proc / "net" / proto).write_text(header + other + mine)
    (proc / "99" / "fd").mkdir(parents=True)
    (proc / "99" / "fd" / "3").symlink_to("socket:[222]")  # a decoy holding some other socket
    (proc / "self").mkdir()  # non-numeric entries are skipped
    if pid is not None:
        (proc / str(pid) / "fd").mkdir(parents=True)
        (proc / str(pid) / "fd" / "5").symlink_to(f"socket:[{inode}]")
    return proc


def test_attribute_finds_the_pid_for_a_udp_source_port(tmp_path):
    proc = fake_proc(tmp_path, "udp", "127.0.0.1", 40123, 9001, pid=4182)
    assert resolver.attribute("udp", "127.0.0.1", 40123, str(proc)) == 4182


def test_attribute_works_for_tcp(tmp_path):
    proc = fake_proc(tmp_path, "tcp", "127.0.0.1", 41000, 9002, pid=77)
    assert resolver.attribute("tcp", "127.0.0.1", 41000, str(proc)) == 77


def test_attribute_is_none_when_the_socket_is_gone(tmp_path):
    proc = fake_proc(tmp_path, "udp", "127.0.0.1", 40123, 9001, pid=None)
    assert resolver.attribute("udp", "127.0.0.1", 40123, str(proc)) is None  # a row, but nobody holds it open
    assert resolver.attribute("udp", "127.0.0.1", 50000, str(proc)) is None  # no row at all


def test_unreadable_proc_means_unknown_pid_not_a_dead_resolver(tmp_path, capsys):
    assert resolver.attribute("udp", "127.0.0.1", 40123, str(tmp_path / "no-proc")) is None
    assert resolver.attribute("udp", "127.0.0.1", 40124, str(tmp_path / "no-proc")) is None
    assert capsys.readouterr().err.count("cannot attribute queries") == 1  # said once, not once per query


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any directory, so nothing is denied")
def test_unreadable_fd_tables_are_reported_once_not_silently(tmp_path, capsys):
    proc = fake_proc(tmp_path, "udp", "127.0.0.1", 40123, 9001, pid=None)
    locked = proc / "4182" / "fd"
    locked.mkdir(parents=True)
    (locked / "5").symlink_to("socket:[9001]")
    locked.chmod(0)  # the socket IS held, but by a process whose fd table we may not read
    try:
        resolver._warned.clear()
        assert resolver.attribute("udp", "127.0.0.1", 40123, str(proc)) is None
        assert resolver.attribute("udp", "127.0.0.1", 40123, str(proc)) is None
    finally:
        locked.chmod(0o700)
    err = capsys.readouterr().err
    assert err.count("unreadable fd tables") == 1 and "CAP_DAC_READ_SEARCH" in err


def test_attribute_skips_processes_it_cannot_read(tmp_path):
    proc = fake_proc(tmp_path, "udp", "127.0.0.1", 40123, 9001, pid=4182)
    (proc / "50").mkdir()  # a pid directory with no fd directory, as for a process that exited mid-scan
    assert resolver.attribute("udp", "127.0.0.1", 40123, str(proc)) == 4182


# ---------------------------------------------------------------------------------------------------- forwarding
def retry_on_port_clash(make, tries: int = 10):
    """UDP and TCP are bound to the same port number, chosen by the OS for UDP; TCP can occasionally already have it."""
    for attempt in range(tries):
        try:
            return make()
        except OSError:
            if attempt == tries - 1:
                raise


class FakeUpstream:
    """Answers UDP and TCP queries on one loopback port with `answer(packet)`, or stays silent if it returns None."""

    def __init__(self, answer):
        self.answer = answer
        retry_on_port_clash(self._bind)
        self.seen: list[bytes] = []
        for target in (self._udp, self._tcp):
            threading.Thread(target=target, daemon=True).start()

    def _bind(self):
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            self.tcp.bind(("127.0.0.1", self.port))
            self.tcp.listen(4)
        except OSError:
            self.udp.close()
            self.tcp.close()
            raise

    def answer_or_none(self, packet):
        try:
            return self.answer(packet)
        except DnsError:
            return None  # a query the fake cannot read gets no answer, like a real server dropping garbage

    def _udp(self):
        while True:
            try:
                data, client = self.udp.recvfrom(4096)
            except OSError:
                return
            self.seen.append(data)
            out = self.answer_or_none(data)
            if out is not None:
                try:
                    self.udp.sendto(out, client)
                except OSError:
                    return  # closed by the test's teardown

    def _tcp(self):
        while True:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            with conn:
                head = conn.recv(2)
                if len(head) < 2:
                    continue  # a connection that sent nothing
                data = conn.recv(struct.unpack("!H", head)[0])
                self.seen.append(data)
                out = self.answer_or_none(data)
                if out is not None:
                    conn.sendall(struct.pack("!H", len(out)) + out)

    def close(self):
        self.udp.close()
        self.tcp.close()


class Harness:
    def __init__(self, answer, proc: str = "/nonexistent"):
        self.upstream = FakeUpstream(answer)
        self.records: list[dict] = []
        self.got = threading.Event()
        self.fwd = retry_on_port_clash(
            lambda: Forwarder("127.0.0.1", 0, "127.0.0.1", self._emit, proc, upstream_port=self.upstream.port)
        )
        self.threads = [threading.Thread(target=f, daemon=True) for f in (self.fwd.serve_udp, self.fwd.serve_tcp)]
        for t in self.threads:
            t.start()

    def _emit(self, rec):
        self.records.append(rec)
        self.got.set()

    def wait_record(self):
        assert self.got.wait(5), "no log record arrived"
        self.got.clear()
        return self.records[-1]

    def close(self):
        self.fwd.stop()
        self.upstream.close()
        for t in self.threads:
            t.join(5)
            assert not t.is_alive()


@pytest.fixture
def harness():
    made = []

    def make(answer, proc="/nonexistent"):
        h = Harness(answer, proc)
        made.append(h)
        return h

    yield make
    for h in made:
        h.close()


def answer_a(packet: bytes) -> bytes:
    name, _ = parse_query(packet)
    return reply(name, 1, [rr(1, socket.inet_aton("93.184.216.34"))])


def udp_ask(port: int, packet: bytes, timeout: float = 5) -> tuple[bytes | None, int]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.bind(("127.0.0.1", 0))
        s.sendto(packet, ("127.0.0.1", port))
        try:
            return s.recvfrom(4096)[0], s.getsockname()[1]
        except TimeoutError:
            return None, s.getsockname()[1]


def test_udp_query_is_forwarded_unchanged_and_logged(harness):
    h = harness(answer_a)
    q = query("Example.com")
    got, _ = udp_ask(h.fwd.port, q)
    assert got == answer_a(q)  # the client gets exactly what the upstream said
    assert h.upstream.seen == [q]  # and the upstream got exactly what the client sent
    rec = h.wait_record()
    assert (rec["proto"], rec["name"], rec["qtype"], rec["result"], rec["answers"]) == (
        "udp",
        "example.com",
        "A",
        "ok",
        ["93.184.216.34"],
    )
    assert {"t_wall_ns", "t_mono_ns"} <= rec.keys() and rec["pid"] is None
    json.dumps(rec)  # a record is always serialisable


def test_the_log_carries_the_pid_of_the_client(harness, tmp_path):
    # the client binds first so its port is known; the fake /proc says pid 4182 holds that socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(5)
        client_port = s.getsockname()[1]
        proc = fake_proc(tmp_path, "udp", "127.0.0.1", client_port, 9001, pid=4182)
        h = harness(answer_a, str(proc))
        s.sendto(query("who.example"), ("127.0.0.1", h.fwd.port))
        s.recvfrom(4096)
        rec = h.wait_record()
    assert rec["pid"] == 4182 and rec["src_port"] == client_port


def test_nxdomain_is_logged_with_no_answers(harness):
    h = harness(lambda p: reply("gone.example", 1, [], rcode=3))
    udp_ask(h.fwd.port, query("gone.example"))
    rec = h.wait_record()
    assert (rec["result"], rec["answers"]) == ("nxdomain", [])


def test_an_upstream_that_never_answers_is_logged_as_a_timeout(harness, monkeypatch):
    monkeypatch.setattr(resolver, "UPSTREAM_TIMEOUT_S", 0.2)
    h = harness(lambda p: None)
    got, _ = udp_ask(h.fwd.port, query("slow.example"), timeout=1)
    assert got is None  # we never invent an answer
    rec = h.wait_record()
    assert (rec["name"], rec["result"], rec["answers"]) == ("slow.example", "timeout", [])


def test_garbage_is_logged_as_malformed(harness, monkeypatch):
    monkeypatch.setattr(resolver, "UPSTREAM_TIMEOUT_S", 0.2)
    h = harness(lambda p: None)
    udp_ask(h.fwd.port, b"\x01\x02\x03", timeout=0.5)
    rec = h.wait_record()
    assert (rec["name"], rec["result"]) == (None, "malformed")


def test_a_slow_lookup_does_not_hold_up_a_fast_one(harness, monkeypatch):
    monkeypatch.setattr(resolver, "UPSTREAM_TIMEOUT_S", 1.5)
    h = harness(lambda p: None if b"slow" in p else answer_a(p))
    slow = threading.Thread(target=udp_ask, args=(h.fwd.port, query("slow.example"), 3), daemon=True)
    slow.start()
    got, _ = udp_ask(h.fwd.port, query("fast.example"), timeout=1)
    assert got is not None  # answered while the slow one was still waiting on its upstream
    slow.join(5)


def test_tcp_query_is_forwarded_and_logged(harness):
    h = harness(answer_a)
    q = query("big.example")
    with socket.create_connection(("127.0.0.1", h.fwd.port), timeout=5) as c:
        c.sendall(struct.pack("!H", len(q)) + q)
        (n,) = struct.unpack("!H", c.recv(2))
        assert c.recv(n) == answer_a(q)
    rec = h.wait_record()
    assert (rec["proto"], rec["name"], rec["result"], rec["answers"]) == ("tcp", "big.example", "ok", ["93.184.216.34"])


def test_truncation_is_passed_through_and_flagged(harness):
    h = harness(lambda p: reply("big.example", 1, [], flags_extra=0x0200))
    got, _ = udp_ask(h.fwd.port, query("big.example"))
    assert got is not None and got[2] & 0x02  # the client still sees TC, so it can retry over TCP
    assert h.wait_record()["truncated"] is True


def test_stdout_emitter_writes_one_json_line_per_record(capsys):
    emit = resolver.stdout_emitter()
    emit({"a": 1})
    emit({"b": "x"})
    assert capsys.readouterr().out.splitlines() == ['{"a":1}', '{"b":"x"}']


def test_main_reports_a_port_it_cannot_bind(capsys):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
        busy.bind(("127.0.0.1", 0))
        port = busy.getsockname()[1]
        assert resolver.main(["--listen", "127.0.0.1", "--port", str(port), "--upstream", "127.0.0.1"]) == 2
    assert "cannot listen" in capsys.readouterr().err
