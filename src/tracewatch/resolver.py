"""A logging DNS forwarder: the run's resolver.

The traced process is pointed at this resolver (see spikes/p0_7_resolver.sh for the proof). It forwards every query to
the real upstream resolver, unchanged, and writes one JSON line per query to stdout: when it was sent, which pid sent
it, the name and record type, and what came back.

This file is self-contained, standard library only: it runs in a container with just this file mounted, so it cannot
import the rest of the package. `stamp()` repeats `clock.stamp()` for that reason (a test keeps the two in step).

Scope: IPv4 listeners; UDP and TCP (TCP is what a client falls back to when an answer is truncated, and without it the
traced program's own lookup would fail because of us). It never changes an answer.

Attribution: the pid is found by matching the client's source port to a socket inode in /proc/net, then to the process
holding it. That needs the host pid namespace and permission to read /proc/PID/fd. A client that closes its socket
before we look (one that does not wait for the answer) is logged with `pid: null`: an honest gap, never a guess."""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
RCODE_OK, RCODE_NXDOMAIN = 0, 3
MAX_JUMPS = 20  # compression pointers followed before a name is called a loop
MAX_TXT = 200  # characters of a TXT answer kept in the log
UPSTREAM_TIMEOUT_S = 2.0
WORKERS = 32  # queries forwarded at once: one slow lookup must not hold up the others


class DnsError(ValueError):
    """A packet that is not valid DNS (truncated, a compression loop, a bad length)."""


def stamp() -> dict[str, int]:
    """Same fields as clock.stamp(): wall and monotonic nanoseconds. CLOCK_MONOTONIC is shared with the host."""
    return {"t_wall_ns": time.time_ns(), "t_mono_ns": time.monotonic_ns()}


@dataclass(frozen=True)
class Reply:
    """What an upstream answer says."""

    result: str  # ok | nxdomain | error
    rcode: int
    answers: list[str] = field(default_factory=list)
    truncated: bool = False


def _label_text(raw: bytes) -> str:
    """A label as text. Anything outside printable ASCII is escaped so the log line stays readable and unambiguous."""
    return "".join(chr(b) if 0x21 <= b <= 0x7E and b != 0x5C else f"\\x{b:02x}" for b in raw)


def read_name(msg: bytes, off: int) -> tuple[str, int]:
    """Decode a possibly compressed name at `off`. Returns it, lowercased, and the offset just after it in the place it
    started (a compression pointer ends the name there, whatever it points at)."""
    labels: list[str] = []
    end: int | None = None
    jumps = 0
    try:
        while True:
            n = msg[off]
            if n == 0:
                off += 1
                break
            if n & 0xC0 == 0xC0:
                if end is None:
                    end = off + 2
                off = ((n & 0x3F) << 8) | msg[off + 1]
                jumps += 1
                if jumps > MAX_JUMPS:
                    raise DnsError("compression loop")
                continue
            if n & 0xC0:
                raise DnsError("reserved label type")
            if off + 1 + n > len(msg):
                raise DnsError("label runs past the packet")
            labels.append(_label_text(msg[off + 1 : off + 1 + n]))
            off += 1 + n
    except IndexError as e:
        raise DnsError("name runs past the packet") from e
    return ".".join(labels).lower(), (end if end is not None else off)


def parse_query(msg: bytes) -> tuple[str, str]:
    """The name and record type of the first question."""
    if len(msg) < 12:
        raise DnsError("shorter than a DNS header")
    (qdcount,) = struct.unpack_from("!H", msg, 4)
    if qdcount < 1:
        raise DnsError("no question")
    name, off = read_name(msg, 12)
    if off + 4 > len(msg):
        raise DnsError("question runs past the packet")
    (qtype,) = struct.unpack_from("!H", msg, off)
    return name, TYPES.get(qtype, f"TYPE{qtype}")


def _txt(data: bytes) -> str:
    parts, i = [], 0
    while i < len(data):
        n = data[i]
        parts.append(data[i + 1 : i + 1 + n].decode("utf-8", "replace"))
        i += 1 + n
    text = "".join(parts)
    return text if len(text) <= MAX_TXT else text[:MAX_TXT] + "…"


def parse_reply(msg: bytes) -> Reply:
    """Result code, truncation flag and the address / target / text of each answer record."""
    if len(msg) < 12:
        raise DnsError("shorter than a DNS header")
    _, flags, qdcount, ancount = struct.unpack_from("!HHHH", msg, 0)
    rcode = flags & 0xF
    result = "ok" if rcode == RCODE_OK else "nxdomain" if rcode == RCODE_NXDOMAIN else "error"
    off = 12
    answers: list[str] = []
    try:
        for _ in range(qdcount):
            _, off = read_name(msg, off)
            off += 4
        for _ in range(ancount):
            _, off = read_name(msg, off)
            rtype, _, _, rdlen = struct.unpack_from("!HHIH", msg, off)
            off += 10
            data = msg[off : off + rdlen]
            if len(data) != rdlen:
                raise DnsError("record runs past the packet")
            if rtype == 1 and rdlen == 4:
                answers.append(socket.inet_ntop(socket.AF_INET, data))
            elif rtype == 28 and rdlen == 16:
                answers.append(socket.inet_ntop(socket.AF_INET6, data))
            elif rtype == 5:
                answers.append(read_name(msg, off)[0])
            elif rtype == 16:
                answers.append(_txt(data))
            off += rdlen
    except struct.error as e:
        raise DnsError("record runs past the packet") from e
    return Reply(result, rcode, answers, bool(flags & 0x0200))


def socket_inode(proc_net: str, ip: str, port: int) -> str | None:
    """Inode of the socket whose LOCAL address is ip:port, from /proc/net/udp or /proc/net/tcp (IPv4)."""
    want = f"{socket.inet_aton(ip)[::-1].hex().upper()}:{port:04X}"
    with open(proc_net) as f:
        next(f, None)
        for line in f:
            cols = line.split()
            if len(cols) > 9 and cols[1] == want:
                return cols[9]
    return None


def pid_of_inode(inode: str, proc: str = "/proc") -> int | None:
    """The pid holding that socket inode open, or None. Processes exit and fds close while we scan, so a vanished entry
    is skipped, not an error. A directory we are not ALLOWED to read is different: if the socket is not found and some
    were unreadable, the answer is "unknown because of permissions", which is said once on stderr, because it would
    otherwise look like every client closed its socket early."""
    target = f"socket:[{inode}]"
    denied = 0
    for entry in os.listdir(proc):
        if not entry.isdigit():
            continue
        fd_dir = f"{proc}/{entry}/fd"
        try:
            fds = os.listdir(fd_dir)
        except PermissionError:
            denied += 1
            continue
        except OSError:
            continue  # the process is gone
        for fd in fds:
            try:
                if os.readlink(f"{fd_dir}/{fd}") == target:
                    return int(entry)
            except PermissionError:
                denied += 1
            except OSError:
                continue  # closed since the listing
    if denied:
        _warn_once(
            "some processes have unreadable fd tables, so some pids are unknown "
            "(the container needs CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE, and the host pid namespace)"
        )
    return None


_warned: set[str] = set()


def _warn_once(message: str) -> None:
    """Say a thing once on stderr, not once per query."""
    if message not in _warned:
        _warned.add(message)
        print(f"resolver: {message}", file=sys.stderr, flush=True)


def attribute(proto: str, ip: str, port: int, proc: str = "/proc") -> int | None:
    """The pid of the client at ip:port for 'udp' or 'tcp', or None if it cannot be told."""
    try:
        inode = socket_inode(f"{proc}/net/{proto}", ip, port)
        return pid_of_inode(inode, proc) if inode else None
    except OSError as e:
        # Attribution is a diagnostic: when it cannot work the lookup must still be answered, with the pid unknown.
        _warn_once(f"cannot attribute queries ({e}); pids will be unknown")
        return None


def log_record(
    proto: str, pid: int | None, src_port: int, query: str | None, qtype: str | None, reply: Reply | None, result: str
) -> dict[str, Any]:
    """One log line: when, who, what was asked and what came back. `result`: ok, nxdomain, error, timeout, malformed."""
    rec: dict[str, Any] = {**stamp(), "proto": proto, "pid": pid, "src_port": src_port, "name": query, "qtype": qtype}
    rec["result"] = result
    rec["answers"] = reply.answers if reply else []
    if reply and reply.result == "error":
        rec["rcode"] = reply.rcode
    if reply and reply.truncated:
        rec["truncated"] = True
    return rec


class Forwarder:
    """Forwards queries to `upstream` and reports each one through `emit`."""

    def __init__(
        self,
        listen: str,
        port: int,
        upstream: str,
        emit: Callable[[dict[str, Any]], None],
        proc: str = "/proc",
        upstream_port: int = 53,
    ) -> None:
        self.listen, self.upstream, self.upstream_port = listen, upstream, upstream_port
        self.emit, self.proc = emit, proc
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((listen, port))
        self.port = self.udp.getsockname()[1]  # with port 0 (tests) both listeners share whatever UDP was given
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.tcp.bind((listen, self.port))
            self.tcp.listen(64)
        except OSError:
            self.udp.close()
            self.tcp.close()
            raise
        self.pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="dns")
        self.stopping = threading.Event()

    # ---- one query, either transport
    def _describe(
        self, proto: str, pid: int | None, src_port: int, packet: bytes, reply_packet: bytes | None, failure: str | None
    ) -> None:
        try:
            name, qtype = parse_query(packet)
        except DnsError:
            self.emit(log_record(proto, pid, src_port, None, None, None, "malformed"))
            return
        if reply_packet is None:
            self.emit(log_record(proto, pid, src_port, name, qtype, None, failure or "timeout"))
            return
        try:
            reply = parse_reply(reply_packet)
        except DnsError:
            self.emit(log_record(proto, pid, src_port, name, qtype, None, "error"))
            return
        self.emit(log_record(proto, pid, src_port, name, qtype, reply, reply.result))

    def _forward_udp(self, packet: bytes, client: tuple[str, int], pid: int | None) -> None:
        reply_packet: bytes | None = None
        failure: str | None = None
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
            up.settimeout(UPSTREAM_TIMEOUT_S)
            try:
                up.sendto(packet, (self.upstream, self.upstream_port))
                reply_packet, _ = up.recvfrom(65535)
            except TimeoutError:
                failure = "timeout"
            except (
                OSError
            ) as e:  # unreachable upstream, no route: a lookup failure the client will see as a timeout too
                failure = "error"
                print(f"resolver: upstream {self.upstream}: {e}", file=sys.stderr, flush=True)
        if reply_packet is not None:
            self.udp.sendto(reply_packet, client)
        self._describe("udp", pid, client[1], packet, reply_packet, failure)

    def serve_udp(self) -> None:
        """Receive queries until `stop()`. The client is attributed here, before the query is handed to a worker, while
        its socket is certainly still open (it is waiting for the answer)."""
        while not self.stopping.is_set():
            try:
                packet, client = self.udp.recvfrom(65535)
            except OSError:
                if self.stopping.is_set():
                    return
                raise
            if self.stopping.is_set():
                return  # the wake-up datagram from stop(), not a query
            pid = attribute("udp", client[0], client[1], self.proc)
            self.pool.submit(self._forward_udp, packet, client, pid)

    # ---- TCP: length-prefixed messages, possibly several per connection
    @staticmethod
    def _read_exact(sock: socket.socket, n: int) -> bytes | None:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    def _tcp_exchange(self, up: socket.socket, head: bytes, packet: bytes) -> tuple[bytes, bytes] | None:
        """Send one framed query upstream and read its framed answer. None if the upstream closed on us."""
        up.sendall(head + packet)
        rhead = self._read_exact(up, 2)
        if rhead is None:
            return None
        body = self._read_exact(up, struct.unpack("!H", rhead)[0])
        return None if body is None else (rhead, body)

    def _handle_tcp(self, conn: socket.socket, client: tuple[str, int], pid: int | None) -> None:
        conn.settimeout(UPSTREAM_TIMEOUT_S * 2)
        up: socket.socket | None = None  # connected on the first query, so an idle client costs the upstream nothing
        try:
            with conn:
                while True:
                    head = self._read_exact(conn, 2)
                    packet = self._read_exact(conn, struct.unpack("!H", head)[0]) if head else None
                    if head is None or packet is None:
                        return  # the client is done (or idle too long): nothing in flight
                    if up is None:
                        up = socket.create_connection((self.upstream, self.upstream_port), timeout=UPSTREAM_TIMEOUT_S)
                    try:
                        answer = self._tcp_exchange(up, head, packet)
                    except TimeoutError:
                        self._describe("tcp", pid, client[1], packet, None, "timeout")
                        return
                    if answer is None:
                        self._describe("tcp", pid, client[1], packet, None, "error")
                        return
                    conn.sendall(answer[0] + answer[1])
                    self._describe("tcp", pid, client[1], packet, answer[1], None)
        except TimeoutError:
            pass  # the client sat idle past the timeout: the connection ends; everything answered is already logged
        except OSError as e:
            print(f"resolver: tcp from {client[0]}:{client[1]}: {e}", file=sys.stderr, flush=True)
        finally:
            if up is not None:
                up.close()

    def serve_tcp(self) -> None:
        """Accept connections until `stop()`; each is attributed on accept and handled on a worker."""
        while not self.stopping.is_set():
            try:
                conn, client = self.tcp.accept()
            except OSError:
                if self.stopping.is_set():
                    return
                raise
            if self.stopping.is_set():
                conn.close()  # the wake-up connection from stop(), not a client
                return
            pid = attribute("tcp", client[0], client[1], self.proc)
            self.pool.submit(self._handle_tcp, conn, client, pid)

    def stop(self) -> None:
        """Make `serve_udp` and `serve_tcp` return. Closing a socket does not wake a thread blocked on it, so each loop
        is woken with one empty datagram or one connection, sees `stopping`, and leaves."""
        self.stopping.set()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"", (self.listen, self.port))
        try:
            socket.create_connection((self.listen, self.port), timeout=1).close()
        except OSError:
            pass  # the TCP loop was not running (or already left), so there is nothing to wake
        self.udp.close()
        self.tcp.close()
        self.pool.shutdown(wait=False)


def stdout_emitter() -> Callable[[dict[str, Any]], None]:
    """Emit each record as one JSON line on stdout, one locked write per line so concurrent workers never interleave."""
    lock = threading.Lock()

    def emit(rec: dict[str, Any]) -> None:
        line = json.dumps(rec, separators=(",", ":")) + "\n"
        with lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    return emit


def main(argv: list[str] | None = None) -> int:
    """Run the forwarder: `resolver.py --listen 127.0.0.77 --upstream 10.0.0.1`. Prints `ready` once it is listening."""
    ap = argparse.ArgumentParser(description="Logging DNS forwarder for tracewatch")
    ap.add_argument("--listen", required=True, help="IPv4 address to listen on (UDP and TCP)")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--upstream", required=True, help="IPv4 address of the real resolver (port 53)")
    args = ap.parse_args(argv)
    try:
        fwd = Forwarder(args.listen, args.port, args.upstream, stdout_emitter())
    except OSError as e:
        print(f"resolver: cannot listen on {args.listen}:{args.port}: {e}", file=sys.stderr)
        return 2
    threading.Thread(target=fwd.serve_tcp, daemon=True, name="dns-tcp").start()
    print("ready", file=sys.stderr, flush=True)
    try:
        fwd.serve_udp()
    except KeyboardInterrupt:
        pass
    finally:
        fwd.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
