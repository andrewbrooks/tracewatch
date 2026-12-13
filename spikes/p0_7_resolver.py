"""Phase 0 spike 7: a logging DNS forwarder, to learn what a per-run resolver can see.

usage: p0_7_resolver.py LISTEN_ADDR UPSTREAM_ADDR LOG_FILE
Forwards every UDP query to UPSTREAM_ADDR and appends one JSON line per query: wall time, source port, the pid that
owns the source socket (found in /proc before the answer is sent, while the client's socket must still be open), the
query name and type, the result and the answers. Standard library only; UDP only (a TCP retry after a truncated answer
is not handled, which the spike reports as a gap).
"""

import json
import os
import socket
import struct
import sys
import time

TYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
RCODES = {0: "ok", 3: "nxdomain"}


def read_name(msg: bytes, off: int) -> tuple[str, int]:
    """Decode a (possibly compressed) name. Returns the name and the offset just past it in the ORIGINAL position."""
    labels, end, jumps = [], None, 0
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
            if jumps > 20:
                raise ValueError("compression loop")
            continue
        labels.append(msg[off + 1 : off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels).lower(), (end if end is not None else off)


def parse_query(msg: bytes) -> tuple[str, str]:
    name, off = read_name(msg, 12)
    (qtype,) = struct.unpack_from("!H", msg, off)
    return name, TYPES.get(qtype, str(qtype))


def parse_answers(msg: bytes) -> tuple[str, list[str]]:
    """Result and the address / target of every answer record."""
    _, flags, qd, an = struct.unpack_from("!HHHH", msg, 0)
    result = RCODES.get(flags & 0xF, f"rcode{flags & 0xF}")
    off = 12
    for _ in range(qd):
        _, off = read_name(msg, off)
        off += 4
    out = []
    for _ in range(an):
        _, off = read_name(msg, off)
        rtype, _, _, rdlen = struct.unpack_from("!HHIH", msg, off)
        off += 10
        data = msg[off : off + rdlen]
        if rtype == 1 and rdlen == 4:
            out.append(socket.inet_ntop(socket.AF_INET, data))
        elif rtype == 28 and rdlen == 16:
            out.append(socket.inet_ntop(socket.AF_INET6, data))
        elif rtype == 5:
            out.append(read_name(msg, off)[0])
        off += rdlen
    return result, out


def udp_inode(src_ip: str, src_port: int) -> str | None:
    """Inode of the client's UDP socket, from /proc/net/udp (host network namespace)."""
    want = f"{socket.inet_aton(src_ip)[::-1].hex().upper()}:{src_port:04X}"
    with open("/proc/net/udp") as f:
        next(f)
        for line in f:
            cols = line.split()
            if cols[1] == want:
                return cols[9]
    return None


def pid_of_inode(inode: str) -> int | None:
    """The pid holding that socket inode open. Needs a shared pid namespace and permission to read /proc/PID/fd."""
    target = f"socket:[{inode}]"
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            for fd in os.listdir(f"/proc/{entry}/fd"):
                try:
                    if os.readlink(f"/proc/{entry}/fd/{fd}") == target:
                        return int(entry)
                except OSError:
                    continue
        except OSError:
            continue
    return None


def attribute(src_ip: str, src_port: int) -> int | None:
    inode = udp_inode(src_ip, src_port)
    return pid_of_inode(inode) if inode else None


def main() -> None:
    listen, upstream, log_path = sys.argv[1], sys.argv[2], sys.argv[3]
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind((listen, 53))
    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up.settimeout(2.0)
    log = open(log_path, "a", buffering=1)
    print("ready", flush=True)
    while True:
        data, (src_ip, src_port) = srv.recvfrom(4096)
        t0 = time.perf_counter()
        pid = attribute(src_ip, src_port)  # before forwarding: the client's socket is certainly still open
        attr_ms = (time.perf_counter() - t0) * 1000
        rec = {"t_wall_ns": time.time_ns(), "src_port": src_port, "pid": pid, "attr_ms": round(attr_ms, 2)}
        try:
            rec["name"], rec["qtype"] = parse_query(data)
        except (ValueError, IndexError, struct.error):
            rec["name"], rec["qtype"], rec["result"], rec["answers"] = "?", "?", "malformed", []
            log.write(json.dumps(rec) + "\n")
            continue
        try:
            up.sendto(data, (upstream, 53))
            reply, _ = up.recvfrom(4096)
            srv.sendto(reply, (src_ip, src_port))
            rec["result"], rec["answers"] = parse_answers(reply)
            if reply[2] & 0x02:
                rec["truncated"] = True
        except TimeoutError:
            rec["result"], rec["answers"] = "timeout", []
        except (ValueError, IndexError, struct.error):
            rec["result"], rec["answers"] = "unparsed", []
        log.write(json.dumps(rec) + "\n")


if __name__ == "__main__":
    main()
