"""The DNS log: a logging resolver, in a container, for the traced process tree to use.

`resolver.py` is the program; this module decides where it listens, what it forwards to, what the target will see as its
`/etc/resolv.conf`, how the container is started, and how its output is redacted and kept. Nothing here touches the
target: pointing it at the resolver is the recorder's job (see spikes/p0_7_resolver.sh for how that works).

The container needs three capabilities, all measured (spikes/p0_7_resolver.sh and the resolver tests):
  NET_BIND_SERVICE  to listen on port 53 (a resolv.conf cannot name another port);
  SYS_PTRACE and DAC_READ_SEARCH  to find which process owns a query's source port, through /proc/PID/fd. Either one
  alone leaves every pid unknown."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import resolver, tracee
from .redact import Redactor
from .rundir import DNS_ERR, DNS_LOG, DNS_RESOLV_CONF, RunDir

# Pinned by digest: the resolver runs with host-pid access and should never change underneath a recording.
IMAGE = "python:3.12-alpine@sha256:bc21b0346f531d55bcf3759f1f03df668fa0f0ba6bb1f5fa50f395f9dd680ea7"
CAPABILITIES = ("NET_BIND_SERVICE", "SYS_PTRACE", "DAC_READ_SEARCH")
PIDS_LIMIT = 128  # the forwarder runs a pool of 32 workers; anything near this limit is a bug, not load
READY_TIMEOUT_S = 90  # the first run on a machine pulls the image
HOST_RESOLV_CONF = "/etc/resolv.conf"


class Unavailable(Exception):
    """The DNS log cannot be provided for this run. The message says why; the run goes on without it."""


def listen_address(run_id: str) -> str:
    """A loopback address of its own for this run, so two recordings on one machine never fight over port 53. Linux
    routes all of 127.0.0.0/8 to the loopback interface."""
    d = hashlib.sha256(run_id.encode()).digest()
    return f"127.77.{d[0]}.{d[1] % 254 + 1}"


def host_upstream(resolv_conf: str, own_address: str | None = None) -> str | None:
    """The first IPv4 nameserver in a resolv.conf, which is where queries are forwarded. IPv6-only hosts get None."""
    for line in resolv_conf.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                ip = ipaddress.ip_address(parts[1])
            except ValueError:
                continue
            if ip.version == 4 and str(ip) != own_address:
                return str(ip)
    return None


def target_resolv_conf(host_text: str, address: str) -> str:
    """What the target sees as /etc/resolv.conf: ours as its only nameserver, and everything else the host has (search
    domains, options) unchanged, so names resolve and time out exactly as they would without us."""
    kept = [ln for ln in host_text.splitlines() if ln.split()[:1] != ["nameserver"]]
    return "\n".join([f"nameserver {address}", *kept]) + "\n"


def container_flags(resolver_py: Path) -> list[str]:
    """Docker flags before the image: host network and pids, only the capabilities above, a read-only root."""
    return [
        "--net=host",
        "--pid=host",
        "--cap-drop=ALL",
        *(f"--cap-add={c}" for c in CAPABILITIES),
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--pids-limit",
        str(PIDS_LIMIT),
        "-v",
        f"{resolver_py}:/r.py:ro",
    ]


def container_args(address: str, upstream: str) -> list[str]:
    """The command inside the container, after the image."""
    return ["python", "/r.py", "--listen", address, "--upstream", upstream]


def redact_line(redactor: Redactor) -> Callable[[bytes], bytes]:
    """A transform for the collector: query names and TXT answers can carry secrets (a token as a subdomain is a known
    exfiltration trick), so they go through the same redaction as everything else before they are written."""

    def transform(raw: bytes) -> bytes:
        line = raw.decode("utf-8", "replace").rstrip("\n")
        try:
            rec: Any = json.loads(line)
        except ValueError:
            return (json.dumps({"kind": "dns_text", "text": redactor.text(line)}) + "\n").encode()
        if isinstance(rec, dict):
            if isinstance(rec.get("name"), str):
                rec["name"] = redactor.text(rec["name"])
            if isinstance(rec.get("answers"), list):
                rec["answers"] = [redactor.text(a) if isinstance(a, str) else a for a in rec["answers"]]
        return (json.dumps(rec, separators=(",", ":")) + "\n").encode()

    return transform


def wait_ready(err: Path, alive: Callable[[], bool], timeout: float, poll: float = 0.1) -> str | None:
    """Wait for the resolver to say `ready` on stderr. Returns None when it has, else why not: it exited, or time ran
    out (with whatever it printed, which is usually the reason)."""
    end = time.monotonic() + timeout
    while True:
        text = err.read_text(errors="replace") if err.exists() else ""
        if "ready" in text.split():
            return None
        if not alive():
            return f"the resolver exited before it was ready: {_tail(text)}"
        if time.monotonic() >= end:
            return f"the resolver was not ready after {timeout:.0f} s: {_tail(text)}"
        time.sleep(poll)


def _tail(text: str) -> str:
    lines = [ln for ln in text.strip().splitlines() if ln.strip()]
    return (lines[-1] if lines else "no output")[:200]


@dataclass
class DnsLog:
    """A running resolver container and its collector."""

    name: str
    address: str
    upstream: str
    collector: tracee.Collector

    def running(self) -> bool:
        """Whether the container is up."""
        return tracee.container_running(self.name)

    def summary(self) -> dict[str, Any]:
        """What the manifest records about this log once the run is over."""
        c = self.collector
        return {
            "status": "active",
            "address": self.address,
            "upstream": self.upstream,
            "image": IMAGE,
            "capabilities": list(CAPABILITIES),
            "records": c.lines,
            "bytes_written": c.written,
            "capped": c.capped,
            "lines_dropped": c.dropped,
            "redaction_failures": c.redaction_failures,
        }

    def stop(self) -> None:
        """Stop the container, let the collector read what is left, and remove the container."""
        tracee.stop_and_remove(self.name)
        self.collector.join(timeout=10)
        self.collector.stop()
        tracee.remove(self.name)


def start(
    run: RunDir, run_id: str, redactor: Redactor, max_bytes: int, host_resolv_conf: str = HOST_RESOLV_CONF
) -> DnsLog:
    """Start the resolver for this run and wait until it is listening. Raises Unavailable, with the container already
    cleaned up, if it cannot be provided."""
    try:
        host_text = Path(host_resolv_conf).read_text()
    except OSError as e:
        raise Unavailable(f"cannot read {host_resolv_conf}: {e.strerror or e}") from e
    address = listen_address(run_id)
    upstream = host_upstream(host_text, address)
    if upstream is None:
        raise Unavailable(f"{host_resolv_conf} names no IPv4 nameserver to forward to")
    conf = run.p(DNS_RESOLV_CONF)
    conf.parent.mkdir(mode=0o700, exist_ok=True)
    conf.write_text(target_resolv_conf(host_text, address))
    name = f"tw-{run_id}-dns"
    collector = tracee.Collector(
        run_id,
        name,
        container_args(address, upstream),
        run.p(DNS_LOG),
        run.p(DNS_ERR),
        transform=redact_line(redactor),
        max_bytes=max_bytes,
        image=IMAGE,
        base_flags=container_flags(Path(resolver.__file__)),
    )
    collector.start()
    # The collector thread lives exactly as long as the attached container does, so it is the liveness signal here (the
    # container does not exist for a moment after `collector.start()`, which would look like "exited").
    why = wait_ready(run.p(DNS_ERR), collector.is_alive, READY_TIMEOUT_S)
    log = DnsLog(name, address, upstream, collector)
    if why is not None:
        log.stop()
        raise Unavailable(why)
    return log
