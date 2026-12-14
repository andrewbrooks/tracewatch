"""Launch a command under Tracee (tree scope) + mitmproxy and record until the root process exits.

Lifecycle: start proxy -> start the root HELD (it only runs a probe loop) -> learn its host pid ->
start scoped Tracee + collector -> release the root (it execs the real command) -> supervise ->
root exits -> drain, stop components, delete the CA private key, finalize the manifest.
Component death is recorded in events.jsonl and the manifest, never silent; components are not
restarted. Capture is raw: no joining here (see join.py)."""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Any, TypedDict

from . import __version__, dnslog, tracee
from .clock import stamp
from .filecapture import FILES, FileCapture
from .procinfo import start_ticks
from .redact import Redactor
from .rundir import CA_CERT, CA_DIR, FLOWS, MITM_LOG, TRACEE, TRACEE_ERR, EventLog, RunDir
from .sweep import sweep

WRAP = (
    'F=$1; shift; while [ ! -e "$F/p1" ]; do "$F/twprobe"; sleep 0.3; done; '
    'while [ ! -e "$F/p2" ]; do "$F/twprobe"; sleep 0.3; done; exec "$@"'
)
CA_ENV = ("CURL_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO")
HEARTBEAT_S = 2.0
DRAIN_GRACE_S = 1.0  # after the root's exit event is read, keep collecting this long
EX_RECORDER_FAILED = 70


@dataclass
class Options:
    """Everything `record` is configured with: the command, where runs go, the proxy and capture limits, and what
    happens to the target if the recorder dies or a component is lost."""

    argv: list[str]
    runs_root: Path
    port: int | None = None
    upstream_ca: str | None = None
    name: str | None = None
    drain_s: float = 3.0
    # What happens to the TARGET when recording becomes untrustworthy:
    #  on_recorder_death: the recorder process itself dies (even kill -9). "stop" = the kernel sends the
    #    target SIGTERM (PDEATHSIG); "continue" = it keeps running, unrecorded and with a dead proxy.
    #  on_component_loss: the proxy or Tracee dies while the recorder lives. "continue" = keep going and
    #    mark the gap; "stop" = SIGTERM the target (SIGKILL after kill_grace_s).
    on_recorder_death: str = "stop"
    on_component_loss: str = "continue"
    kill_grace_s: float = 10.0
    max_flows_bytes: int = 256 * 1024 * 1024  # hard: the proxy stops writing
    soft_flows_bytes: int = 64 * 1024 * 1024  # soft: bodies are no longer stored
    max_tracee_bytes: int = 256 * 1024 * 1024
    body_cap: int = 8192  # stored characters per body, after redaction
    ws_max_records: int = 10000  # websocket message records per connection (the rest are only counted)
    ws_budget_chars: int = 262144  # stored websocket message text per connection
    ws_msg_cap: int = 2048  # stored characters per websocket message
    dns_log: bool = False  # run the logging resolver (see dnslog.py)
    max_dns_bytes: int = 64 * 1024 * 1024
    quiet: bool = False


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_port(port: int, timeout: float) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False


def last_records(path: Path, kinds: set[str], tail: int = 65536) -> dict[str, dict]:
    """Newest record of each wanted kind in the last `tail` bytes of a JSONL file (the shutdown summaries)."""
    import json

    out: dict[str, dict] = {}
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - tail))
            lines = f.read().splitlines()
    except OSError:
        return out
    for line in lines:
        try:
            r = json.loads(line)
        except ValueError:
            continue  # reading from a byte offset can start mid-line, and a kill can truncate the last line
        if r.get("kind") in kinds:
            out[r["kind"]] = r
    return out


def preflight() -> list[str]:
    """Problems that would make a recording impossible, found before any state is created."""
    problems = [
        f"required program not found on PATH: {b}"
        for b in ("docker", "setpriv", "bash", "cp", "pkill")
        if not shutil.which(b)
    ]
    if not (Path(sys.executable).parent / "mitmdump").exists():
        problems.append("mitmdump not found next to the Python interpreter (reinstall the project: uv sync)")
    if shutil.which("docker"):
        try:
            r = subprocess.run(["docker", "info"], capture_output=True, timeout=30)
            if r.returncode != 0:
                problems.append("the Docker daemon is not reachable (is Docker running?)")
        except subprocess.TimeoutExpired:
            problems.append("`docker info` timed out (is the Docker daemon hung?)")
    return problems


class _StopFlag(TypedDict):
    """Set by the signal handler: whether a stop was requested, and by which signal."""

    stop: bool
    sig: int | None


class _Recording:
    """One recording in progress. The stages run in a fixed order (proxy, held root, kernel tracing, supervision,
    teardown); a start-up stage returns an exit code if it failed, None if it succeeded."""

    def __init__(self, o: Options, say: Callable[[str], object]) -> None:
        self.o, self.say = o, say
        os.umask(0o077)  # run directories hold captured traffic: every file we or our children create is private
        # ABSOLUTE paths only: the CA bundle and every proxy variable handed to the target point inside the run
        # directory, and a target that changes directory (cd /tmp) would otherwise lose its CA and fail every TLS
        # handshake.
        o.runs_root = Path(o.runs_root).resolve()
        o.runs_root.mkdir(parents=True, exist_ok=True)
        sweep(o.runs_root, log=say)
        self.run = RunDir.create(o.runs_root, o.name)
        self.ev = EventLog(self.run.p("events.jsonl"))
        self.lost: list[str] = []
        self.redactor = Redactor()  # one key per run, shared with the proxy via its environment, never written
        self.m = self._initial_manifest()
        self.tracee_info: dict = {}
        self.info_thread = threading.Thread(target=lambda: self.tracee_info.update(tracee.image_info()), daemon=True)
        self.info_thread.start()  # a docker round-trip nothing waits for until the manifest is rewritten after arming
        self.run.write_manifest(self.m)
        self.ev.emit("run_started")
        self.flag: _StopFlag = {"stop": False, "sig": None}
        signal.signal(signal.SIGTERM, self._on_signal)
        signal.signal(signal.SIGINT, self._on_signal)
        self.procs: dict[str, subprocess.Popen] = {}
        self.cname = f"tw-{self.run.run_id}"
        self.collector: tracee.Collector | None = None
        self.dns: dnslog.DnsLog | None = None
        self.filecap: FileCapture | None = None
        self.root: subprocess.Popen | None = None
        self.kill_deadline: list[float] = []  # set once the target has been asked to stop on our initiative
        self.caps_hit: list[str] = []  # e.g. "proxy:soft", "proxy:hard", "tracee:hard": data was deliberately not kept

    def _initial_manifest(self) -> dict:
        import mitmproxy.version as mv

        o = self.o
        return {
            "run_id": self.run.run_id,
            "status": "running",
            "tracewatch": __version__,
            "argv": self.redactor.argv(o.argv),
            "cwd": os.getcwd(),
            "recorder_pid": os.getpid(),
            "recorder_start_ticks": start_ticks(os.getpid()),
            "started": stamp(),
            "policy": {"on_recorder_death": o.on_recorder_death, "on_component_loss": o.on_component_loss},
            "limits": {
                "max_flows_bytes": o.max_flows_bytes,
                "soft_flows_bytes": o.soft_flows_bytes,
                "max_tracee_bytes": o.max_tracee_bytes,
                "max_dns_bytes": o.max_dns_bytes,
                "body_cap_chars": o.body_cap,
                "ws_max_records": o.ws_max_records,
                "ws_budget_chars": o.ws_budget_chars,
                "ws_msg_cap": o.ws_msg_cap,
            },
            "dns_log": {"status": "requested" if o.dns_log else "off"},
            "lost_components": self.lost,
            "degraded": False,
            "versions": {"mitmproxy": mv.VERSION, "tracee": {"image": tracee.IMAGE, "pending": True}},
        }

    def _on_signal(self, signum: int, _frame: FrameType | None) -> None:
        self.flag["stop"], self.flag["sig"] = True, signum

    # ---- things that can happen at any stage
    def stop_target(self, reason: str) -> None:
        """Ask the target to stop (SIGTERM) because recording is no longer trustworthy, and arrange a SIGKILL after the
        grace period. Does nothing if it has already exited or was already asked."""
        root = self.root
        if root is None or root.poll() is not None or self.kill_deadline:
            return
        self.m["target_stopped"] = {"reason": reason, **stamp()}
        self.ev.emit("target_stopped", reason=reason)
        self.run.write_manifest(self.m)
        self.say(f"stopping the target: {reason}")
        root.send_signal(signal.SIGTERM)
        self.kill_deadline.append(time.monotonic() + self.o.kill_grace_s)

    def lose(self, component: str, **kw: Any) -> None:
        """Record that a component (the proxy or Tracee) died, once, and mark the run degraded."""
        if component not in self.lost:
            self.lost.append(component)
            self.m["degraded"] = True
            self.ev.emit("component_died", component=component, **kw)
            self.run.write_manifest(self.m)
            self.say(f"WARNING: {component} died; the recording is degraded from here on")
            if self.o.on_component_loss == "stop":
                self.stop_target(f"{component} died (policy: on-component-loss=stop)")

    def abort_start(self, why: str) -> int:
        """A start stage failed: record why, kill the target if it is still held in its probe loop, stop what was
        started, delete the CA private key and write a failed-to-start manifest. Returns the recorder's failure exit
        code."""
        self.ev.emit("fatal", why=why)
        self.say(f"cannot start: {why}")
        if self.root and self.root.poll() is None:
            self.root.kill()  # still in its probe loop: the user's command never ran
        for p in self.procs.values():
            if p.poll() is None:
                p.kill()
        if self.collector:
            self.collector.stop()
        if self.dns:
            self.dns.stop()
        tracee.remove(self.cname)
        self.run.remove_ca_private_material()
        self.m.update(status="failed_to_start", why=why, ended=stamp())
        self.run.write_manifest(self.m)
        return EX_RECORDER_FAILED

    def _components(self) -> tuple[tracee.Collector, FileCapture, subprocess.Popen]:
        """The Tracee collector, the file capture and the target, for stages 4 and 5. run_all runs them only after the
        start stages succeeded, so all three exist; this fails loudly if that order is ever broken."""
        if self.collector is None or self.filecap is None or self.root is None:
            raise RuntimeError("supervise and teardown need the start stages to have succeeded")
        return self.collector, self.filecap, self.root

    def note_caps(self, collector: tracee.Collector) -> None:
        """Note, once each, which size caps were hit (proxy soft and hard, Tracee hard), so the manifest says what was
        deliberately not kept."""
        run, ev, caps_hit = self.run, self.ev, self.caps_hit
        found = [f"proxy:{lv}" for lv in ("soft", "hard") if run.p(f"flags/flows_{lv}_cap").exists()]
        found += ["tracee:hard"] if collector.capped else []
        found += ["dns:hard"] if self.dns and self.dns.collector.capped else []
        for c in found:
            if c not in caps_hit:
                caps_hit.append(c)
                ev.emit("cap_reached", cap=c)
                run.write_manifest(self.m)
                what = (
                    "bodies are no longer stored" if c == "proxy:soft" else "nothing more is recorded for this source"
                )
                self.say(f"WARNING: size cap reached ({c}); {what}. The target keeps running.")

    # ---- stage 1: the intercepting proxy
    def start_proxy(self) -> int | None:
        """Stage 1: start the intercepting proxy on a free port and wait until it is up and has written its CA
        certificate. Returns an exit code on failure, else None."""
        o, run, redactor = self.o, self.run, self.redactor
        port = o.port or _free_port()
        self.m["proxy_port"] = port
        from . import proxy_addon

        mitm_cmd = [
            "setpriv",
            "--pdeathsig",
            "SIGKILL",
            str(Path(sys.executable).parent / "mitmdump"),
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            str(port),
            "--set",
            f"confdir={run.p(CA_DIR)}",
            "--set",
            "flow_detail=0",  # mitm.log must not echo request URLs (they can carry secrets)
            "--set",
            "termlog_verbosity=warn",
            "--set",
            "stream_large_bodies=1m",  # huge request bodies are forwarded unbuffered (and not captured)
        ]
        if o.upstream_ca:
            mitm_cmd += ["--set", f"ssl_verify_upstream_trusted_ca={o.upstream_ca}"]
        mitm_cmd += ["-s", proxy_addon.__file__]
        self.procs["mitm"] = subprocess.Popen(
            mitm_cmd,
            env=dict(
                os.environ,
                TW_FLOWS=str(run.p(FLOWS)),
                TW_REDACT_KEY=redactor.key.hex(),
                TW_BODY_CAP=str(o.body_cap),
                TW_WS_MAX_RECORDS=str(o.ws_max_records),
                TW_WS_BUDGET=str(o.ws_budget_chars),
                TW_WS_MSG_CAP=str(o.ws_msg_cap),
                TW_SOFT_FLOWS_BYTES=str(o.soft_flows_bytes),
                TW_MAX_FLOWS_BYTES=str(o.max_flows_bytes),
                TW_FLAGS_DIR=str(run.p("flags")),
            ),
            stdout=open(run.p(MITM_LOG), "ab"),
            stderr=subprocess.STDOUT,
            # Own session: a terminal's Ctrl-C goes to the whole foreground process group. It must reach the target
            # (and us), NOT our components, or the target's shutdown traffic would go unrecorded.
            start_new_session=True,
        )
        if not _wait_port(port, 60) or not run.p(CA_CERT).exists():
            return self.abort_start("proxy did not come up")
        mitm_pid = self.procs["mitm"].pid
        self.ev.emit("component_started", component="mitm", pid=mitm_pid, port=port)
        # Recorded with its start time so a later sweep can stop exactly this process if the recorder dies.
        self.m["mitm_pid"] = mitm_pid
        self.m["mitm_start_ticks"] = start_ticks(mitm_pid)
        run.write_manifest(self.m)
        return None

    # ---- stage 1b: the logging resolver (optional: its absence is recorded, never fatal)
    def start_resolver(self) -> int | None:
        """Stage 1b: start the DNS-log resolver if one was asked for. If it cannot be provided the run goes on without
        it and the manifest says why. Always returns None."""
        if not self.o.dns_log:
            return None
        self.say("starting the DNS log...")
        try:
            self.dns = dnslog.start(self.run, self.run.run_id, self.redactor, self.o.max_dns_bytes)
        except dnslog.Unavailable as e:
            self.m["dns_log"] = {"status": "unavailable", "why": str(e)}
            self.ev.emit("dns_log_unavailable", why=str(e))
            self.say(f"the DNS log is unavailable ({e}); the run goes on without it")
        else:
            self.m["dns_log"] = {
                "status": "active",
                "address": self.dns.address,
                "upstream": self.dns.upstream,
                "namespace": {"user": True, "mount": True, "caveat": dnslog.NAMESPACE_CAVEAT},
            }
            self.ev.emit("component_started", component="resolver", container=self.dns.name, address=self.dns.address)
        self.run.write_manifest(self.m)
        return None

    # ---- stage 2: the target, started but held until the kernel tracer is attached
    def hold_root(self) -> int | None:
        """Stage 2: start the target held in a probe loop, with the proxy and CA environment set, so nothing it does
        goes unrecorded, and note its pid. Returns an exit code on failure, else None."""
        o, run, m = self.o, self.run, self.m
        subprocess.run(["cp", "/bin/true", str(run.p("flags/twprobe"))], check=True)
        px = f"http://127.0.0.1:{m['proxy_port']}"
        ca = str(run.p(CA_CERT))
        env = dict(os.environ, HTTPS_PROXY=px, HTTP_PROXY=px, https_proxy=px, http_proxy=px)
        env.update({k: ca for k in CA_ENV})
        m["proxy_env"] = {
            "set": ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", *CA_ENV],
            "inherited_no_proxy": os.environ.get("NO_PROXY") or os.environ.get("no_proxy"),
        }
        # PDEATHSIG is kept across exec, so it still applies to the user's command after the wrapper execs it.
        # It is delivered when the recorder's thread that spawned the root dies, i.e. on any recorder death.
        guard = ["setpriv", "--pdeathsig", "SIGTERM"] if o.on_recorder_death == "stop" else []
        command = ["bash", "-c", WRAP, "_", str(run.p("flags")), *o.argv]
        if self.dns:  # the target looks names up through our resolver: same process, different /etc/resolv.conf
            command = dnslog.wrap_command(self.dns.resolv_conf, command, os.getuid(), os.getgid())
        self.root = subprocess.Popen([*guard, *command], env=env)
        m["root_pid"] = self.root.pid
        m["root_start_ticks"] = start_ticks(self.root.pid)
        self.ev.emit("root_held", pid=self.root.pid)
        run.write_manifest(m)
        return None

    # ---- stage 3: kernel tracing, then release the target
    def start_tracee(self) -> int | None:
        """Stage 3: start Tracee in its container scoped to the target, attach the collector and file capture, and
        release the target once tracing is live. Returns an exit code on failure, else None."""
        o, run, m, ev, redactor = self.o, self.run, self.m, self.ev, self.redactor
        self.say("starting kernel tracing (takes about 5-10 s)...")
        hp = tracee.bootstrap_host_pid(run.run_id)
        if hp is None:
            return self.abort_start("could not learn the root's host pid (is Docker up and Tracee runnable?)")
        m["root_host_pid"] = hp
        self.info_thread.join(timeout=30)
        m["versions"]["tracee"] = dict(self.tracee_info) or {"image": tracee.IMAGE, "error": "version lookup failed"}
        run.p("flags/p1").touch()
        watch = tracee.file_watch_patterns()
        m["file_watch"] = watch  # the ONLY paths whose opens are recorded: the report must say so
        filecap = self.filecap = FileCapture(redactor, run.p(FILES), skip_prefixes=(str(run.path),))
        collector = self.collector = tracee.Collector(
            run.run_id,
            self.cname,
            tracee.scoped_args(hp, watch),
            run.p(TRACEE),
            run.p(TRACEE_ERR),
            transform=redactor.tracee_line,
            keep=tracee.keep_line,
            tap=filecap.tap,
            max_bytes=o.max_tracee_bytes,
        )
        root = self.root
        if root is None:
            raise RuntimeError("start_tracee needs hold_root to have started the target")
        collector.watch_exit_pid = root.pid
        filecap.start()
        collector.start()
        ev.emit("component_started", component="tracee", container=self.cname, host_pid=hp)
        for _ in range(180):
            if collector.lines and b'"eventName"' in run.p(TRACEE).read_bytes():
                break
            time.sleep(0.1)
        else:
            return self.abort_start("tracee produced no events")
        time.sleep(0.5)  # the probe has been seen: every hook is attached; a short margin for the rest to settle
        run.p("flags/p2").touch()  # release the root: it now execs the real command
        ev.emit("recording_armed")
        run.write_manifest(m)
        self.say(f"recording to {run.path}")
        return None

    # ---- stage 4: watch the target until it exits
    def supervise(self) -> int:
        """Stage 4: watch the target until it exits. Forwards stop signals, checks that the proxy and Tracee are alive,
        and records heartbeats and cap hits. Returns the target's exit status."""
        run, ev, flag, procs = self.run, self.ev, self.flag, self.procs
        collector, _, root = self._components()
        seq, last_hb, last_chk = 0, 0.0, 0.0
        forwarded = False
        self.m["caps_hit"] = self.caps_hit
        while root.poll() is None:
            if flag["stop"] and not forwarded:
                forwarded = True
                ev.emit("signal_received", signal=flag["sig"])
                sig = flag["sig"]
                if sig is not None and (sig == signal.SIGTERM or not sys.stdin.isatty()):
                    root.send_signal(sig)  # on a tty, ^C already reached the root directly
            if procs["mitm"].poll() is not None:
                self.lose("mitm", returncode=procs["mitm"].returncode)
            now = time.monotonic()
            if now - last_chk > 1 or not collector.is_alive():
                last_chk = now
                if not tracee.container_running(self.cname):
                    self.lose("tracee", collector_error=collector.error)
                elif not collector.is_alive():
                    self.lose("tracee-collector", error=collector.error)
                if self.dns and "resolver" not in self.lost and not self.dns.running():
                    # the target is using it: with the resolver gone its lookups fail, so this is not a quiet loss
                    self.lose("resolver", collector_error=self.dns.collector.error)
            self.note_caps(collector)
            if self.kill_deadline and now > self.kill_deadline[0] and root.poll() is None:
                ev.emit("target_killed", why="did not exit after SIGTERM")
                root.kill()
            if now - last_hb >= HEARTBEAT_S:
                last_hb, seq = now, seq + 1
                ev.emit(
                    "heartbeat",
                    seq=seq,
                    tracee_lines=collector.lines,
                    tracee_dropped=collector.dropped,
                    flows_bytes=run.p(FLOWS).stat().st_size if run.p(FLOWS).exists() else 0,
                )
            time.sleep(0.2)
        if flag["stop"] and not forwarded:  # the signal arrived and the target exited before the loop handled it
            ev.emit("signal_received", signal=flag["sig"], handled="after the target exited")
        rc = root.returncode
        ev.emit("root_exited", returncode=rc, signal=(-rc if rc < 0 else None), pid=root.pid)
        return rc

    # ---- stage 5: stop everything and write the final manifest
    def teardown(self, rc: int) -> int:
        """Stage 5: let Tracee flush, stop everything, delete the CA private key and write the final manifest. Returns
        the exit code for the recorder to use."""
        o, run, m, ev, procs, redactor = self.o, self.run, self.m, self.ev, self.procs, self.redactor
        collector, filecap, _ = self._components()
        lost, cname = self.lost, self.cname
        ev.emit("teardown_started")
        if "tracee" not in lost:
            # let Tracee flush its last events: wait for the root's own exit event, then a short grace for the
            # stragglers that die with it; o.drain_s is only the ceiling if that event never arrives
            stop_at = time.monotonic() + o.drain_s
            while time.monotonic() < stop_at:
                seen = collector.exit_seen_at
                if seen is not None and time.monotonic() - seen >= DRAIN_GRACE_S:
                    break
                time.sleep(0.05)
            tracee.stop_and_remove(cname)
        collector.join(timeout=15)
        collector.stop()
        tracee.remove(cname)
        filecap.finish()  # the last look at every file the target wrote, then files.jsonl
        if procs["mitm"].poll() is None:
            procs["mitm"].terminate()
            try:
                procs["mitm"].wait(timeout=5)
            except subprocess.TimeoutExpired:
                procs["mitm"].kill()
        if self.dns:
            self.dns.stop()
            m["dns_log"] = {**self.dns.summary(), **({"lost": True} if "resolver" in lost else {})}
        self.note_caps(collector)
        summaries = last_records(run.p(FLOWS), {"redaction_summary", "cap_summary"})
        removed = run.remove_ca_private_material()
        ev.emit("ca_private_material_removed", files=removed)
        m["file_capture"] = filecap.summary()
        m["caps"] = {
            "proxy": summaries.get("cap_summary"),  # None if the proxy was killed before its shutdown hook ran
            "tracee": {
                "capped": collector.capped,
                "lines_dropped": collector.dropped,
                "bytes_written": collector.written,
                "writes_not_to_sockets_skipped": collector.filtered,
            },
        }
        m.update(
            status="interrupted" if self.flag["stop"] else "finished",
            ended=stamp(),
            root_returncode=rc,
            degraded=bool(lost),
            redactions={
                "recorder": dict(redactor.counts),
                "file_contents": dict(filecap.redactor.counts),
                "tracee_lines_dropped": collector.redaction_failures,
                "proxy": (summaries.get("redaction_summary") or {}).get("counts"),
            },
        )
        run.write_manifest(m)
        ev.emit("run_finished", degraded=bool(lost))
        ev.close()
        degraded = " (DEGRADED: lost " + ", ".join(lost) + ")" if lost else ""
        self.say(f"run {run.run_id} {m['status']}{degraded}; exit code {rc}")
        return 128 - rc if rc < 0 else rc

    def run_all(self) -> int:
        """Run the stages in order. A start failure returns its exit code at once; otherwise this returns the exit code
        from teardown."""
        for stage in (self.start_proxy, self.start_resolver, self.hold_root, self.start_tracee):
            failed = stage()
            if failed is not None:
                return failed
        return self.teardown(self.supervise())


def record(o: Options) -> int:
    """Record a command: check that the machine can, then run the stages. Returns the target's exit code, or the
    recorder's own failure code."""
    say = (lambda *_: None) if o.quiet else (lambda m: print(f"tracewatch: {m}", file=sys.stderr, flush=True))
    problems = preflight()
    if problems:
        for pr in problems:
            print(f"tracewatch: cannot record: {pr}", file=sys.stderr)
        return EX_RECORDER_FAILED
    return _Recording(o, say).run_all()
