from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .log import configure as configure_logging
from .recorder import Options, record
from .sweep import sweep_runs

DEFAULT_RUNS = "out/runs"


def _add_record_arguments(r: argparse.ArgumentParser) -> None:
    """The options of `record`: where runs go, the proxy port, the size caps and what happens on component loss."""
    r.add_argument("--out", default=DEFAULT_RUNS, help=f"runs directory (default {DEFAULT_RUNS})")
    r.add_argument("--port", type=int, help="proxy port (default: a free one)")
    r.add_argument("--upstream-ca", help="extra CA the proxy trusts for upstream servers (testing)")
    r.add_argument("--name", help="run directory name (default: timestamp + random)")
    r.add_argument("--max-flows-mb", type=float, default=256, help="hard cap on flows.jsonl: nothing more is written")
    r.add_argument("--soft-flows-mb", type=float, default=64, help="soft cap on flows.jsonl: bodies stop being stored")
    r.add_argument("--max-tracee-mb", type=float, default=256, help="hard cap on tracee.jsonl")
    r.add_argument("--dns-log", action="store_true", help="also log every DNS lookup the target makes (needs Docker)")
    r.add_argument("--max-dns-mb", type=float, default=64, help="hard cap on dns.jsonl")
    r.add_argument("--body-cap", type=int, default=8192, help="stored characters per body (after redaction)")
    r.add_argument(
        "--on-recorder-death",
        choices=["stop", "continue"],
        default="stop",
        help="if the recorder dies, SIGTERM the target (default) or let it run unrecorded",
    )
    r.add_argument(
        "--on-component-loss",
        choices=["continue", "stop"],
        default="continue",
        help="if the proxy or Tracee dies: keep the target running (default; the gap is marked) or stop it",
    )
    r.add_argument("--kill-grace-s", type=float, default=10.0, help="with --on-component-loss stop: SIGKILL after this")
    r.add_argument("--ws-max-records", type=int, default=10000, help="websocket message records per connection")
    r.add_argument("--ws-budget-kb", type=float, default=256, help="stored websocket message text per connection")
    r.add_argument("--ws-msg-cap", type=int, default=2048, help="stored characters per websocket message")
    r.add_argument("--quiet", action="store_true")
    r.add_argument("argv", nargs=argparse.REMAINDER, help="-- command [args...]")


def _build_parser() -> argparse.ArgumentParser:
    """The command-line parser: a global --verbose and the record, verify, report, diff and sweep commands."""
    p = argparse.ArgumentParser(prog="tracewatch", description="Flight recorder for a launched process.")
    p.add_argument("-v", "--verbose", action="store_true", help="also show debug diagnostics on stderr")
    sub = p.add_subparsers(dest="cmd", required=True)
    _add_record_arguments(
        sub.add_parser("record", help="run a command under the recorder; recording ends when it exits")
    )
    v = sub.add_parser("verify", help="what can be trusted in a run directory (exit 0 complete .. 4 unreadable)")
    v.add_argument("run_dir")
    v.add_argument("--json", action="store_true")
    g = sub.add_parser("report", help="render a run directory as a report (html, md, or the raw json model)")
    g.add_argument("run_dir")
    g.add_argument("--format", choices=["html", "md", "json"], default="html")
    g.add_argument("-o", "--output", help="output file (default: <run_dir>/report.<ext>); '-' for stdout")
    g.add_argument("--open", action="store_true", help="open the result in a browser (html only)")
    df = sub.add_parser("diff", help="what did the process do differently? exit 0 = same behaviour, 1 = changed")
    df.add_argument("before")
    df.add_argument("after")
    df.add_argument("--format", choices=["md", "json", "html"], default="md")
    df.add_argument("-o", "--output", help="output file (default: stdout)")
    s = sub.add_parser("sweep", help="finalize runs whose recorder died, remove leaked containers/proxies")
    s.add_argument("--out", default=DEFAULT_RUNS)
    s.add_argument("--dry-run", action="store_true", help="say what would be swept and changed, without changing it")
    return p


def _print_verdict(res: dict, run_dir: str) -> None:
    """The `verify` result as text: the verdict, then the reasons, gaps and anything that bypassed the proxy."""
    print(f"{res['verdict'].upper()}: {run_dir}")
    for reason in res["reasons"]:
        print(f"  - {reason}")
    for gap in res["gaps"]:
        print(f"  gap: {gap['source']}: {gap['reason']}")
    for u in res.get("unproxied", []):
        where = f"{u['dst']}:{u['port']} x{u['count']} by pid(s) {u['pids']}"
        print(f"  BYPASSED THE PROXY (content not recorded): {where}")
    if res.get("unproxied_local"):
        n = sum(u["count"] for u in res["unproxied_local"])
        print(f"  note: {n} loopback connection(s) did not use the proxy")
    if res.get("target_stopped"):
        print(f"  the recorder stopped the target: {res['target_stopped']['reason']}")
    if res.get("untrusted_after_mono"):
        print("  data after the last heartbeat is untrusted (the recorder was dead)")


def _verify(a: argparse.Namespace) -> int:
    import json

    from .integrity import EXIT_CODES, assess

    res = assess(Path(a.run_dir))
    if a.json:
        print(json.dumps(res, indent=1))
    else:
        _print_verdict(res, a.run_dir)
    return EXIT_CODES[res["verdict"]]


def _sweep(a: argparse.Namespace) -> int:
    report = sweep_runs(Path(a.out), dry_run=a.dry_run)
    print(f"{'would sweep' if a.dry_run else 'swept'} {len(report.swept)} run(s)")
    if report.problems:  # each one was already logged as a warning, with its run
        print(
            f"tracewatch: {len(report.problems)} problem(s) during the sweep (see the warnings above)",
            file=sys.stderr,
        )
    return 1 if report.problems else 0


def _record(a: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    cmd = a.argv[1:] if a.argv and a.argv[0] == "--" else a.argv
    if not cmd:
        parser.error("record needs a command after --")
    return record(
        Options(
            argv=cmd,
            runs_root=Path(a.out),
            port=a.port,
            upstream_ca=a.upstream_ca,
            name=a.name,
            quiet=a.quiet,
            max_flows_bytes=int(a.max_flows_mb * 1048576),
            soft_flows_bytes=int(a.soft_flows_mb * 1048576),
            max_tracee_bytes=int(a.max_tracee_mb * 1048576),
            dns_log=a.dns_log,
            max_dns_bytes=int(a.max_dns_mb * 1048576),
            body_cap=a.body_cap,
            on_recorder_death=a.on_recorder_death,
            on_component_loss=a.on_component_loss,
            kill_grace_s=a.kill_grace_s,
            ws_max_records=a.ws_max_records,
            ws_budget_chars=int(a.ws_budget_kb * 1024),
            ws_msg_cap=a.ws_msg_cap,
        )
    )


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return the exit status. 0 is success. `verify` returns its verdict code (0 complete up
    to 4 unreadable), `diff` returns 1 when behavior changed, `sweep` returns 1 if any cleanup failed, and a path
    that is not a run directory gives 2."""
    parser = _build_parser()
    a = parser.parse_args(argv)
    configure_logging(a.verbose)
    if a.cmd == "report":
        return _report(a)
    if a.cmd == "diff":
        return _diff(a)
    if a.cmd == "verify":
        return _verify(a)
    if a.cmd == "sweep":
        return _sweep(a)
    return _record(a, parser)


def _diff(a: argparse.Namespace) -> int:
    import json

    from .diff import compare, render_md
    from .model import build

    models = []
    for d in (a.before, a.after):
        if not (Path(d) / "manifest.json").exists():
            print(f"tracewatch: {d} is not a run directory (no manifest.json)", file=sys.stderr)
            return 2
        models.append(build(Path(d)))
    res = compare(*models)
    if a.format == "json":
        body = json.dumps(res, indent=1)
    elif a.format == "html":
        from .diff_html import render as render_html

        body = render_html(res)
    else:
        body = render_md(res)
    if a.output:
        Path(a.output).write_text(body)
        Path(a.output).chmod(0o600)
    else:
        sys.stdout.write(body)
    return 1 if res["changed"] else 0


def _report(a: argparse.Namespace) -> int:
    import json

    from .model import build

    run_dir = Path(a.run_dir)
    if not (run_dir / "manifest.json").exists():
        print(f"tracewatch: {run_dir} is not a run directory (no manifest.json)", file=sys.stderr)
        return 2
    model = build(run_dir)
    if a.format == "json":
        body = json.dumps(model, indent=1)
    elif a.format == "md":
        from .report_md import render

        body = render(model)
    else:
        from .report_html import render as render_html

        body = render_html(model)
    if a.output == "-":
        sys.stdout.write(body)
        return 0
    out = Path(a.output) if a.output else run_dir / f"report.{a.format}"
    out.write_text(body)
    out.chmod(0o600)  # a report embeds the (redacted) traffic: as private as the run it came from
    print(f"tracewatch: wrote {out} ({len(body) // 1024} KB)")
    if a.open and a.format == "html":
        import webbrowser

        webbrowser.open(out.resolve().as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())
