"""The two findings that need the DNS log, and the link between findings about the same connection."""

from test_model import T0, S, tcpev
from test_model_dns_log import DNS_LOG, rec, run_with

ADDRESS = "93.184.216.34"


def rules(m, rule):
    return [f for f in m["findings"] if f["rule"] == rule]


def test_a_lookup_nothing_connected_to_is_reported_once_per_name(tmp_path):
    m = run_with(
        tmp_path,
        [rec(2, 102, "idle.example", [ADDRESS]), rec(2.1, 102, "idle.example", [ADDRESS], qtype="AAAA")],
    )
    (f,) = rules(m, "dns-lookup-no-connection")
    assert f["severity"] == "info" and "idle.example" in f["title"] and len(f["events"]) == 2


def test_a_lookup_followed_by_a_connection_is_not_reported(tmp_path):
    m = run_with(tmp_path, [rec(2, 102, "a.example", [ADDRESS])], [tcpev(3, 102, 2, T0 + 2.6 * S, ADDRESS, 443)])
    assert not rules(m, "dns-lookup-no-connection")


def test_a_failed_lookup_is_not_a_lookup_without_a_connection(tmp_path):
    m = run_with(tmp_path, [rec(2, 102, "gone.example", [], "nxdomain")])
    assert not rules(m, "dns-lookup-no-connection")


def test_a_connection_to_an_address_no_lookup_returned_is_reported(tmp_path):
    m = run_with(tmp_path, [rec(2, 102, "a.example", [ADDRESS])], [tcpev(3, 102, 2, T0 + 2.6 * S, "203.0.113.9", 4444)])
    (f,) = rules(m, "connection-skipped-resolver")
    assert "203.0.113.9:4444" in f["title"] and f["events"]


def test_a_connection_to_a_looked_up_address_is_not_reported(tmp_path):
    m = run_with(tmp_path, [rec(2, 102, "a.example", [ADDRESS])], [tcpev(3, 102, 2, T0 + 2.6 * S, ADDRESS, 443)])
    assert not rules(m, "connection-skipped-resolver")


def test_an_ipv4_mapped_answer_matches_the_ipv4_connection(tmp_path):
    m = run_with(
        tmp_path,
        [rec(2, 102, "a.example", ["::ffff:93.184.216.34"], qtype="AAAA")],
        [tcpev(3, 102, 2, T0 + 2.6 * S, ADDRESS, 443)],
    )
    assert not rules(m, "connection-skipped-resolver")


def test_neither_rule_runs_without_an_active_log(tmp_path):
    m = run_with(tmp_path, None, [tcpev(3, 102, 2, T0 + 2.6 * S, "203.0.113.9", 4444)], manifest_dns={"status": "off"})
    assert not rules(m, "connection-skipped-resolver") and not rules(m, "dns-lookup-no-connection")


def test_a_log_that_lost_lookups_does_not_claim_connections_skipped_it(tmp_path):
    m = run_with(
        tmp_path,
        [rec(2, 102, "a.example", [ADDRESS])],
        [tcpev(3, 102, 2, T0 + 2.6 * S, "203.0.113.9", 4444)],
        manifest_dns={**DNS_LOG, "lost": True},
    )
    assert not rules(m, "connection-skipped-resolver")


def test_findings_about_one_connection_point_at_each_other(tmp_path):
    m = run_with(
        tmp_path,
        [rec(2, 102, "a.example", [ADDRESS])],
        [tcpev(3, 102, 2, T0 + 2.6 * S, "203.0.113.9", 4444)],
        flows=[],
    )
    for f in m["findings"]:
        assert "related" in f and "connection" not in f
