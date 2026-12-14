"""What the model makes of dns.jsonl: lookup events, attribution, the "followed by a connection" flag, folding of the
kernel's contacts with the run's own resolver, and the DNS-log status block. Synthetic run directories."""

import json

from test_model import OFF, T0, S, make_run, proxy_data, sockev, tcpev, tree_events

from tracewatch.model import build

ADDR = "127.77.1.2"
DNS_LOG = {"status": "active", "address": ADDR, "upstream": "10.0.0.1"}


def rec(at, pid, name, answers, result="ok", qtype="A", proto="udp"):
    """A resolver record. `at` is seconds after T0 on the kernel's clock; tracee_clock = monotonic + OFF."""
    return {
        "t_wall_ns": 1,
        "t_mono_ns": T0 + int(at * S) - OFF,
        "proto": proto,
        "pid": pid,
        "src_port": 40000,
        "name": name,
        "qtype": qtype,
        "result": result,
        "answers": answers,
    }


def run_with(tmp_path, records, extra_tracee=(), manifest_dns=DNS_LOG, flows=()):
    tmp_path.mkdir(parents=True, exist_ok=True)
    d = make_run(tmp_path, tree_events() + list(extra_tracee), flows=flows, manifest={"dns_log": manifest_dns})
    if records is not None:
        (d / "dns.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
    return build(d)


def lookups(m):
    return {(x["name"], x["qtype"]): x for x in m["dns"]["lookups"]}


# ---------------------------------------------------------------------------------------------------- events
def test_a_lookup_becomes_a_dns_event_on_the_process_that_asked(tmp_path):
    m = run_with(tmp_path, [rec(2.5, 102, "api.example.com", ["93.184.216.34"])])
    e = next(e for e in m["events"] if e["sub"] == "lookup")
    curl = next(p for p in m["processes"] if p["pid"] == 102)
    assert (e["kind"], e["proc"]) == ("dns", curl["id"])
    assert e["title"] == "lookup api.example.com A → 93.184.216.34"
    assert e["t"] == int(2.5 * S)  # on the kernel's clock, relative to T0, like every other event
    assert e["detail"]["answers"] == ["93.184.216.34"] and e["detail"]["pid"] == 102


def test_titles_say_what_came_back(tmp_path):
    m = run_with(
        tmp_path,
        [
            rec(2, 102, "gone.example", [], "nxdomain"),
            rec(2.1, 102, "slow.example", [], "timeout"),
            rec(2.2, 102, "v6only.example", [], "ok"),
        ],
    )
    titles = {e["detail"]["name"]: e["title"] for e in m["events"] if e["sub"] == "lookup"}
    assert titles["gone.example"].endswith("→ NXDOMAIN")
    assert titles["slow.example"].endswith("→ timeout")
    assert titles["v6only.example"].endswith("→ no records")


def test_a_query_the_resolver_could_not_attribute_has_no_process_but_keeps_its_data(tmp_path):
    m = run_with(tmp_path, [rec(2, None, "who.example", ["1.2.3.4"])])
    x = lookups(m)[("who.example", "A")]
    assert x["proc"] is None and x["pid"] is None  # the unattributed lane: no guess


def test_a_pid_outside_the_recorded_tree_is_not_guessed_either(tmp_path):
    m = run_with(tmp_path, [rec(2, 99999, "stray.example", ["1.2.3.4"])])
    x = lookups(m)[("stray.example", "A")]
    assert x["proc"] is None and x["pid"] == 99999  # the pid is kept so the report can say what it was


def test_non_records_in_the_log_are_ignored(tmp_path):
    d = make_run(tmp_path, tree_events(), manifest={"dns_log": DNS_LOG})
    good = json.dumps(rec(2, 102, "ok.example", ["1.2.3.4"]))
    (d / "dns.jsonl").write_text(good + "\n" + json.dumps({"kind": "dns_text", "text": "oops"}) + "\n")
    assert [x["name"] for x in build(d)["dns"]["lookups"]] == ["ok.example"]


def test_a_malformed_query_is_shown_as_such(tmp_path):
    m = run_with(tmp_path, [rec(2, 102, None, [], "malformed", qtype=None)])
    assert [e["title"] for e in m["events"] if e["sub"] == "lookup"] == ["malformed DNS query"]


# ---------------------------------------------------------------------------------------------------- followed
def test_a_lookup_followed_by_a_connect_to_an_answer_is_marked_followed(tmp_path):
    m = run_with(
        tmp_path,
        [rec(2.5, 102, "api.example.com", ["93.184.216.34"])],
        [tcpev(3, 102, 2, T0 + 2.6 * S, "93.184.216.34", 443)],
    )
    assert lookups(m)[("api.example.com", "A")]["followed"] is True


def test_a_lookup_nobody_connected_to_is_marked_not_followed(tmp_path):
    m = run_with(
        tmp_path,
        [rec(2.5, 102, "idle.example", ["93.184.216.34"])],
        [tcpev(3, 102, 2, T0 + 2.6 * S, "198.51.100.7", 443)],
    )
    assert lookups(m)[("idle.example", "A")]["followed"] is False


def test_the_order_of_a_lookup_and_its_connection_does_not_matter(tmp_path):
    # two clocks that disagree by about a second must not turn a connection into a non-connection
    m = run_with(
        tmp_path,
        [rec(2.5, 102, "api.example.com", ["93.184.216.34"])],
        [tcpev(3, 102, 2, T0 + 1.9 * S, "93.184.216.34", 443)],
    )
    assert lookups(m)[("api.example.com", "A")]["followed"] is True


def test_a_name_counts_as_connected_whichever_record_type_the_program_used(tmp_path):
    # a program asks for A and AAAA together and connects over one of them: the name was used, for both lookups
    m = run_with(
        tmp_path,
        [
            rec(2.5, 102, "dual.example", ["93.184.216.34"]),
            rec(2.5, 102, "dual.example", ["2606:2800::1"], qtype="AAAA"),
        ],
        [tcpev(3, 102, 2, T0 + 2.6 * S, "93.184.216.34", 443)],
    )
    assert lookups(m)[("dual.example", "A")]["followed"] is True
    assert lookups(m)[("dual.example", "AAAA")]["followed"] is True


def test_the_same_address_under_another_name_does_not_make_this_name_connected(tmp_path):
    m = run_with(
        tmp_path,
        [rec(2.5, 102, "used.example", ["93.184.216.34"]), rec(2.5, 102, "unused.example", ["198.51.100.7"])],
        [tcpev(3, 102, 2, T0 + 2.6 * S, "93.184.216.34", 443)],
    )
    assert lookups(m)[("used.example", "A")]["followed"] is True
    assert lookups(m)[("unused.example", "A")]["followed"] is False


def test_lookups_with_no_address_are_not_applicable(tmp_path):
    m = run_with(
        tmp_path, [rec(2, 102, "gone.example", [], "nxdomain"), rec(2.1, 102, "cname.example", ["edge.example.net"])]
    )
    assert all(x["followed"] is None for x in m["dns"]["lookups"])  # nothing to connect to: neither yes nor no


def test_a_lookup_is_followed_by_a_proxied_request_for_the_same_name(tmp_path):
    # a proxied client sends the NAME to the proxy, so the address is never connected to by the target itself
    kernel, flows = proxy_data()
    same = run_with(tmp_path / "same", [rec(2, 102, "example.com", ["93.184.216.34"])], kernel, flows=flows)
    other = run_with(tmp_path / "other", [rec(2, 102, "other.example", ["93.184.216.34"])], kernel, flows=flows)
    assert lookups(same)[("example.com", "A")]["followed"] is True
    assert (
        lookups(other)[("other.example", "A")]["followed"] is False
    )  # same address, but nobody asked the proxy for it


def test_a_udp_probe_is_not_a_connection(tmp_path):
    probe = [
        sockev(3, 102, 2, T0 + 2.4 * S, 2, {"sa_family": "AF_INET", "sin_addr": ADDR, "sin_port": "53"}),
        sockev(3, 102, 2, T0 + 2.5 * S, 2, {"sa_family": "AF_INET", "sin_addr": "93.184.216.34", "sin_port": "80"}),
    ]
    m = run_with(tmp_path, [rec(2.4, 102, "probed.example", ["93.184.216.34"])], probe)
    assert lookups(m)[("probed.example", "A")]["followed"] is False  # getaddrinfo's own address sorting, not traffic


# ---------------------------------------------------------------------------------------------------- the section
def test_contacts_with_our_own_resolver_are_folded_into_the_lookups(tmp_path):
    contact = sockev(3, 102, 2, T0 + 2.4 * S, 2, {"sa_family": "AF_INET", "sin_addr": ADDR, "sin_port": "53"})
    other = sockev(4, 102, 2, T0 + 2.6 * S, 2, {"sa_family": "AF_INET", "sin_addr": "8.8.8.8", "sin_port": "53"})
    m = run_with(tmp_path, [rec(2.45, 102, "a.example", ["1.2.3.4"])], [contact, other])
    contacts = [c["resolver"] for c in m["dns"]["resolver_contacts"]]
    assert contacts == ["8.8.8.8:53"]  # a program using a resolver of its own is what is left
    assert m["dns"]["log"]["folded_contacts"] == 1


def test_without_a_dns_log_contacts_are_kept_as_before(tmp_path):
    contact = sockev(3, 102, 2, T0 + 2.4 * S, 2, {"sa_family": "AF_INET", "sin_addr": ADDR, "sin_port": "53"})
    m = run_with(tmp_path, None, [contact], manifest_dns={"status": "off"})
    assert [c["resolver"] for c in m["dns"]["resolver_contacts"]] == [f"{ADDR}:53"]
    assert m["dns"]["lookups"] == [] and m["dns"]["log"] == {"status": "off", "folded_contacts": 0}


def test_the_log_status_carries_why_it_was_unavailable(tmp_path):
    m = run_with(tmp_path, None, manifest_dns={"status": "unavailable", "why": "cannot make a namespace"})
    assert m["dns"]["log"]["status"] == "unavailable" and m["dns"]["log"]["why"] == "cannot make a namespace"


def test_answers_name_the_destinations_that_were_connected_to(tmp_path):
    m = run_with(
        tmp_path,
        [rec(2.5, 102, "api.example.com", ["93.184.216.34"])],
        [tcpev(3, 102, 2, T0 + 2.6 * S, "93.184.216.34", 443)],
    )
    assert m["dns"]["ip_names"]["93.184.216.34"] == "api.example.com"
    direct = [d for d in m["destinations"] if d["via"] == "direct"]
    assert direct and direct[0]["name"] == "api.example.com"


def test_lookup_names_count_as_dns_names(tmp_path):
    m = run_with(tmp_path, [rec(2, 102, "a.example", ["1.2.3.4"]), rec(2.1, 102, "a.example", [], qtype="AAAA")])
    assert m["stats"]["dns_names"] == 1


def test_the_note_about_dns_names_matches_whether_there_was_a_log(tmp_path):
    with_log = run_with(tmp_path / "on", [rec(2, 102, "a.example", ["1.2.3.4"])])["notes"]
    without = run_with(tmp_path / "off", None, manifest_dns={"status": "off"})["notes"]
    assert any("run's own resolver" in n for n in with_log) and not any("not visible" in n for n in with_log)
    assert any("not visible" in n for n in without)


def test_a_run_with_no_dns_log_file_builds_as_before(tmp_path):
    m = build(make_run(tmp_path, tree_events()))
    assert m["dns"]["lookups"] == [] and m["dns"]["log"]["status"] == "off"
