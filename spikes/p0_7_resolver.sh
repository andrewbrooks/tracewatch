#!/bin/bash
# Phase 0 spike 7: can the traced process tree be pointed at a local logging resolver, and can each query be
# attributed to the pid that sent it?
#  how     : the target runs in a user + mount namespace (uid unchanged, no pid or net namespace) with a bind mount of our
#            resolv.conf over /etc/resolv.conf, and every capability dropped again once the mount is made
#  resolver: a Python forwarder (p0_7_resolver.py) on 127.0.0.77:53, run in a host-network container because binding
#            port 53 is privileged here (net.ipv4.ip_unprivileged_port_start=1024); it maps each query's source port to a
#            pid through /proc before answering
#  checks  : names, types, results and pids are logged correctly; concurrent clients are told apart; a hardcoded resolver
#            bypasses all of it (the documented gap); the namespace changes nothing else the recorder relies on
# shellcheck disable=SC2016  # single quotes are deliberate: the inner sh, not this script, expands $$, $0 and "$@"
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT=$HERE/out/p0_7; rm -rf "$OUT"; mkdir -p "$OUT"
ADDR=127.0.0.77
UP=$(awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf)
FAILS=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; FAILS=$((FAILS + 1)); }
cleanup() { docker rm -f tw-spike-dns >/dev/null 2>&1; }
trap cleanup EXIT; cleanup

printf 'nameserver %s\noptions timeout:2 attempts:1\n' "$ADDR" > "$OUT/resolv.conf"
# the target's view: only /etc/resolv.conf differs. Capabilities are dropped after the mount, before the command runs.
inns() {
  unshare --user --map-user="$(id -u)" --map-group="$(id -g)" --keep-caps --mount \
    sh -c 'mount --bind "$0" /etc/resolv.conf && exec setpriv --inh-caps=-all --ambient-caps=-all --bounding-set=-all "$@"' \
    "$OUT/resolv.conf" "$@"
}
lookup() { python3 -c "import socket,sys; [socket.getaddrinfo(n, 80) for n in sys.argv[1:]]" "$@" 2>/dev/null; }

# ---- 1. why a container: an unprivileged process cannot bind port 53
N="an unprivileged process cannot bind $ADDR:53 (so the resolver needs help)"
if python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).bind(('$ADDR', 53))" 2>/dev/null; then fail "$N"; else pass "$N"; fi

docker run -d --rm --name tw-spike-dns --net=host --pid=host --cap-drop=ALL --cap-add=NET_BIND_SERVICE --cap-add=SYS_PTRACE --cap-add=DAC_OVERRIDE \
  --read-only -v "$HERE/spikes/p0_7_resolver.py:/r.py:ro" -v "$OUT:/out" python:3.12-alpine \
  python /r.py "$ADDR" "$UP" /out/dns.jsonl >/dev/null
for _ in $(seq 50); do docker logs tw-spike-dns 2>&1 | grep -q ready && break; sleep 0.2; done
if docker logs tw-spike-dns 2>&1 | grep -q ready; then pass "the resolver starts in a host-network container with only NET_BIND_SERVICE, SYS_PTRACE and DAC_OVERRIDE"; else fail "the resolver starts in a host-network container with only NET_BIND_SERVICE, SYS_PTRACE and DAC_OVERRIDE"; fi

# ---- 2. the namespace: resolv.conf changes, nothing else
if [ "$(inns cat /etc/resolv.conf | head -1)" = "nameserver $ADDR" ]; then pass "inside, /etc/resolv.conf names the local resolver"; else fail "inside, /etc/resolv.conf names the local resolver"; fi
if [ "$(head -1 /etc/resolv.conf)" != "nameserver $ADDR" ]; then pass "outside, /etc/resolv.conf is untouched"; else fail "outside, /etc/resolv.conf is untouched"; fi
if [ "$(inns id -u)" = "$(id -u)" ]; then pass "the uid is unchanged"; else fail "the uid is unchanged"; fi
# the pid seen inside is the host's pid (no pid namespace): the host's /proc knows it and shows no second, inner pid
inns sh -c 'echo $$ > "$0"; exec sleep 3' "$OUT/selfpid" &
sleep 0.7; P=$(cat "$OUT/selfpid")
N="pids are the host's pids (no pid namespace)"
if grep -qE "^NSpid:[[:space:]]+$P$" "/proc/$P/status"; then pass "$N"; else fail "$N"; fi
wait
if [ "$(inns grep CapEff /proc/self/status | awk '{print $2}')" = 0000000000000000 ]; then pass "no capabilities are left for the target"; else fail "no capabilities are left for the target"; fi
N="the target cannot mount anything itself"
if inns mount --bind /dev/null /etc/hostname 2>/dev/null; then fail "$N"; else pass "$N"; fi
if inns sh -c 'getent ahosts localhost' >/dev/null; then pass "name lookups from inside work at all"; else fail "name lookups from inside work at all"; fi

# ---- 3. attribution
inns sh -c 'echo $$ > "$0"; exec getent ahosts example.com' "$OUT/pid_getent" >/dev/null 2>&1
inns sh -c 'echo $$ > "$0"; exec python3 -c "import socket; socket.getaddrinfo(\"tw-nx-spike.invalid\", 80)"' "$OUT/pid_nx" >/dev/null 2>&1
inns sh -c 'echo $$ > "$0"; exec curl --noproxy "*" -s -o /dev/null -m 10 http://example.org/' "$OUT/pid_curl" >/dev/null 2>&1
for n in a b c; do
  inns sh -c 'echo $$ > "$0"; exec python3 -c "import socket,sys; socket.getaddrinfo(sys.argv[1], 80)" "$1"' \
    "$OUT/pid_$n" "tw-conc-$n.example.net" >/dev/null 2>&1 &
done
wait
sleep 0.5

cat > "$OUT/verify.py" <<'PY'
import json, sys
out = sys.argv[1]
recs = [json.loads(line) for line in open(f"{out}/dns.jsonl")]
def pid(n): return int(open(f"{out}/pid_{n}").read())
def mine(name): return [r for r in recs if r["name"] == name]
ok = True
def check(name, cond, extra=""):
    global ok
    ok &= bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))
g = mine("example.com")
check("getent: the name is logged, lowercase, with its record types", {r["qtype"] for r in g} >= {"A"}, str(g))
check("getent: every query carries the pid of the getent process", g and all(r["pid"] == pid("getent") for r in g), str(g))
check("getent: answers are recorded (an address, result ok)", any(r["result"] == "ok" and r["answers"] for r in g), str(g))
nx = mine("tw-nx-spike.invalid")
check("python: NXDOMAIN is logged with an empty answer list", nx and all(r["result"] == "nxdomain" and not r["answers"] for r in nx), str(nx))
check("python: the NXDOMAIN lookup carries the pid", nx and all(r["pid"] == pid("nx") for r in nx), str(nx))
cu = mine("example.org")
check("curl: its lookup is logged with its pid", cu and all(r["pid"] == pid("curl") for r in cu), str(cu))
for n in "abc":
    rs = mine(f"tw-conc-{n}.example.net")
    check(f"concurrent client {n}: {len(rs)} queries, all attributed to its own pid", rs and all(r["pid"] == pid(n) for r in rs), str(rs[:2]))
check("no query was left unattributed", all(r["pid"] is not None for r in recs), str([r for r in recs if r["pid"] is None][:3]))
lat = sorted(r["attr_ms"] for r in recs)
print(f"INFO attribution took {lat[len(lat)//2]} ms median, {lat[-1]} ms worst, over {len(lat)} queries")
open(f"{out}/ok", "w").write("1" if ok else "0")
PY
if python3 -I "$OUT/verify.py" "$OUT"; [ "$(cat "$OUT/ok" 2>/dev/null)" = 1 ]; then pass "the log matches what each client did"; else fail "the log matches what each client did"; fi

# ---- 4. the documented gap: a program with its own resolver never reaches ours
BEFORE=$(wc -l < "$OUT/dns.jsonl")
inns python3 - "$UP" <<'PY' >/dev/null 2>&1
import socket, struct, sys
q = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x0ctw-hardcoded\x07example\x03net\x00" + struct.pack("!HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(q, (sys.argv[1], 53))
try: s.recvfrom(512)
except OSError: pass
PY
sleep 0.3
if ! grep -q tw-hardcoded "$OUT/dns.jsonl"; then pass "a hardcoded resolver bypasses ours: its query is not logged"; else fail "a hardcoded resolver bypasses ours: its query is not logged"; fi
if [ "$(wc -l < "$OUT/dns.jsonl")" = "$BEFORE" ]; then pass "and nothing else was logged meanwhile"; else fail "and nothing else was logged meanwhile"; fi

# ---- 5. a client that closes its socket right after sending (no wait for the answer)
python3 -c "
import socket, struct
q = struct.pack('!HHHHHH', 9, 0x0100, 1, 0, 0, 0) + b'\x0etw-fire-forget\x07example\x03net\x00' + struct.pack('!HH', 1, 1)
for _ in range(20):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(q, ('$ADDR', 53)); s.close()
"
sleep 1
N=$(grep -c tw-fire-forget "$OUT/dns.jsonl"); U=$(grep tw-fire-forget "$OUT/dns.jsonl" | grep -c '"pid": null')
echo "INFO fire-and-forget: $N of 20 queries logged, $U of them without a pid (the socket was gone before the lookup)"

echo
[ "$FAILS" = 0 ] && echo "spike 7: all checks passed" || echo "spike 7: $FAILS check(s) FAILED"
[ "$FAILS" = 0 ]
