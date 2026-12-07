#!/usr/bin/env bash
# Fast Rebind (TASK-1.4b) end-to-end check: runs the crust binary inside a
# private network namespace (unshare -rn, no root needed; the host's
# interfaces, routes and DNS are never touched), opens relays through its
# mixed port, then simulates Wi-Fi -> LTE, DHCP renumbering, an AP flap and
# the manual POST /network/changed hook. Passes when every stranded relay is
# closed within 1 s and a new relay works right away, and when unrelated
# interface churn leaves relays alone.
#
# Usage: tests/test_fast_rebind_netns.sh [path/to/crust]
set -euo pipefail
BIN=$(realpath "${1:-${CARGO_TARGET_DIR:-target}/debug/crust}")
if [ "${FAST_REBIND_IN_NETNS:-}" != 1 ]; then
    exec env FAST_REBIND_IN_NETNS=1 unshare -rn bash "$(realpath "$0")" "$BIN"
fi
WORK=$(mktemp -d)
trap 'kill "${PID:-0}" 2>/dev/null || true; rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home"
cat > "$WORK/home/config.yaml" <<'YAML'
mixed-port: 17890
allow-lan: false
mode: rule
log-level: info
ipv6: false
external-controller: 127.0.0.1:19090
dns:
  enable: false
proxies: []
rules:
  - MATCH,DIRECT
YAML
cat > "$WORK/client.py" <<'PY'
import socket, sys, time, threading, json, urllib.request, subprocess
def echo_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 9000)); s.listen(16)
    while True:
        c, _ = s.accept()
        def h(c):
            while True:
                d = c.recv(4096)
                if not d: break
                c.sendall(d)
            c.close()
        threading.Thread(target=h, args=(c,), daemon=True).start()
threading.Thread(target=echo_server, daemon=True).start()
time.sleep(0.2)
def via_proxy():
    c = socket.create_connection(("127.0.0.1", 17890), timeout=5)
    c.sendall(b"CONNECT 127.0.0.1:9000 HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n")
    r = b""
    while b"\r\n\r\n" not in r: r += c.recv(1024)
    assert b" 200" in r.split(b"\r\n")[0], r
    c.sendall(b"ping"); assert c.recv(16) == b"ping"
    return c
def wait_closed(c, limit=5.0):
    c.settimeout(limit); t = time.monotonic()
    try:
        d = c.recv(16)
    except (ConnectionResetError, socket.timeout) as e:
        if isinstance(e, socket.timeout): return None
    return time.monotonic() - t
def ip(cmd): subprocess.run(["ip"] + cmd.split(), check=True)
def step(name, trigger):
    c = via_proxy()
    t0 = time.monotonic(); trigger()
    closed = wait_closed(c)
    total = time.monotonic() - t0
    t1 = time.monotonic(); c2 = via_proxy(); reconnect = time.monotonic() - t1; c2.close()
    print(f"{name}: stranded relay closed after {total*1000:.0f} ms (None=hung: {closed is None}); new relay ok in {reconnect*1000:.0f} ms", flush=True)
    return closed is not None and total < 1.0
ok = True
# control: unrelated interface churn must not cut relays
c = via_proxy(); ip("link add veth9 type dummy"); ip("link set veth9 up"); ip("addr add 172.30.0.1/16 dev veth9")
c.settimeout(0.6)
try:
    c.recv(16); print("control: relay cut by unrelated churn (BAD)"); ok = False
except socket.timeout:
    c.sendall(b"ping"); c.settimeout(2); assert c.recv(16) == b"ping"; print("control: unrelated churn left relay alive (good)")
c.close()
ok &= step("wifi->lte (default route moves)", lambda: ip("route replace default via 10.2.0.1 dev d1"))
ok &= step("dhcp renumber", lambda: ip("addr add 10.2.0.3/24 dev d1"))
ok &= step("ap flap", lambda: (ip("link set d1 down"), ip("link set d1 up"), ip("route add default via 10.2.0.1 dev d1")))
ok &= step("manual POST /network/changed", lambda: urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:19090/network/changed", method="POST")).read())
print("RESULT", "PASS" if ok else "FAIL")
PY
ip link set lo up
ip link add d0 type dummy; ip link set d0 up; ip addr add 10.1.0.2/24 dev d0
ip route add default via 10.1.0.1 dev d0
ip link add d1 type dummy; ip link set d1 up; ip addr add 10.2.0.2/24 dev d1
"$BIN" -d "$WORK/home" > "$WORK/crust.log" 2>&1 &
PID=$!
for _ in $(seq 100); do (echo > /dev/tcp/127.0.0.1/17890) 2>/dev/null && break; sleep 0.1; done
status=0
python3 -I "$WORK/client.py" | tee "$WORK/result.txt" || status=1
grep -q "RESULT PASS" "$WORK/result.txt" || status=1
[ "$status" = 0 ] || tail -40 "$WORK/crust.log"
exit "$status"
