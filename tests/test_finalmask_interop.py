#!/usr/bin/env python3
"""E2E interop tests for unified TCP and UDP `finalmask` (crust client <-> xrust server).

Exercises every ported TCP mask (VLESS+TLS) and UDP mask (Hysteria2) end-to-end
over loopback using local TCP/UDP echo servers and self-signed TLS certificates.

Usage:
    XRUST_BIN=/path/to/xrust CRUST_BIN=/path/to/crust \\
        python3 tests/test_finalmask_interop.py
"""

import json
import os
import pathlib
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

XRUST_BIN = os.environ.get(
    "XRUST_BIN",
    "/mnt/linux/cargo-target/xrust/debug/xrust",
)
CRUST_BIN = os.environ.get(
    "CRUST_BIN",
    "/mnt/linux/cargo-target/crust/debug/crust",
)

SERVER_NAME = "example.test"
USER_UUID = str(uuid.UUID(int=0x1234567890ABCDEF1234567890ABCDEF))
HY2_PASSWORD = "finalmask-hy2-password-2026"
TEST_TIMEOUT = 15.0

XMC_PROFILE = {
    "username": "Steve",
    "uuid": "550e8400-e29b-41d4-a716-446655440000",
    "texturesValue": "dg==",
    "texturesSignature": "cw==",
}


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def tail_file(path: pathlib.Path, limit: int = 2500) -> str:
    try:
        return path.read_text(errors="replace")[-limit:]
    except OSError:
        return "<no log>"


def wait_tcp_port(port: int, proc: subprocess.Popen, log: pathlib.Path, timeout: float = 10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"process exited early ({proc.returncode}) before tcp:{port}\n"
                f"--- log ---\n{tail_file(log)}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"timeout waiting for tcp:{port}\n--- log ---\n{tail_file(log)}")


def wait_process_alive(proc: subprocess.Popen, log: pathlib.Path, settle: float = 0.4):
    deadline = time.monotonic() + settle
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"process exited early ({proc.returncode})\n--- log ---\n{tail_file(log)}"
            )
        time.sleep(0.05)


class _ThreadingTCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class _TcpEchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10.0)
        try:
            while True:
                data = self.request.recv(65536)
                if not data:
                    break
                self.request.sendall(data)
        except OSError:
            pass


class _UdpEchoServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.sock.sendto(data, addr)
            except OSError:
                pass

    def close(self):
        self._stop.set()
        self.sock.close()


class ProcGroup:
    def __init__(self, workdir: pathlib.Path):
        self.workdir = workdir
        self.procs = []

    def spawn(self, name: str, cmd: list[str]) -> tuple[subprocess.Popen, pathlib.Path]:
        log_path = self.workdir / f"{name}.log"
        log_file = open(log_path, "wb")
        proc = subprocess.Popen(
            cmd,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            cwd=str(self.workdir),
        )
        self.procs.append((proc, log_file))
        return proc, log_path

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for proc, _ in self.procs:
            if proc.poll() is None:
                proc.terminate()
        deadline = time.monotonic() + 3.0
        for proc, log_file in self.procs:
            rem = max(0.05, deadline - time.monotonic())
            try:
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            log_file.close()


def generate_self_signed_cert(workdir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    cert = workdir / "server.crt"
    key = workdir / "server.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-nodes",
            "-subj",
            f"/CN={SERVER_NAME}",
            "-addext",
            f"subjectAltName=DNS:{SERVER_NAME},IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def socks5_tcp_echo(socks_port: int, dst_port: int, payload: bytes):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=TEST_TIMEOUT) as s:
        s.settimeout(TEST_TIMEOUT)
        s.sendall(b"\x05\x01\x00")
        resp = s.recv(2)
        if resp != b"\x05\x00":
            raise RuntimeError(f"SOCKS5 greeting failed: {resp!r}")
        req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dst_port)
        s.sendall(req)
        hdr = s.recv(10)
        if len(hdr) < 2 or hdr[1] != 0:
            raise RuntimeError(f"SOCKS5 CONNECT failed: {hdr!r}")
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(len(payload) - len(got))
            if not chunk:
                raise RuntimeError(f"TCP echo EOF after {len(got)}/{len(payload)} bytes")
            got += chunk
        if got != payload:
            raise RuntimeError(f"TCP echo mismatch: got {got!r}, expected {payload!r}")


def socks5_udp_echo(socks_port: int, dst_port: int, payload: bytes):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=TEST_TIMEOUT) as ctrl:
        ctrl.settimeout(TEST_TIMEOUT)
        ctrl.sendall(b"\x05\x01\x00")
        if ctrl.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 UDP greeting failed")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = ctrl.recv(10)
        if len(reply) < 10 or reply[1] != 0:
            raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {reply!r}")
        relay_port = struct.unpack("!H", reply[8:10])[0]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(TEST_TIMEOUT)
            pkt = (
                b"\x00\x00\x00\x01"
                + socket.inet_aton("127.0.0.1")
                + struct.pack("!H", dst_port)
                + payload
            )
            udp.sendto(pkt, ("127.0.0.1", relay_port))
            data, _ = udp.recvfrom(65535)
            got = data[10:]
            if got != payload:
                raise RuntimeError(f"UDP echo mismatch: got {got!r}, expected {payload!r}")


def start_xrust(pg: ProcGroup, cfg: dict, tcp_port: int | None = None):
    cfg_path = pg.workdir / "xrust.json"
    cfg_path.write_text(json.dumps(cfg, indent=2))
    proc, log = pg.spawn("xrust", [XRUST_BIN, "run", "-c", str(cfg_path)])
    if tcp_port is not None:
        wait_tcp_port(tcp_port, proc, log)
    else:
        wait_process_alive(proc, log)
    return proc, log


def start_crust(pg: ProcGroup, socks_port: int, proxy: dict):
    cfg = {
        "socks-port": socks_port,
        "allow-lan": False,
        "log-level": "warning",
        "mode": "rule",
        "proxies": [proxy],
        "rules": [f"MATCH,{proxy['name']}"],
    }
    home_dir = pg.workdir / "crust_home"
    home_dir.mkdir(exist_ok=True)
    cfg_path = pg.workdir / "crust.yaml"
    # JSON is valid YAML 1.2 and accepted directly by serde-saphyr.
    cfg_path.write_text(json.dumps(cfg, indent=2))
    proc, log = pg.spawn("crust", [CRUST_BIN, "-d", str(home_dir), "-f", str(cfg_path)])
    wait_tcp_port(socks_port, proc, log)
    return proc, log


def freedom_outbound() -> dict:
    return {
        "tag": "direct",
        "protocol": "freedom",
        "settings": {
            "finalRules": [
                {"action": "allow", "ip": ["127.0.0.0/8"], "port": "1-65535"}
            ]
        },
    }


def run_tcp_case(
    cert: pathlib.Path,
    key: pathlib.Path,
    tcp_echo_port: int,
    masks: list[dict],
    use_tls: bool = False,
):
    with tempfile.TemporaryDirectory(prefix="fm_tcp_") as td, ProcGroup(pathlib.Path(td)) as pg:
        srv_port = free_tcp_port()
        socks_port = free_tcp_port()
        stream_settings: dict = {
            "network": "raw",
            "security": "tls" if use_tls else "none",
            "finalmask": {"tcp": masks},
        }
        if use_tls:
            stream_settings["tlsSettings"] = {
                "serverName": SERVER_NAME,
                "certificates": [
                    {"certificateFile": str(cert), "keyFile": str(key)}
                ],
            }
        xrust_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "tag": "in-vless",
                    "listen": "127.0.0.1",
                    "port": srv_port,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": USER_UUID, "email": "fm-u1"}],
                        "decryption": "none",
                    },
                    "streamSettings": stream_settings,
                }
            ],
            "outbounds": [freedom_outbound()],
        }
        _, xlog = start_xrust(pg, xrust_cfg, tcp_port=srv_port)
        proxy = {
            "name": "p",
            "type": "vless",
            "server": "127.0.0.1",
            "port": srv_port,
            "uuid": USER_UUID,
            "tls": use_tls,
            "servername": SERVER_NAME,
            "skip-cert-verify": True,
            "finalmask": {"tcp": masks},
        }
        _, clog = start_crust(pg, socks_port, proxy)
        payload = b"finalmask-tcp-interop-" + os.urandom(2048)
        try:
            socks5_tcp_echo(socks_port, tcp_echo_port, payload)
        except Exception as exc:
            raise RuntimeError(
                f"{exc}\n--- xrust ---\n{tail_file(xlog, 800)}\n--- crust ---\n{tail_file(clog, 800)}"
            ) from None


def run_udp_case(
    cert: pathlib.Path,
    key: pathlib.Path,
    tcp_echo_port: int,
    udp_echo_port: int,
    masks: list[dict],
):
    with tempfile.TemporaryDirectory(prefix="fm_udp_") as td, ProcGroup(pathlib.Path(td)) as pg:
        srv_port = free_udp_port()
        socks_port = free_tcp_port()
        xrust_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "tag": "in-hy2",
                    "listen": "127.0.0.1",
                    "port": srv_port,
                    "protocol": "hysteria",
                    "settings": {
                        "version": 2,
                        "clients": [{"auth": HY2_PASSWORD, "email": "fm-hy2"}],
                    },
                    "streamSettings": {
                        "network": "hysteria",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": SERVER_NAME,
                            "certificates": [
                                {"certificateFile": str(cert), "keyFile": str(key)}
                            ],
                        },
                        "hysteriaSettings": {"version": 2, "auth": HY2_PASSWORD},
                        "finalmask": {"udp": masks},
                    },
                }
            ],
            "outbounds": [freedom_outbound()],
        }
        _, xlog = start_xrust(pg, xrust_cfg, tcp_port=None)
        proxy = {
            "name": "p",
            "type": "hysteria2",
            "server": "127.0.0.1",
            "port": srv_port,
            "password": HY2_PASSWORD,
            "sni": SERVER_NAME,
            "skip-cert-verify": True,
            "udp": True,
            "finalmask": {"udp": masks},
        }
        _, clog = start_crust(pg, socks_port, proxy)
        try:
            socks5_tcp_echo(socks_port, tcp_echo_port, b"finalmask-udp-tcp-echo-" + os.urandom(1024))
            socks5_udp_echo(socks_port, udp_echo_port, b"finalmask-udp-dgram-echo-" + os.urandom(256))
        except Exception as exc:
            raise RuntimeError(
                f"{exc}\n--- xrust ---\n{tail_file(xlog, 800)}\n--- crust ---\n{tail_file(clog, 800)}"
            ) from None


TCP_CASES = [
    (
        "tcp: noise",
        [{"type": "noise", "settings": {"noise": [{"type": "str", "packet": "NOISE!", "delay": "1-2"}]}}],
    ),
    (
        "tcp: header-custom",
        [
            {
                "type": "header-custom",
                "settings": {
                    "clients": [[{"type": "str", "packet": "CLI-HDR"}]],
                    "servers": [[{"type": "str", "packet": "SRV-HDR"}]],
                },
            }
        ],
    ),
    (
        "tcp: header/http",
        [{"type": "header/http", "settings": {"host": "cdn.example", "path": "/api"}}],
    ),
    (
        "tcp: header/dns",
        [{"type": "header/dns", "settings": {"domain": "example.com"}}],
    ),
    (
        "tcp: filter",
        [{"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1"]}}],
    ),
    (
        "tcp: sudoku",
        [{"type": "sudoku", "settings": {"password": "sudoku-tcp-pw"}}],
    ),
    (
        "tcp: realm",
        [
            {
                "type": "realm",
                "settings": {"url": "realm://tok@r.example/i", "stunServers": ["s.example:3478"]},
            }
        ],
    ),
    (
        "tcp: xmc",
        [{"type": "xmc", "settings": {"password": "xmc-tcp-pw", "profiles": [XMC_PROFILE]}}],
    ),
    (
        "tcp: stacked (fragment+noise+header/http+sudoku+xmc)",
        [
            {"type": "fragment", "settings": {"packets": "1-3", "length": "30-60", "delay": "1-2"}},
            {"type": "noise", "settings": {"noise": [{"type": "str", "packet": "PRE"}]}},
            {"type": "header/http", "settings": {"host": "stack.example", "path": "/s"}},
            {"type": "sudoku", "settings": {"password": "stack-pw"}},
            {"type": "xmc", "settings": {"password": "stack-xmc", "profiles": [XMC_PROFILE]}},
        ],
    ),
]

UDP_CASES = [
    (
        "udp: noise",
        [{"type": "noise", "settings": {"noise": [{"type": "str", "packet": "UDP-NOISE"}]}}],
    ),
    (
        "udp: header-custom",
        [
            {
                "type": "header-custom",
                "settings": {
                    "client": [{"type": "str", "packet": "C-UDP"}],
                    "server": [{"type": "str", "packet": "S-UDP"}],
                },
            }
        ],
    ),
    ("udp: header-srtp", [{"type": "header-srtp", "settings": {}}]),
    ("udp: header-utp", [{"type": "header-utp", "settings": {}}]),
    ("udp: header-wechat", [{"type": "header-wechat", "settings": {}}]),
    ("udp: header-dtls", [{"type": "header-dtls", "settings": {}}]),
    ("udp: header-wireguard", [{"type": "header-wireguard", "settings": {}}]),
    ("udp: header-dns", [{"type": "header-dns", "settings": {"domain": "example.com"}}]),
    ("udp: mkcp-original", [{"type": "mkcp-original", "settings": {}}]),
    ("udp: mkcp-aes128gcm", [{"type": "mkcp-aes128gcm", "settings": {"password": "gcm-pw"}}]),
    ("udp: filter", [{"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1"]}}]),
    ("udp: sudoku", [{"type": "sudoku", "settings": {"password": "sudoku-udp-pw"}}]),
    ("udp: xdns", [{"type": "xdns", "settings": {"domains": [{"names": ["t.example.com"]}]}}]),
    ("udp: xicmp", [{"type": "xicmp", "settings": {}}]),
    (
        "udp: realm",
        [
            {
                "type": "realm",
                "settings": {"url": "realm://tok@r.example/i", "stunServers": ["s.example:3478"]},
            }
        ],
    ),
    (
        "udp: xmc",
        [{"type": "xmc", "settings": {"password": "xmc-udp-pw", "profiles": [XMC_PROFILE]}}],
    ),
    (
        "udp: stacked (salamander+noise+header-srtp+mkcp-aes128gcm)",
        [
            {"type": "salamander", "settings": {"password": "sal-stack-password"}},
            {"type": "noise", "settings": {"noise": [{"type": "str", "packet": "N"}]}},
            {"type": "header-srtp", "settings": {}},
            {"type": "mkcp-aes128gcm", "settings": {"password": "stack-gcm"}},
        ],
    ),
]


def main() -> int:
    for label, path in [("XRUST_BIN", XRUST_BIN), ("CRUST_BIN", CRUST_BIN)]:
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            print(f"ERROR: {label} not executable: {path}", file=sys.stderr)
            return 2

    with tempfile.TemporaryDirectory(prefix="fm_env_") as env_dir:
        cert, key = generate_self_signed_cert(pathlib.Path(env_dir))
        tcp_echo = _ThreadingTCPServer(("127.0.0.1", 0), _TcpEchoHandler)
        tcp_port = tcp_echo.server_address[1]
        threading.Thread(target=tcp_echo.serve_forever, daemon=True).start()
        udp_echo = _UdpEchoServer()

        passed = 0
        failed = []
        try:
            for name, masks in TCP_CASES:
                t0 = time.monotonic()
                try:
                    run_tcp_case(cert, key, tcp_port, masks)
                    print(f"PASS  {name} ({time.monotonic() - t0:.2f}s)", flush=True)
                    passed += 1
                except Exception as exc:
                    print(f"FAIL  {name}: {exc}", flush=True)
                    failed.append((name, str(exc)))

            for name, masks in UDP_CASES:
                t0 = time.monotonic()
                try:
                    run_udp_case(cert, key, tcp_port, udp_echo.port, masks)
                    print(f"PASS  {name} ({time.monotonic() - t0:.2f}s)", flush=True)
                    passed += 1
                except Exception as exc:
                    print(f"FAIL  {name}: {exc}", flush=True)
                    failed.append((name, str(exc)))
        finally:
            tcp_echo.shutdown()
            tcp_echo.server_close()
            udp_echo.close()

        total = len(TCP_CASES) + len(UDP_CASES)
        print(f"\nSummary: {passed}/{total} passed, {len(failed)} failed")
        return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
