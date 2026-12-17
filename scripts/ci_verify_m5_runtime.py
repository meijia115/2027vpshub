#!/usr/bin/env python3
"""Verify the real M5 runtime on a Linux host (CI or disposable test VM).

This is an audit helper, not an installer dependency. It checks systemd
active/enabled, sockets actually held by each MainPID, file ownership/modes,
licenses, inert placeholder configuration, no node material, Caddy's loopback
plain-HTTP response, and that Xray does not act as an HTTP proxy.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import pwd
import re
import socket
import stat
import subprocess
import sys
from pathlib import Path


def fail(message: str) -> None:
    print(f"M5_RUNTIME_VERIFY_FAILED: {message}", file=sys.stderr)
    raise SystemExit(1)


def run_checked(args: list[str]) -> str:
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    if result.returncode != 0:
        fail(f"command failed ({result.returncode}): {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout.strip()


def service_state(unit: str) -> int:
    run_checked(["systemctl", "is-active", "--quiet", unit])
    run_checked(["systemctl", "is-enabled", "--quiet", unit])
    raw = run_checked(["systemctl", "show", "--property=MainPID", "--value", unit])
    try:
        pid = int(raw)
    except ValueError:
        fail(f"{unit}: invalid MainPID {raw!r}")
    if pid <= 0:
        fail(f"{unit}: MainPID is not running")
    return pid


def proc_address(raw: str) -> str:
    data = bytes.fromhex(raw)
    if len(data) == 4:
        return socket.inet_ntop(socket.AF_INET, data[::-1])
    if len(data) == 16:
        reordered = bytearray(data)
        for offset in range(0, 16, 4):
            reordered[offset : offset + 4] = data[offset : offset + 4][::-1]
        return socket.inet_ntop(socket.AF_INET6, bytes(reordered))
    raise ValueError(f"unsupported /proc address width: {len(data)}")


def table_rows(path: str) -> list[list[str]]:
    try:
        lines = Path(path).read_text(encoding="ascii").splitlines()
    except FileNotFoundError:
        return []
    rows = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        rows.append(fields)
    return rows


def owned_sockets(pid: int) -> set[str]:
    inodes: set[str] = set()
    fd_dir = Path(f"/proc/{pid}/fd")
    for entry in fd_dir.iterdir():
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        match = re.fullmatch(r"socket:\[(\d+)\]", target)
        if match:
            inodes.add(match.group(1))
    return inodes


def listeners_for(pid: int) -> list[tuple[str, str, int]]:
    inodes = owned_sockets(pid)
    listeners: set[tuple[str, str, int]] = set()
    for path, proto, tcp in (
        ("/proc/net/tcp", "tcp", True),
        ("/proc/net/tcp6", "tcp", True),
        ("/proc/net/udp", "udp", False),
        ("/proc/net/udp6", "udp", False),
    ):
        for fields in table_rows(path):
            if fields[9] not in inodes:
                continue
            state = fields[3]
            if tcp and state != "0A":
                continue
            if not tcp:
                if state == "01":
                    continue
                remote_port = fields[2].rsplit(":", 1)[-1]
                if remote_port.strip("0"):
                    continue
            local_addr, local_port = fields[1].rsplit(":", 1)
            listeners.add((proto, proc_address(local_addr), int(local_port, 16)))
    return sorted(listeners)


def listener_text(listeners: list[tuple[str, str, int]]) -> str:
    return ",".join(
        f"{proto}:[{address}]:{port}" if ":" in address else f"{proto}:{address}:{port}"
        for proto, address, port in listeners
    )


def verify_listeners(unit: str, listeners: list[tuple[str, str, int]], allowed: list[tuple[str, set[str], int]], required: int) -> None:
    if not listeners:
        fail(f"{unit}: no socket is held by the service MainPID")
    for listener in listeners:
        proto, address, port = listener
        if not any(proto == want_proto and address in addresses and port == want_port for want_proto, addresses, want_port in allowed):
            fail(f"{unit}: unexpected listener {listener_text([listener])}; actual={listener_text(listeners)}")
    if len([item for item in listeners if any(item[0] == proto and item[1] in addresses and item[2] == port for proto, addresses, port in allowed)]) < required:
        fail(f"{unit}: required listener missing; actual={listener_text(listeners)}")


def host_has_tcp80() -> bool:
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        for fields in table_rows(path):
            if fields[3] != "0A":
                continue
            if int(fields[1].rsplit(":", 1)[1], 16) == 80:
                return True
    return False


def stat_check(path: str, uid: int, gid: int, mode: int) -> os.stat_result:
    try:
        info = os.stat(path)
    except OSError as exc:
        fail(f"stat {path}: {exc}")
    if info.st_uid != uid or info.st_gid != gid or stat.S_IMODE(info.st_mode) != mode:
        fail(f"{path}: owner/mode is {info.st_uid}:{info.st_gid} {stat.S_IMODE(info.st_mode):04o}, expected {uid}:{gid} {mode:04o}")
    return info


def verify_account(name: str) -> pwd.struct_passwd:
    try:
        account = pwd.getpwnam(name)
    except KeyError:
        fail(f"missing dedicated account {name}")
    if account.pw_uid == 0 or account.pw_gid == 0:
        fail(f"{name} must not be root")
    if not (account.pw_shell.endswith("nologin") or account.pw_shell in ("/bin/false", "/usr/bin/false")):
        fail(f"{name} shell is not a no-login shell: {account.pw_shell!r}")
    return account


def verify_placeholder_configs() -> None:
    xray_path = Path("/etc/vpshub/xray/placeholder.json")
    caddy_path = Path("/etc/vpshub/caddy/placeholder.json")
    xray_text = xray_path.read_text(encoding="utf-8")
    caddy_text = caddy_path.read_text(encoding="utf-8")
    forbidden = (
        "vless://", "vmess://", "trojan://", "reality", "x25519", "privatekey",
        "private_key", "shortid", "shortids", "servername", "servernames",
        '"flow"', '"clients"', '"users"', '"password"', '"uuid"',
    )
    uuid_re = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
    for label, text in (("xray", xray_text), ("caddy", caddy_text)):
        lower = text.lower()
        for needle in forbidden:
            if needle in lower:
                fail(f"{label} placeholder contains forbidden node credential marker {needle!r}")
        if uuid_re.search(text):
            fail(f"{label} placeholder contains a UUID-shaped credential")

    xray = json.loads(xray_text)
    if set(xray) != {"log", "inbounds", "outbounds"}:
        fail(f"xray placeholder top-level fields unexpected: {sorted(xray)}")
    inbounds = xray["inbounds"]
    if len(inbounds) != 1:
        fail("xray placeholder must have exactly one inert TCP port holder")
    inbound = inbounds[0]
    if inbound.get("protocol") != "tunnel" or inbound.get("listen") != "0.0.0.0" or inbound.get("port") != 443:
        fail(f"xray placeholder inbound is not the minimal TCP 443 holder: {inbound}")
    settings = inbound.get("settings", {})
    if settings != {"allowedNetwork": "tcp", "rewriteAddress": "127.0.0.1", "rewritePort": 1, "followRedirect": False}:
        fail(f"xray placeholder settings are not a fixed non-redirecting sink: {settings}")
    outbounds = xray["outbounds"]
    if len(outbounds) != 1 or outbounds[0].get("protocol") != "blackhole":
        fail(f"xray placeholder must have only one blackhole outbound: {outbounds}")

    caddy = json.loads(caddy_text)
    if set(caddy) != {"admin", "logging", "apps"} or caddy["admin"] != {"disabled": True}:
        fail("caddy placeholder has unexpected top-level/admin configuration")
    apps = caddy["apps"]
    if set(apps) != {"http"}:
        fail(f"caddy placeholder must define only the http app: {sorted(apps)}")
    servers = apps["http"].get("servers", {})
    if len(servers) != 1:
        fail("caddy placeholder must have exactly one server")
    server = next(iter(servers.values()))
    if set(server) != {"listen", "automatic_https", "routes"}:
        fail(f"caddy placeholder server has unexpected fields: {sorted(server)}")
    if server["listen"] != ["127.0.0.1:8443"] or server["automatic_https"] != {"disable": True} or server["routes"] != []:
        fail(f"caddy placeholder is not loopback-only/inert: {server}")


def verify_caddy_response() -> int:
    connection = http.client.HTTPConnection("127.0.0.1", 8443, timeout=3)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        body = response.read()
    except OSError as exc:
        fail(f"caddy loopback HTTP request failed: {exc}")
    finally:
        connection.close()
    if response.status != 200 or body != b"":
        fail(f"caddy loopback response was HTTP {response.status} with {len(body)} body bytes, expected plain HTTP 200 empty body")
    return response.status


def verify_xray_not_http_proxy() -> str:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(2)
    try:
        probe.connect(("127.0.0.1", 443))
        probe.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        try:
            answer = probe.recv(64)
        except (socket.timeout, ConnectionResetError):
            return "closed-or-no-proxy-response"
        if answer.startswith(b"HTTP/") or answer.startswith(b"\x05"):
            fail(f"xray placeholder unexpectedly answered as a proxy: {answer!r}")
        return "closed-without-forwarding" if answer == b"" else "non-proxy-garbage-only"
    except OSError as exc:
        fail(f"xray TCP 443 probe failed to connect: {exc}")
    finally:
        probe.close()
    return ""


def read_rss(pid: int) -> tuple[int, int]:
    values: dict[str, int] = {}
    for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
        if line.startswith(("VmRSS:", "VmHWM:")):
            name, rest = line.split(":", 1)
            values[name] = int(rest.split()[0])
    if "VmRSS" not in values or "VmHWM" not in values:
        fail(f"could not read RSS/HWM for PID {pid}")
    return values["VmRSS"], values["VmHWM"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel-port", type=int, required=True)
    parser.add_argument("--require-port-80-free", action="store_true", help="also require the whole clean test host to have no TCP :80 listener")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()
    if os.geteuid() != 0:
        fail("this verifier must run as root to inspect service /proc sockets and installed ownership")
    if not (10000 <= args.panel_port <= 65535 and args.panel_port not in (80, 443, 8443)):
        fail(f"invalid panel port: {args.panel_port}")

    panel_pid = service_state("vpshub.service")
    xray_pid = service_state("xray.service")
    caddy_pid = service_state("caddy.service")
    if len({panel_pid, xray_pid, caddy_pid}) != 3:
        fail("panel, Xray and Caddy must be three distinct running processes")

    panel_listeners = listeners_for(panel_pid)
    xray_listeners = listeners_for(xray_pid)
    caddy_listeners = listeners_for(caddy_pid)
    verify_listeners("vpshub.service", panel_listeners, [("tcp", {"0.0.0.0", "::"}, args.panel_port)], 1)
    verify_listeners("xray.service", xray_listeners, [("tcp", {"0.0.0.0", "::"}, 443)], 1)
    verify_listeners("caddy.service", caddy_listeners, [("tcp", {"127.0.0.1"}, 8443)], 1)
    for unit, listeners in (("vpshub.service", panel_listeners), ("xray.service", xray_listeners), ("caddy.service", caddy_listeners)):
        if any(port == 80 for _, _, port in listeners):
            fail(f"{unit} must not hold TCP/UDP 80")
    host80 = host_has_tcp80()
    if args.require_port_80_free and host80:
        fail("clean test host has a pre-existing TCP :80 listener; cannot prove whole-host port 80 is unoccupied")

    accounts = {name: verify_account(name) for name in ("vpshub", "xray", "caddy")}
    if len({account.pw_uid for account in accounts.values()}) != 3:
        fail("dedicated service accounts must be distinct")
    xray_gid = accounts["xray"].pw_gid
    caddy_gid = accounts["caddy"].pw_gid
    for path, mode in (
        ("/opt/vpshub/xray", 0o755),
        ("/opt/vpshub/xray/xray", 0o755),
        ("/opt/vpshub/xray/geoip.dat", 0o644),
        ("/opt/vpshub/xray/geosite.dat", 0o644),
        ("/opt/vpshub/xray/LICENSE", 0o644),
        ("/opt/vpshub/caddy", 0o755),
        ("/opt/vpshub/caddy/caddy", 0o755),
        ("/opt/vpshub/caddy/LICENSE", 0o644),
        ("/etc/systemd/system/xray.service", 0o644),
        ("/etc/systemd/system/caddy.service", 0o644),
    ):
        stat_check(path, 0, 0, mode)
    stat_check("/etc/vpshub/xray", 0, xray_gid, 0o750)
    stat_check("/etc/vpshub/caddy", 0, caddy_gid, 0o750)
    stat_check("/etc/vpshub/xray/placeholder.json", 0, xray_gid, 0o640)
    stat_check("/etc/vpshub/caddy/placeholder.json", 0, caddy_gid, 0o640)
    for owner, path in (("xray", "/opt/vpshub/xray/LICENSE"), ("caddy", "/opt/vpshub/caddy/LICENSE")):
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        expected = "Mozilla Public License" if owner == "xray" else "Apache License"
        if expected not in text:
            fail(f"{path} does not preserve the expected official license text ({expected})")
    verify_placeholder_configs()
    caddy_status = verify_caddy_response()
    proxy_probe = verify_xray_not_http_proxy()

    panel_rss, panel_hwm = read_rss(panel_pid)
    xray_rss, xray_hwm = read_rss(xray_pid)
    caddy_rss, caddy_hwm = read_rss(caddy_pid)
    if panel_rss > 81920:
        fail(f"panel idle RSS {panel_rss} KiB exceeds the unchanged 80 MiB gate")

    details = {
        "units": {
            "vpshub.service": {"pid": panel_pid, "listeners": panel_listeners, "rss_kib": panel_rss, "hwm_kib": panel_hwm},
            "xray.service": {"pid": xray_pid, "listeners": xray_listeners, "rss_kib": xray_rss, "hwm_kib": xray_hwm},
            "caddy.service": {"pid": caddy_pid, "listeners": caddy_listeners, "rss_kib": caddy_rss, "hwm_kib": caddy_hwm},
        },
        "binary_bytes": {
            "xray": os.stat("/opt/vpshub/xray/xray").st_size,
            "caddy": os.stat("/opt/vpshub/caddy/caddy").st_size,
        },
        "host_tcp80_free": not host80,
        "caddy_loopback_http_status": caddy_status,
        "xray_http_proxy_probe": proxy_probe,
    }
    if args.json_out is not None:
        args.json_out.write_text(json.dumps(details, indent=2) + "\n", encoding="utf-8")
    print(f"VPSHUB_MAINPID={panel_pid}")
    print(f"VPSHUB_LISTENERS={listener_text(panel_listeners)}")
    print(f"VPSHUB_RSS_KIB={panel_rss}")
    print(f"XRAY_MAINPID={xray_pid}")
    print(f"XRAY_LISTENERS={listener_text(xray_listeners)}")
    print(f"XRAY_RSS_KIB={xray_rss}")
    print(f"XRAY_BINARY_BYTES={details['binary_bytes']['xray']}")
    print(f"CADDY_MAINPID={caddy_pid}")
    print(f"CADDY_LISTENERS={listener_text(caddy_listeners)}")
    print(f"CADDY_RSS_KIB={caddy_rss}")
    print(f"CADDY_BINARY_BYTES={details['binary_bytes']['caddy']}")
    print(f"CADDY_LOOPBACK_HTTP={caddy_status}")
    print(f"XRAY_HTTP_PROXY_PROBE={proxy_probe}")
    print("MANAGED_TCP80=false")
    print(f"HOST_TCP80_FREE={'true' if not host80 else 'false'}")
    print("M5_RUNTIME_VERIFY_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
