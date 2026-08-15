import asyncio
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import deque, defaultdict
from pathlib import Path

from PyQt6.QtCore import QThread, pyqtSignal

from .blocklist import normalize_domain


DNS_PROVIDERS = {
    "cloudflare":    {"name": "Cloudflare",            "ip": "1.1.1.1"},
    "google":        {"name": "Google DNS",             "ip": "8.8.8.8"},
    "quad9":         {"name": "Quad9 (security)",       "ip": "9.9.9.9"},
    "adguard":       {"name": "AdGuard DNS (adblock)",  "ip": "94.140.14.14"},
    "opendns":       {"name": "OpenDNS",                "ip": "208.67.222.222"},
    "comodo":        {"name": "Comodo Secure DNS",      "ip": "8.26.56.26"},
    "controld":      {"name": "ControlD (malware)",     "ip": "76.76.2.1"},
    "mullvad":       {"name": "Mullvad (privacy)",      "ip": "194.242.2.2"},
}

APP_DIR = Path(__file__).resolve().parent
STATS_DIR = APP_DIR / ".midnh"
LEGACY_STATS_DIR = Path.home() / ".midnh"

if not STATS_DIR.exists() and LEGACY_STATS_DIR.exists():
    try:
        shutil.copytree(LEGACY_STATS_DIR, STATS_DIR)
    except OSError:
        pass

STATS_DIR.mkdir(parents=True, exist_ok=True)


def _parse_query_name(data: bytes, offset: int) -> tuple:
    labels = []
    jumped = False
    jump_offset = offset
    max_hops = 20
    hops = 0

    while hops < max_hops:
        hops += 1
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                jump_offset = offset
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            if not jumped:
                jump_offset = offset + 2
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            offset = pointer
            jumped = True
            continue
        offset += 1
        if offset + length > len(data):
            break
        try:
            label = data[offset:offset + length].decode("ascii", errors="replace")
            labels.append(label)
        except Exception:
            break
        offset += length
        if not jumped:
            jump_offset = offset

    domain = ".".join(labels)
    return domain.lower(), jump_offset


def _build_blocked_response(query_data: bytes, redirect_ip: str) -> bytes | None:
    if len(query_data) < 12:
        return None
    try:
        domain, name_end = _parse_query_name(query_data, 12)
    except Exception:
        return None
    if name_end + 4 > len(query_data):
        return None

    qtype = struct.unpack("!H", query_data[name_end:name_end + 2])[0]
    question_section = query_data[12:name_end + 4]
    txid = query_data[0:2]

    if qtype == 1:
        rdata = socket.inet_aton(redirect_ip)
        rdlength_val = 4
    elif qtype == 28:
        rdata = socket.inet_pton(socket.AF_INET6, "::1")
        rdlength_val = 16
    else:
        flags = struct.pack("!H", 0x8183)
        qdcount = struct.pack("!H", 1)
        ancount = struct.pack("!H", 0)
        nscount = struct.pack("!H", 0)
        arcount = struct.pack("!H", 0)
        return txid + flags + qdcount + ancount + nscount + arcount + question_section

    flags = struct.pack("!H", 0x8180)
    qdcount = struct.pack("!H", 1)
    ancount = struct.pack("!H", 1)
    nscount = struct.pack("!H", 0)
    arcount = struct.pack("!H", 0)
    header = txid + flags + qdcount + ancount + nscount + arcount
    name_ptr = struct.pack("!H", 0xC000 | 12)
    rtype = struct.pack("!H", 1)
    rclass = struct.pack("!H", 1)
    ttl = struct.pack("!I", 300)
    rdlength = struct.pack("!H", rdlength_val)
    answer = name_ptr + rtype + rclass + ttl + rdlength + rdata
    return header + question_section + answer


class _FileBlocklist:
    """Carica domini da all_parsed.txt (per modalita standalone / sudo)."""

    def __init__(self, domains_file: str = None):
        self._domains: set[str] = set()
        self._allowlist: set[str] = set()
        self._allowlist_path: Path | None = None
        self._allowlist_mtime_ns: int | None = None
        if domains_file:
            self._load(Path(domains_file))

    def _load(self, path: Path):
        if not path.exists():
            return
        for line in path.read_text("utf-8").splitlines():
            d = line.strip().lower().rstrip(".")
            if d:
                self._domains.add(d)

    def load_allowlist(self, path: Path):
        self._allowlist_path = path
        self._allowlist_mtime_ns = None
        self._reload_allowlist()

    def _reload_allowlist(self):
        if self._allowlist_path is None:
            return
        try:
            mtime_ns = self._allowlist_path.stat().st_mtime_ns
        except FileNotFoundError:
            mtime_ns = None
        if mtime_ns == self._allowlist_mtime_ns:
            return

        allowlist = set()
        if mtime_ns is not None:
            lines = self._allowlist_path.read_text("utf-8").splitlines()
            for line in lines:
                d = normalize_domain(line)
                if d:
                    allowlist.add(d)
        self._allowlist = allowlist
        self._allowlist_mtime_ns = mtime_ns

    def is_blocked(self, domain: str) -> bool:
        self._reload_allowlist()
        domain = domain.lower().rstrip(".")
        if self._allowlist and self._matches(domain, self._allowlist):
            return False
        return self._matches(domain, self._domains)

    @staticmethod
    def _matches(domain: str, domain_set: set) -> bool:
        if domain in domain_set:
            return True
        parts = domain.split(".")
        for i in range(1, len(parts)):
            if ".".join(parts[i:]) in domain_set:
                return True
        return False

    @property
    def count(self) -> int:
        return len(self._domains)


class _DnsCore:
    """Motore DNS puro: nessuna dipendenza PyQt, scrive stats su JSON file."""

    def __init__(self, blocklist, upstream_ip: str, host: str, port: int,
                 redirect_ip: str, stats_path: Path):
        self.blocklist = blocklist
        self.upstream_ip = upstream_ip
        self.host = host
        self.port = port
        self.redirect_ip = redirect_ip
        self.stats_path = stats_path

        self._lock = threading.Lock()
        self._total_queries = 0
        self._blocked_queries = 0
        self._allowed_queries = 0
        self._bytes_received = 0
        self._bytes_sent = 0
        self._start_time = 0.0
        self._recent = deque(maxlen=500)
        self._host_counts = defaultdict(int)
        self._blocked_host_counts = defaultdict(int)
        self._recent_bytes = deque()
        self._running = False
        self.ready_callback = None

    def start(self) -> bool:
        self._running = True
        self._start_time = time.time()
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        started = False
        try:
            started = loop.run_until_complete(self._serve())
        except KeyboardInterrupt:
            started = True
        finally:
            loop.close()
        return started

    def stop(self):
        self._running = False

    async def _serve(self):
        loop = asyncio.get_event_loop()
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _UdpProtocol(self),
                local_addr=(self.host, self.port),
            )
        except OSError as e:
            print(f"DNS: impossibile bindare {self.host}:{self.port} — {e}", file=sys.stderr)
            return False

        print(f"DNS server in ascolto su {self.host}:{self.port} (upstream: {self.upstream_ip})")
        if self.ready_callback:
            self.ready_callback()
        _stats_thread = threading.Thread(target=self._write_stats_loop, daemon=True)
        _stats_thread.start()

        while self._running:
            await asyncio.sleep(0.5)

        transport.close()
        return True

    def _write_stats_loop(self):
        while self._running:
            self._write_stats()
            time.sleep(1)

    def _write_stats(self):
        s = self.get_summary()
        try:
            tmp = str(self.stats_path) + ".tmp"
            with open(tmp, "w") as f:
                json.dump(s, f)
            os.replace(tmp, self.stats_path)
        except Exception:
            pass

    def get_summary(self) -> dict:
        with self._lock:
            recent_list = list(self._recent)[-20:]
            top = sorted(self._host_counts.items(), key=lambda x: -x[1])[:5]
            top_blocked = sorted(self._blocked_host_counts.items(),
                                 key=lambda x: -x[1])
            top_blocked = [
                (domain, count) for domain, count in top_blocked
                if self.blocklist.is_blocked(domain)
            ][:5]
            speed = self._calc_speed()
            return {
                "total_queries": self._total_queries,
                "blocked_queries": self._blocked_queries,
                "allowed_queries": self._allowed_queries,
                "bytes_received": self._bytes_received,
                "bytes_sent": self._bytes_sent,
                "speed": round(speed, 1),
                "uptime": time.time() - self._start_time if self._start_time else 0,
                "blocklist_count": self.blocklist.count,
                "top_hosts": top,
                "top_blocked": top_blocked,
                "recent": [
                    {"domain": q[0], "client": q[1], "blocked": q[2],
                     "timestamp": q[3]}
                    for q in reversed(recent_list)
                ],
            }

    def _calc_speed(self) -> float:
        cutoff = time.time() - 10
        while self._recent_bytes and self._recent_bytes[0][0] < cutoff:
            self._recent_bytes.popleft()
        if not self._recent_bytes:
            return 0.0
        duration = time.time() - self._recent_bytes[0][0]
        if duration < 0.1:
            duration = 0.1
        total_bytes = sum(b for _, b in self._recent_bytes)
        return total_bytes / duration

    async def _forward(self, query_data: bytes) -> bytes | None:
        upstream = (self.upstream_ip, 53)
        loop = asyncio.get_event_loop()
        txid = query_data[0:2]

        def _send():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3)
            try:
                sock.connect(upstream)
                sock.send(query_data)
                deadline = time.monotonic() + 3
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                    sock.settimeout(remaining)
                    response = sock.recv(4096)
                    if len(response) >= 2 and response[0:2] == txid:
                        return response
            except (socket.timeout, OSError):
                return None
            finally:
                sock.close()

        try:
            return await loop.run_in_executor(None, _send)
        except Exception:
            return None

class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, core: _DnsCore):
        self.core = core
        self._transport = None

    def connection_made(self, transport):
        self._transport = transport

    def datagram_received(self, data, addr):
        if not self.core._running:
            return
        asyncio.create_task(self._handle(data, addr))

    async def _handle(self, data: bytes, addr: tuple):
        if len(data) < 12:
            return

        try:
            domain, _ = _parse_query_name(data, 12)
        except Exception:
            return

        client_ip = addr[0]
        core = self.core
        is_blocked = core.blocklist.is_blocked(domain)
        bytes_in = len(data)

        if is_blocked:
            response = _build_blocked_response(data, core.redirect_ip)
            bytes_out = len(response) if response else 0
            if response and self._transport:
                self._transport.sendto(response, addr)
        else:
            upstream_response = await core._forward(data)
            if upstream_response and self._transport:
                self._transport.sendto(upstream_response, addr)
                bytes_out = len(upstream_response)
            else:
                bytes_out = 0

        with core._lock:
            core._total_queries += 1
            if is_blocked:
                core._blocked_queries += 1
                core._blocked_host_counts[domain] += 1
            else:
                core._allowed_queries += 1
            core._host_counts[domain] += 1
            core._bytes_received += bytes_in
            core._bytes_sent += bytes_out
            now = time.time()
            core._recent.append((domain, client_ip, is_blocked, now))
            core._recent_bytes.append((now, bytes_in + bytes_out))

    def error_received(self, exc):
        pass

    def connection_lost(self, exc):
        pass


# ─── QThread wrapper (porta >= 1024, no sudo) ────────────────────────

class DnsServer(QThread):
    stats_updated = pyqtSignal(dict)
    status_changed = pyqtSignal(bool, str)
    log_message = pyqtSignal(str)

    def __init__(self, blocklist, parent=None):
        super().__init__(parent)
        self.blocklist = blocklist
        self._running = False
        self._upstream_ip = "1.1.1.1"
        self._upstream_key = "cloudflare"
        self._dns_host = "127.0.0.1"
        self._dns_port = 5354
        self._redirect_ip = "0.0.0.0"
        self._core = None
        self._stats_path = STATS_DIR / "dns-stats-thread.json"
        self._stats_timer = None

    @property
    def running(self):
        return self._running

    @property
    def upstream_key(self):
        return self._upstream_key

    @upstream_key.setter
    def upstream_key(self, key):
        self._upstream_key = key

    @property
    def upstream_ip(self):
        return self._upstream_ip

    @upstream_ip.setter
    def upstream_ip(self, ip):
        self._upstream_ip = ip

    def set_port(self, port: int):
        self._dns_port = port

    @property
    def stats_path(self):
        return self._stats_path

    def get_summary(self) -> dict:
        if self._core:
            return self._core.get_summary()
        return self._read_stats_file()

    def _read_stats_file(self) -> dict:
        p = self._stats_path
        if not p.exists():
            return {"total_queries": 0, "blocked_queries": 0,
                    "allowed_queries": 0, "bytes_received": 0,
                    "bytes_sent": 0, "speed": 0, "uptime": 0,
                    "blocklist_count": 0, "top_hosts": [],
                    "top_blocked": [], "recent": []}
        try:
            with open(p) as f:
                return json.load(f)
        except Exception:
            return {"total_queries": 0, "blocked_queries": 0,
                    "allowed_queries": 0, "bytes_received": 0,
                    "bytes_sent": 0, "speed": 0, "uptime": 0,
                    "blocklist_count": 0, "top_hosts": [],
                    "top_blocked": [], "recent": []}

    def run(self):
        self._running = True
        core = _DnsCore(
            blocklist=self.blocklist,
            upstream_ip=self._upstream_ip,
            host=self._dns_host,
            port=self._dns_port,
            redirect_ip=self._redirect_ip,
            stats_path=self._stats_path,
        )
        self._core = core
        self.log_message.emit(f"Upstream DNS: {self._upstream_ip}")
        core.ready_callback = lambda: self.status_changed.emit(
            True, f"DNS server in ascolto su {self._dns_host}:{self._dns_port}"
        )
        started = core.start()
        if not started:
            self.log_message.emit(
                f"ERRORE: impossibile avviare il DNS su "
                f"{self._dns_host}:{self._dns_port}."
            )
            self.status_changed.emit(False, "DNS server non avviato")
        else:
            self.status_changed.emit(False, "DNS server fermato")
        self._running = False
        self._core = None

    def stop(self):
        self._running = False
        if self._core:
            self._core.stop()

    def shutdown(self):
        self.stop()
        self.wait(3000)
        if self.isRunning():
            self.terminate()
            self.wait(2000)


# ─── Standalone main (porta 53 via sudo/subprocess) ──────────────────

def _run_resolvectl(args: list) -> tuple:
    try:
        result = subprocess.run(["resolvectl"] + args,
                                capture_output=True, text=True, timeout=20)
        if result.returncode == 0:
            return True, result.stdout.strip()
        return False, (result.stderr or result.stdout).strip()
    except Exception as e:
        return False, str(e)


def _udp_port_pids(host: str, port: int) -> set[int]:
    """Restituisce i PID che ascoltano sull'endpoint UDP richiesto."""
    try:
        rows = Path("/proc/net/udp").read_text().splitlines()[1:]
    except (FileNotFoundError, PermissionError, OSError):
        return set()

    port_hex = f"{port:04X}"
    host_hex = f"{struct.unpack('<I', socket.inet_aton(host))[0]:08X}"
    inodes = set()
    for line in rows:
        fields = line.split()
        if len(fields) < 10:
            continue
        local_address, inode = fields[1], fields[9]
        address, local_port = local_address.split(":", 1)
        endpoint_matches = local_port == port_hex and address in {
            host_hex, "00000000"
        }
        if host == "0.0.0.0" and local_port == port_hex:
            endpoint_matches = True
        if endpoint_matches:
            inodes.add(inode)

    pids = set()
    if not inodes:
        return pids
    for process in Path("/proc").iterdir():
        if not process.name.isdigit():
            continue
        try:
            for descriptor in (process / "fd").iterdir():
                target = os.readlink(descriptor)
                if any(target == f"socket:[{inode}]" for inode in inodes):
                    pids.add(int(process.name))
                    break
        except (FileNotFoundError, PermissionError, OSError):
            continue
    return pids


def _is_midnh_dns_process(pid: int) -> bool:
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    except (FileNotFoundError, PermissionError, OSError):
        return False
    command = cmdline.replace(b"\0", b" ").decode("utf-8", errors="ignore")
    return "midnh.dns_server" in command and "standalone_main" in command


def _stop_stale_midnh_dns(host: str, port: int) -> list[int]:
    """Ferma solo vecchie istanze MIDnH che occupano la porta DNS."""
    pids = [pid for pid in _udp_port_pids(host, port)
            if pid != os.getpid() and _is_midnh_dns_process(pid)]
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            continue

    deadline = time.monotonic() + 1.5
    remaining = set(pids)
    while remaining and time.monotonic() < deadline:
        remaining = {pid for pid in remaining
                     if Path(f"/proc/{pid}").exists()}
        if remaining:
            time.sleep(0.1)

    for pid in remaining:
        if _is_midnh_dns_process(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    return pids


def _terminate_with_parent():
    """Termina il server root se il launcher pkexec viene chiuso."""
    try:
        import ctypes
        libc = ctypes.CDLL(None)
        # Linux PR_SET_PDEATHSIG: SIGTERM quando muore il processo padre.
        libc.prctl(1, signal.SIGTERM)
        if os.getppid() == 1:
            os.kill(os.getpid(), signal.SIGTERM)
    except (AttributeError, OSError, TypeError):
        pass


def standalone_main():
    """Entry point per avvio standalone (pkexec / sudo)."""
    import argparse
    _terminate_with_parent()
    parser = argparse.ArgumentParser(description="MIDnH DNS server (standalone)")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--upstream", default="1.1.1.1")
    parser.add_argument("--upstream-key", default="cloudflare")
    parser.add_argument("--blocklist-file",
                        default=str(STATS_DIR / "dns-blocklist.txt"))
    parser.add_argument("--allowlist-file",
                        default=str(STATS_DIR / "dns-allowlist.txt"))
    parser.add_argument("--redirect-ip", default="0.0.0.0")
    parser.add_argument("--stats-file",
                        default=str(STATS_DIR / "dns-stats.json"))
    parser.add_argument("--system-dns-iface", default=None,
                        help="Se impostato, configura questa interfaccia "
                             "per usare 127.0.0.1 come DNS (via resolvectl) "
                             "e ripristina il DNS precedente allo stop. "
                             "Il processo gira gia con privilegi root, "
                        "quindi non serve un'altra richiesta sudo.")
    args = parser.parse_args()

    stopped_pids = _stop_stale_midnh_dns(args.host, args.port)
    for pid in stopped_pids:
        print(f"Processo MIDnH precedente fermato (PID {pid}).")

    bl = _FileBlocklist(args.blocklist_file)
    bl.load_allowlist(Path(args.allowlist_file))

    print(f"MIDnH DNS Server standalone")
    print(f"  Porta:        {args.port}")
    print(f"  Upstream:     {args.upstream}")
    print(f"  Blocklist:    {bl.count:,} domini")
    print(f"  Stats file:   {args.stats_file}")
    print(f"  Premi Ctrl+C per fermare.")

    if args.system_dns_iface:
        ok, msg = _run_resolvectl(["dns", args.system_dns_iface, "127.0.0.1"])
        if ok:
            print(f"SYSTEM_DNS_OK:{args.system_dns_iface}")
            ok2, msg2 = _run_resolvectl(
                ["domain", args.system_dns_iface, "~."])
            if not ok2:
                print(f"SYSTEM_DNS_DOMAIN_WARN:{msg2}")
        else:
            print(f"SYSTEM_DNS_FAIL:{msg}")

    core = _DnsCore(
        blocklist=bl,
        upstream_ip=args.upstream,
        host=args.host,
        port=args.port,
        redirect_ip=args.redirect_ip,
        stats_path=Path(args.stats_file),
    )

    def _revert_system_dns():
        if args.system_dns_iface:
            ok, msg = _run_resolvectl(["revert", args.system_dns_iface])
            if ok:
                print(f"SYSTEM_DNS_REVERTED:{args.system_dns_iface}")
            else:
                print(f"SYSTEM_DNS_REVERT_FAIL:{msg}")

    def _sig_handler(sig, frame):
        print("\nArresto DNS server...")
        _revert_system_dns()
        core.stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    started = core.start()
    if not started:
        # Se il bind fallisce dopo l'applicazione del DNS di sistema,
        # il processo privilegiato deve ripristinarlo prima di uscire.
        _revert_system_dns()


if __name__ == "__main__":
    standalone_main()
