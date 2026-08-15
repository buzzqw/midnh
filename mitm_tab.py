import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QPushButton, QSpinBox, QGroupBox,
                             QGridLayout, QTextEdit, QCheckBox,
                             QMessageBox, QComboBox)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QObject, QThread, QSettings
from PyQt6.QtGui import QFont, QColor

from .dns_server import DNS_PROVIDERS
from .blocklist import ALLOWLIST_FILE, TMP_DIR

MITMPROXY_DIR = Path.home() / ".mitmproxy"
CERT_PATH = MITMPROXY_DIR / "mitmproxy-ca-cert.pem"
LOG_DIR = MITMPROXY_DIR


def _human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _uptime(s: float) -> str:
    if s < 60:
        return f"{int(s)}s"
    if s < 3600:
        return f"{int(s // 60)}m {int(s % 60)}s"
    return f"{int(s // 3600)}h {int((s % 3600) // 60)}m"


MITM_ADDON_TEMPLATE = '''\
import json, os, threading, time
from collections import defaultdict
from urllib.parse import urlsplit
from mitmproxy import http

class StatsAddon:
    def __init__(self):
        self.start_time = time.time()
        self.requests = 0
        self.responses = 0
        self.errors = 0
        self.bytes_up = 0
        self.bytes_down = 0
        self.blocked = 0
        self.hosts = defaultdict(int)
        self.blocked_hosts = defaultdict(int)
        self.status_codes = defaultdict(int)
        self.lock = threading.Lock()
        self.out_path = os.environ["MITM_STATS_FILE"]
        self.interval = float(os.environ.get("MITM_STATS_INTERVAL", "30"))
        self.blocked_domains = self._load_blocklist(
            os.environ.get("MITM_BLOCKLIST_MANIFEST", "")
        )
        self.allowlist_path = os.environ.get("MITM_ALLOWLIST_FILE", "")
        self.allowlist_mtime_ns = None
        self.allowed_domains = set()
        self._stop = threading.Event()
        threading.Thread(target=self._loop, daemon=True).start()

    def _load_blocklist(self, manifest_path):
        domains = set()
        if not manifest_path or not os.path.exists(manifest_path):
            return domains
        skip = {"localhost", "local", "broadcasthost",
                "ip6-localhost", "ip6-loopback", "ip6-localnet",
                "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
                "ip6-allhosts"}
        try:
            with open(manifest_path, errors="ignore") as mf:
                source_files = [l.strip() for l in mf if l.strip()]
        except Exception:
            return domains

        for path in source_files:
            try:
                with open(path, errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#") or line.startswith("!"):
                            continue
                        if line.startswith("[") or line.startswith("@@"):
                            continue
                        if line.startswith("||") and "^" in line:
                            d = line[2:]
                            for c in "^$~ /|":
                                idx = d.find(c)
                                if idx != -1:
                                    d = d[:idx]
                            if d.startswith("*."):
                                d = d[2:]
                            d = d.lower().rstrip(".")
                            if d and "." in d:
                                domains.add(d)
                            continue
                        parts = line.split()
                        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
                            domain = parts[1].lower().rstrip(".")
                        elif len(parts) == 1 and "." in parts[0] and "/" not in parts[0]:
                            domain = parts[0].lower().rstrip(".")
                            if domain.startswith("*."):
                                domain = domain[2:]
                        else:
                            continue
                        if domain in skip:
                            continue
                        if domain and "." in domain:
                            domains.add(domain)
            except Exception:
                continue
        return domains

    def _is_blocked(self, host):
        if not self.blocked_domains:
            return False
        host = host.lower()
        parts = host.split(".")
        for i in range(len(parts) - 1):
            if ".".join(parts[i:]) in self.blocked_domains:
                return True
        return False

    def _reload_allowlist(self):
        try:
            mtime_ns = os.stat(self.allowlist_path).st_mtime_ns
        except OSError:
            mtime_ns = None
        if mtime_ns == self.allowlist_mtime_ns:
            return

        allowed = set()
        if mtime_ns is not None:
            try:
                with open(self.allowlist_path, errors="ignore") as f:
                    for line in f:
                        value = line.strip().lower()
                        if not value or value.startswith("#"):
                            continue
                        try:
                            parsed = urlsplit(
                                value if "://" in value else "//" + value
                            )
                            domain = (parsed.hostname or "").rstrip(".")
                        except ValueError:
                            continue
                        if domain.startswith("www."):
                            domain = domain[4:]
                        if "." in domain:
                            allowed.add(domain)
            except OSError:
                pass
        self.allowed_domains = allowed
        self.allowlist_mtime_ns = mtime_ns

    def _is_allowed(self, host):
        self._reload_allowlist()
        host = host.lower().rstrip(".")
        parts = host.split(".")
        for i in range(len(parts) - 1):
            if ".".join(parts[i:]) in self.allowed_domains:
                return True
        return False

    def request(self, flow: http.HTTPFlow):
        host = flow.request.pretty_host
        with self.lock:
            self.requests += 1
            self.hosts[host] += 1
            if flow.request.raw_content:
                self.bytes_up += len(flow.request.raw_content)
        if self._is_blocked(host) and not self._is_allowed(host):
            with self.lock:
                self.blocked += 1
                self.blocked_hosts[host] += 1
            flow.response = http.Response.make(
                204, b"", {"Content-Length": "0"}
            )

    def response(self, flow: http.HTTPFlow):
        with self.lock:
            self.responses += 1
            if flow.response is not None:
                self.status_codes[str(flow.response.status_code)] += 1
                if flow.response.raw_content:
                    self.bytes_down += len(flow.response.raw_content)

    def error(self, flow: http.HTTPFlow):
        with self.lock:
            self.errors += 1

    def _snapshot(self):
        with self.lock:
            top = sorted(self.hosts.items(), key=lambda kv: -kv[1])[:5]
            top_blocked = sorted(self.blocked_hosts.items(),
                                 key=lambda kv: -kv[1])[:5]
            return {
                "uptime_s": round(time.time() - self.start_time, 1),
                "requests": self.requests,
                "responses": self.responses,
                "errors": self.errors,
                "blocked": self.blocked,
                "bytes_up": self.bytes_up,
                "bytes_down": self.bytes_down,
                "top_hosts": top,
                "top_blocked": top_blocked,
                "status_codes": dict(self.status_codes),
            }

    def _loop(self):
        while not self._stop.is_set():
            try:
                data = self._snapshot()
                tmp = self.out_path + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(data, f)
                os.replace(tmp, self.out_path)
            except Exception:
                pass
            time.sleep(self.interval)

    def done(self):
        self._stop.set()

addons = [StatsAddon()]
'''


class MitmController(QObject):
    running_changed = pyqtSignal(bool, str)
    log_message = pyqtSignal(str)

    def __init__(self, blocklist, parent=None):
        super().__init__(parent)
        self.blocklist = blocklist
        self._running = False
        self._mitm_pid = None
        self._firefox_pid = None
        self._browser_proc = None
        self._port = 8088
        self._refresh = 30
        self._stats_path = None
        self._addon_path = None
        self._manifest_path = None
        self._last_summary = {}
        self._lock = threading.Lock()
        self._stat_lock = threading.Lock()

    @property
    def running(self):
        return self._running

    @property
    def port(self):
        return self._port

    @port.setter
    def port(self, v):
        self._port = v

    @property
    def refresh(self):
        return self._refresh

    @refresh.setter
    def refresh(self, v):
        self._refresh = v

    def start(self, launch_firefox: bool = True, browser: str = "firefox"):
        if self._running:
            self.log_message.emit("MITM tunnel già in esecuzione.")
            return

        self._port = self._port
        profile_name = f"midnh-mitm-{self._port}"
        profile_dir = Path.home() / ".mozilla" / "firefox" / profile_name
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        stats_path = LOG_DIR / f"midnh-stats-{self._port}.json"
        addon_path = LOG_DIR / f".midnh_addon-{self._port}.py"
        manifest_path = LOG_DIR / f".midnh_manifest-{self._port}.txt"
        self._stats_path = stats_path
        self._addon_path = addon_path
        self._manifest_path = manifest_path

        self._write_addon(addon_path)

        count = self.blocklist.write_manifest(str(manifest_path))
        self.log_message.emit(
            f"Manifest creato: {count} file blocklist."
        )

        self._install_deps()
        self._generate_ca()
        self._create_profile(profile_dir)
        self._import_ca(profile_dir)

        try:
            stats_path.unlink(missing_ok=True)
        except Exception:
            pass

        env = os.environ.copy()
        env["MITM_STATS_FILE"] = str(stats_path)
        env["MITM_STATS_INTERVAL"] = str(self._refresh)
        env["MITM_BLOCKLIST_MANIFEST"] = str(manifest_path)
        env["MITM_ALLOWLIST_FILE"] = str(ALLOWLIST_FILE)

        mitm_log = LOG_DIR / f"midnh-mitm-{self._port}.log"
        try:
            self._mitm_proc = subprocess.Popen(
                [
                    "mitmdump", "--ssl-insecure", "--mode", "regular",
                    "-p", str(self._port),
                    "--set", "termlog_verbosity=warn",
                    "-s", str(addon_path),
                ],
                stderr=subprocess.STDOUT,
                stdout=open(mitm_log, "a"),
                env=env,
                preexec_fn=os.setsid,
            )
        except FileNotFoundError:
            self.log_message.emit(
                "ERRORE: mitmdump non trovato. Installa mitmproxy "
                "(sudo pacman -S mitmproxy)"
            )
            return

        time.sleep(1)
        if self._mitm_proc.poll() is not None:
            self.log_message.emit(
                "ERRORE: mitmdump non è partito. Controlla "
                f"{mitm_log}"
            )
            return

        self._mitm_pid = self._mitm_proc.pid
        self.log_message.emit(
            f"mitmdump avviato (PID {self._mitm_pid}) "
            f"sulla porta {self._port}"
        )

        if launch_firefox:
            self._launch_browser(browser, profile_dir)

        self._running = True
        self.running_changed.emit(True, "MITM Tunnel attivo")

    def stop(self):
        if not self._running:
            return

        self._running = False
        self.running_changed.emit(False, "Arresto MITM Tunnel...")

        if self._browser_proc:
            try:
                os.killpg(os.getpgid(self._browser_proc.pid), signal.SIGTERM)
            except Exception:
                pass
            try:
                self._browser_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.log_message.emit(
                    "Il browser non risponde, forzo la chiusura.")
                try:
                    os.killpg(os.getpgid(self._browser_proc.pid),
                              signal.SIGKILL)
                except Exception:
                    pass
                try:
                    self._browser_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            self._firefox_pid = None
            self._browser_proc = None

        if self._mitm_proc:
            try:
                os.killpg(os.getpgid(self._mitm_proc.pid), signal.SIGTERM)
            except Exception:
                pass
            try:
                self._mitm_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(self._mitm_proc.pid),
                              signal.SIGKILL)
                except Exception:
                    pass
                try:
                    self._mitm_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            self._mitm_pid = None
            self._mitm_proc = None

        if self._stats_path and self._stats_path.exists():
            self._log_final_stats()

        for path in [self._addon_path, self._manifest_path]:
            if path and path.exists():
                try:
                    path.unlink()
                except Exception:
                    pass

        self.log_message.emit("MITM Tunnel fermato.")
        self.running_changed.emit(False, "Inattivo")

    def _install_deps(self):
        missing = []
        if not shutil.which("mitmproxy"):
            missing.append("mitmproxy")
        if not shutil.which("certutil"):
            missing.append("nss")
        if missing:
            self.log_message.emit(
                f"Dipendenze mancanti: {' '.join(missing)}. "
                "Installa: sudo pacman -S mitmproxy nss"
            )

    def _generate_ca(self):
        if CERT_PATH.exists():
            return
        self.log_message.emit("Generazione CA mitmproxy...")
        proc = subprocess.Popen(
            ["mitmdump", "-q", "-p", str(self._port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(3)
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
        if not CERT_PATH.exists():
            self.log_message.emit(
                "ERRORE: CA non generata. Esegui mitmproxy una "
                "volta a mano."
            )

    def _create_profile(self, profile_dir: Path):
        if profile_dir.exists():
            return
        profile_dir.mkdir(parents=True, exist_ok=True)
        user_js = profile_dir / "user.js"
        user_js.write_text(
            f"user_pref(\"network.proxy.type\", 1);\n"
            f"user_pref(\"network.proxy.http\", \"127.0.0.1\");\n"
            f"user_pref(\"network.proxy.http_port\", {self._port});\n"
            f"user_pref(\"network.proxy.ssl\", \"127.0.0.1\");\n"
            f"user_pref(\"network.proxy.ssl_port\", {self._port});\n"
            f"user_pref(\"network.proxy.share_proxy_settings\", true);\n"
            f"user_pref(\"network.proxy.no_proxies_on\", "
            f"\"localhost,127.0.0.1\");\n"
        )
        subprocess.run(
            ["certutil", "-N", "-d", f"sql:{profile_dir}",
             "--empty-password"],
            capture_output=True,
        )

    def _import_ca(self, profile_dir: Path):
        result = subprocess.run(
            ["certutil", "-L", "-d", f"sql:{profile_dir}"],
            capture_output=True, text=True,
        )
        if "mitmproxy" in (result.stdout or ""):
            return
        self.log_message.emit("Importo CA nel profilo Firefox...")
        subprocess.run(
            ["certutil", "-A", "-d", f"sql:{profile_dir}",
             "-n", "mitmproxy CA", "-t", "C,,", "-i", str(CERT_PATH)],
            capture_output=True,
        )

    def _launch_browser(self, browser: str, profile_dir: Path):
        if browser == "chrome":
            cmd = [
                "google-chrome-stable",
                f"--proxy-server=http://127.0.0.1:{self._port}",
                "--user-data-dir=" + str(profile_dir),
            ]
        elif browser == "chromium":
            cmd = [
                "chromium",
                f"--proxy-server=http://127.0.0.1:{self._port}",
                "--user-data-dir=" + str(profile_dir),
            ]
        else:
            cmd = ["firefox", "-profile", str(profile_dir)]

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                preexec_fn=os.setsid,
            )
            self._firefox_pid = proc.pid
            self._browser_proc = proc
            self.log_message.emit(
                f"{browser.capitalize()} avviato (PID {proc.pid})"
            )
        except FileNotFoundError:
            self.log_message.emit(
                f"ERRORE: {browser} non trovato."
            )
        except Exception as e:
            self.log_message.emit(
                f"ERRORE avviando {browser}: {e}"
            )

    def _write_addon(self, path: Path):
        path.write_text(MITM_ADDON_TEMPLATE)

    def _log_final_stats(self):
        try:
            data = json.loads(self._stats_path.read_text())
            self.log_message.emit(
                "=== Riepilogo MITM ==="
            )
            self.log_message.emit(
                f"  Uptime: {data.get('uptime_s', 0):.0f}s"
            )
            self.log_message.emit(
                f"  Richieste: {data.get('requests', 0)}"
            )
            self.log_message.emit(
                f"  Bloccate: {data.get('blocked', 0)}"
            )
            self.log_message.emit(
                f"  Download: {_human(data.get('bytes_down', 0))}"
            )
        except Exception:
            pass

    def get_summary(self) -> dict:
        if not self._running:
            return {}

        s = self._stats_path
        if not s or not s.exists():
            return {
                "requests": 0, "responses": 0, "errors": 0,
                "blocked": 0, "bytes_up": 0, "bytes_down": 0,
                "uptime": 0, "top_hosts": [], "top_blocked": [],
            }

        try:
            with self._stat_lock:
                data = json.loads(s.read_text())
            return {
                "requests": data.get("requests", 0),
                "responses": data.get("responses", 0),
                "errors": data.get("errors", 0),
                "blocked": data.get("blocked", 0),
                "bytes_up": data.get("bytes_up", 0),
                "bytes_down": data.get("bytes_down", 0),
                "uptime": data.get("uptime_s", 0),
                "top_hosts": data.get("top_hosts", []),
                "top_blocked": data.get("top_blocked", []),
            }
        except Exception:
            return {
                "requests": 0, "responses": 0, "errors": 0,
                "blocked": 0, "bytes_up": 0, "bytes_down": 0,
                "uptime": 0, "top_hosts": [], "top_blocked": [],
            }

    def shutdown(self):
        if self._running:
            self.stop()


class MitmTab(QWidget):
    def __init__(self, blocklist, parent=None):
        super().__init__(parent)
        self.blocklist = blocklist
        self._controller = MitmController(blocklist)
        self._controller.running_changed.connect(self._on_status)
        self._controller.log_message.connect(self._log)
        self._settings = QSettings("MIDnH", "MIDnH")

        self._make_ui()
        self._load_settings()
        self._timer = QTimer()
        self._timer.timeout.connect(self._refresh_stats)
        self._timer.start(1000)

    @property
    def controller(self):
        return self._controller

    def _make_ui(self):
        layout = QVBoxLayout(self)

        hdr = QLabel("MITM Tunnel — Proxy HTTPS con Ad Blocking")
        hdr.setFont(QFont("sans-serif", 12, QFont.Weight.Bold))
        layout.addWidget(hdr)

        controls = QHBoxLayout()

        self.btn_start = QPushButton("Avvia MITM Tunnel + Firefox")
        self.btn_start.setMinimumHeight(42)
        self.btn_start.clicked.connect(self._toggle)
        self.btn_start.setStyleSheet(
            "QPushButton{font-weight:bold;background:#2E7D32;color:white;"
            "border-radius:4px;padding:8px 20px;}"
            "QPushButton:hover{background:#388E3C;}"
            "QPushButton:disabled{background:#555;color:#999;}"
        )
        controls.addWidget(self.btn_start)

        g = QGroupBox("Configurazione")
        gl = QGridLayout(g)

        gl.addWidget(QLabel("Porta proxy:"), 0, 0)
        self.sp_port = QSpinBox()
        self.sp_port.setRange(1024, 65535)
        self.sp_port.setValue(8088)
        self.sp_port.valueChanged.connect(
            lambda v: setattr(self._controller, 'port', v)
        )
        self.sp_port.valueChanged.connect(self._save_settings)
        gl.addWidget(self.sp_port, 0, 1)

        gl.addWidget(QLabel("Refresh stats (s):"), 1, 0)
        self.sp_refresh = QSpinBox()
        self.sp_refresh.setRange(5, 120)
        self.sp_refresh.setValue(30)
        self.sp_refresh.valueChanged.connect(
            lambda v: setattr(self._controller, 'refresh', v)
        )
        self.sp_refresh.valueChanged.connect(self._save_settings)
        gl.addWidget(self.sp_refresh, 1, 1)

        gl.addWidget(QLabel("Browser:"), 2, 0)
        self.cb_browser = QComboBox()
        self.cb_browser.addItems(["firefox", "chrome", "chromium"])
        self.cb_browser.currentIndexChanged.connect(self._save_settings)
        gl.addWidget(self.cb_browser, 2, 1)

        controls.addWidget(g)
        layout.addLayout(controls)

        stats_g = QGroupBox("Statistiche MITM")
        gl = QGridLayout(stats_g)
        bold_font = QFont("monospace", 13, QFont.Weight.Bold)

        labels = [
            ("Richieste:", "mitm_requests"),
            ("Risposte:", "mitm_responses"),
            ("Bloccate:", "mitm_blocked"),
            ("Errori:", "mitm_errors"),
            ("Scaricato:", "mitm_bytes_down"),
            ("Inviato:", "mitm_bytes_up"),
            ("Uptime:", "mitm_uptime"),
        ]
        for i, (text, obj_name) in enumerate(labels):
            row, col = divmod(i, 3)
            gl.addWidget(QLabel(text), row * 2, col * 2)
            lbl = QLabel("—")
            lbl.setFont(bold_font)
            lbl.setObjectName(obj_name)
            gl.addWidget(lbl, row * 2 + 1, col * 2)

        layout.addWidget(stats_g)

        g2 = QGroupBox("Top Host / Top Bloccati")
        g2l = QHBoxLayout(g2)
        self.top_hosts = QTextEdit()
        self.top_hosts.setReadOnly(True)
        self.top_hosts.setFont(QFont("monospace", 9))
        self.top_hosts.setMaximumHeight(160)
        self.top_blocked = QTextEdit()
        self.top_blocked.setReadOnly(True)
        self.top_blocked.setFont(QFont("monospace", 9))
        self.top_blocked.setMaximumHeight(160)
        g2l.addWidget(QLabel("Top Hosts:"))
        g2l.addWidget(self.top_hosts)
        g2l.addWidget(QLabel("Top Bloccati:"))
        g2l.addWidget(self.top_blocked)
        layout.addWidget(g2)

        g3 = QGroupBox("Log")
        g3l = QVBoxLayout(g3)
        self.log_edit = QTextEdit()
        self.log_edit.setReadOnly(True)
        self.log_edit.setFont(QFont("monospace", 9))
        self.log_edit.setStyleSheet(
            "QTextEdit{background:#1a1a2e;color:#c0c0c0;}"
        )
        g3l.addWidget(self.log_edit)
        layout.addWidget(g3)

    def _load_settings(self):
        port = self._settings.value("mitm/port", 8088, type=int)
        self.sp_port.setValue(port)
        refresh = self._settings.value("mitm/refresh", 30, type=int)
        self.sp_refresh.setValue(refresh)
        browser = self._settings.value("mitm/browser", "firefox")
        idx = self.cb_browser.findText(browser)
        if idx >= 0:
            self.cb_browser.setCurrentIndex(idx)
        self._controller.port = self.sp_port.value()
        self._controller.refresh = self.sp_refresh.value()

    def _save_settings(self):
        self._settings.setValue("mitm/port", self.sp_port.value())
        self._settings.setValue("mitm/refresh", self.sp_refresh.value())
        self._settings.setValue("mitm/browser", self.cb_browser.currentText())

    def _toggle(self):
        if self._controller.running:
            self._log("Arresto MITM tunnel...")
            self.btn_start.setEnabled(False)
            self._controller.stop()
        else:
            self.btn_start.setEnabled(False)
            self.btn_start.setText("Avvio in corso...")

            urls = self.blocklist.get_active_urls_from_conf()
            if not urls:
                QMessageBox.warning(
                    self, "Attenzione",
                    "Nessuna lista attiva! Configurale nel tab "
                    "'Liste di blocco' e scaricale prima di avviare."
                )
                self.btn_start.setEnabled(True)
                self.btn_start.setText(
                    "Avvia MITM Tunnel + Firefox"
                )
                return

            if not any(TMP_DIR.glob("*")):
                reply = QMessageBox.question(
                    self, "Liste non scaricate",
                    "Le liste non sono ancora state scaricate. "
                    "Scaricarle ora?",
                    QMessageBox.StandardButton.Yes |
                    QMessageBox.StandardButton.No
                )
                if reply == QMessageBox.StandardButton.Yes:
                    self._log("Scaricamento liste prima dell'avvio...")
                    self.blocklist.download_and_parse()
                    QMessageBox.information(
                        self, "Attendere",
                        "Al termine del download, premi di nuovo "
                        "'Avvia MITM Tunnel'."
                    )
                    self.btn_start.setEnabled(True)
                    self.btn_start.setText(
                        "Avvia MITM Tunnel + Firefox"
                    )
                else:
                    self.btn_start.setEnabled(True)
                    self.btn_start.setText(
                        "Avvia MITM Tunnel + Firefox"
                    )
                return

            browser = self.cb_browser.currentText()
            self._log(f"Avvio MITM tunnel sulla porta "
                      f"{self.sp_port.value()} con {browser}...")
            self._controller.start(
                launch_firefox=True,
                browser=browser
            )

    def _on_status(self, running: bool, msg: str):
        self.btn_start.setEnabled(True)
        if running:
            self.btn_start.setText("Ferma MITM Tunnel")
            self.btn_start.setStyleSheet(
                "QPushButton{font-weight:bold;background:#c62828;"
                "color:white;border-radius:4px;padding:8px 20px;}"
                "QPushButton:hover{background:#d32f2f;}"
            )
            self.sp_port.setEnabled(False)
            self.sp_refresh.setEnabled(False)
            self.cb_browser.setEnabled(False)
        else:
            self.btn_start.setText("Avvia MITM Tunnel + Firefox")
            self.btn_start.setStyleSheet(
                "QPushButton{font-weight:bold;background:#2E7D32;"
                "color:white;border-radius:4px;padding:8px 20px;}"
                "QPushButton:hover{background:#388E3C;}"
            )
            self.sp_port.setEnabled(True)
            self.sp_refresh.setEnabled(True)
            self.cb_browser.setEnabled(True)
        self._log(msg)

    def _refresh_stats(self):
        if not self._controller.running:
            return

        s = self._controller.get_summary()
        for obj_name, value in [
            ("mitm_requests", f"{s.get('requests', 0):,}"),
            ("mitm_responses", f"{s.get('responses', 0):,}"),
            ("mitm_blocked", f"{s.get('blocked', 0):,}"),
            ("mitm_errors", f"{s.get('errors', 0):,}"),
            ("mitm_bytes_down", _human(s.get('bytes_down', 0))),
            ("mitm_bytes_up", _human(s.get('bytes_up', 0))),
            ("mitm_uptime", _uptime(s.get('uptime', 0))),
        ]:
            w = self.findChild(QLabel, obj_name)
            if w:
                w.setText(value)

        top = s.get("top_hosts", [])
        self.top_hosts.setText(
            "\n".join(f"  {c:>5}  {h}" for h, c in top) or "  —"
        )
        topb = s.get("top_blocked", [])
        self.top_blocked.setText(
            "\n".join(f"  {c:>5}  {h}" for h, c in topb) or "  —"
        )

    def _log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_edit.append(f"[{ts}] {msg}")

    def shutdown(self):
        self._timer.stop()
        self._controller.shutdown()
