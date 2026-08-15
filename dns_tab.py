import json
import ipaddress
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QPushButton, QComboBox, QSpinBox, QGroupBox,
                              QGridLayout, QTextEdit, QMessageBox, QCheckBox)
from PyQt6.QtWidgets import QInputDialog
from PyQt6.QtCore import Qt, QTimer, QProcess, QSettings
from PyQt6.QtGui import QFont, QColor

from .dns_server import (DnsServer, DNS_PROVIDERS, STATS_DIR,
                         standalone_main as _standalone_main)
from .blocklist import TMP_DIR, ALLOWLIST_FILE, flush_dns_cache


def _get_default_iface() -> str | None:
    try:
        out = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True, text=True, timeout=5
        ).stdout
        m = re.search(r"\bdev (\S+)", out)
        return m.group(1) if m else None
    except Exception:
        return None


def _resolvectl_privileged(args: list) -> tuple:
    sudo_cmd = shutil.which("pkexec") or shutil.which("sudo")
    if not sudo_cmd:
        return False, "né pkexec né sudo trovati"
    try:
        result = subprocess.run(
            [sudo_cmd, "resolvectl"] + args,
            capture_output=True, text=True, timeout=20
        )
        if result.returncode == 0:
            return True, result.stdout.strip()
        return False, (result.stderr or result.stdout).strip()
    except Exception as e:
        return False, str(e)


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


class DnsTab(QWidget):
    def __init__(self, blocklist, parent=None):
        super().__init__(parent)
        self.blocklist = blocklist
        self._server = DnsServer(blocklist)
        self._server.status_changed.connect(self._on_status)
        self._server.log_message.connect(self._log)
        self._sudo_process: QProcess | None = None
        self._sudo_pid = None
        self._sudo_ready = False
        self._mode = "thread"
        self._stats_path = STATS_DIR / "dns-stats.json"
        self._allowlist_dest = STATS_DIR / "dns-allowlist.txt"
        self._reset_session_stats()
        self._settings = QSettings("MIDnH", "MIDnH")
        self._providers = dict(DNS_PROVIDERS)
        self._custom_provider_keys: set[str] = set()
        self._load_custom_providers()
        self._dns_override_iface: str | None = None
        self._dns_override_confirmed = False
        self._dns_override_applied = False
        self.blocklist.allowlist_changed.connect(self._on_allowlist_changed)

        self._make_ui()
        self._load_settings()
        self._timer = QTimer()
        self._timer.timeout.connect(self._refresh_stats)
        self._timer.start(1000)

    def _reset_session_stats(self):
        for path in (self._stats_path, self._server.stats_path):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    @property
    def server(self):
        return self._server

    @property
    def running(self) -> bool:
        return self._is_running()

    def get_summary(self) -> dict:
        if self._mode == "sudo":
            summary = self._read_stats_file()
        else:
            summary = self._server.get_summary()

        provider = self._providers.get(self.cb_provider.currentData(), {})
        summary["upstream_name"] = provider.get("name", "DNS")
        summary["upstream_ip"] = provider.get("ip", "")
        summary["listen_host"] = self.cb_bind.currentText().split(" ")[0]
        summary["listen_port"] = self.sp_port.value()
        return summary

    def _make_ui(self):
        layout = QVBoxLayout(self)

        hdr = QLabel("DNS Server Locale con Ad Blocking")
        hdr.setFont(QFont("sans-serif", 12, QFont.Weight.Bold))
        layout.addWidget(hdr)

        controls = QHBoxLayout()

        self.btn_start = QPushButton("Avvia DNS Server (sudo)")
        self.btn_start.setMinimumHeight(42)
        self.btn_start.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_start.clicked.connect(self._toggle)
        self.btn_start.setStyleSheet(
            "QPushButton{font-weight:bold;background:#2E7D32;color:white;"
            "border:1px solid #66BB6A;border-radius:4px;padding:8px 20px;}"
            "QPushButton:hover{background:#388E3C;}"
            "QPushButton:pressed{background:#1B5E20;border-color:#A5D6A7;}"
            "QPushButton:disabled{background:#555;color:#999;}"
        )
        controls.addWidget(self.btn_start)

        g = QGroupBox("Configurazione")
        gl = QGridLayout(g)

        gl.addWidget(QLabel("DNS Provider:"), 0, 0)
        self.cb_provider = QComboBox()
        for key, info in self._providers.items():
            self.cb_provider.addItem(f"{info['name']} ({info['ip']})", key)
        self.cb_provider.setCurrentText("Cloudflare (1.1.1.1)")
        provider_row = QHBoxLayout()
        provider_row.addWidget(self.cb_provider, 1)
        self.btn_add_dns = QPushButton("+ Aggiungi")
        self.btn_edit_dns = QPushButton("Modifica")
        self.btn_remove_dns = QPushButton("Rimuovi")
        for button in (self.btn_add_dns, self.btn_edit_dns,
                       self.btn_remove_dns):
            provider_row.addWidget(button)
        self.btn_add_dns.clicked.connect(self._add_dns_provider)
        self.btn_edit_dns.clicked.connect(self._edit_dns_provider)
        self.btn_remove_dns.clicked.connect(self._remove_dns_provider)
        gl.addLayout(provider_row, 0, 1)

        gl.addWidget(QLabel("Porta:"), 1, 0)
        self.sp_port = QSpinBox()
        self.sp_port.setRange(53, 65535)
        self.sp_port.setValue(53)
        gl.addWidget(self.sp_port, 1, 1)

        port_hint = QLabel("Porta 53 = standard DNS (richiede sudo).\n"
                           "Porta >= 1024 = no sudo necessario.")
        port_hint.setStyleSheet("color: #888; font-size: 10px;")
        port_hint.setWordWrap(True)
        gl.addWidget(port_hint, 2, 0, 1, 2)

        gl.addWidget(QLabel("Bind address:"), 3, 0)
        self.cb_bind = QComboBox()
        self.cb_bind.addItems(["127.0.0.1 (solo locale)", "0.0.0.0 (LAN)"])
        gl.addWidget(self.cb_bind, 3, 1)

        self.chk_system_dns = QCheckBox(
            "Usa come DNS di sistema (richiede sudo, solo porta 53)")
        self.chk_system_dns.setToolTip(
            "Imposta automaticamente 127.0.0.1 come resolver DNS "
            "dell'interfaccia di rete predefinita (via resolvectl) mentre "
            "il server e attivo, e ripristina il DNS precedente allo stop.")
        gl.addWidget(self.chk_system_dns, 4, 0, 1, 2)

        self.lbl_system_dns_status = QLabel("")
        self.lbl_system_dns_status.setStyleSheet("color: #888; font-size: 10px;")
        self.lbl_system_dns_status.setWordWrap(True)
        gl.addWidget(self.lbl_system_dns_status, 5, 0, 1, 2)

        self.cb_provider.currentIndexChanged.connect(self._save_settings)
        self.cb_provider.currentIndexChanged.connect(self._update_dns_actions)
        self.sp_port.valueChanged.connect(self._save_settings)
        self.sp_port.valueChanged.connect(self._on_port_changed)
        self.cb_bind.currentIndexChanged.connect(self._save_settings)
        self.chk_system_dns.toggled.connect(self._save_settings)
        self._update_dns_actions()

        controls.addWidget(g)
        layout.addLayout(controls)

        self.btn_flush = QPushButton("Flush DNS Cache")
        self.btn_flush.clicked.connect(self._flush_dns)
        controls2 = QHBoxLayout()
        controls2.addWidget(self.btn_flush)
        controls2.addStretch()
        layout.addLayout(controls2)

        stats_g = QGroupBox("Statistiche DNS")
        gl = QGridLayout(stats_g)

        bold_font = QFont("monospace", 13, QFont.Weight.Bold)
        labels = [
            ("Query totali:", "dns_total"),
            ("Bloccate:", "dns_blocked"),
            ("Permesse:", "dns_allowed"),
            ("Blocklist:", "dns_bl_count"),
            ("Velocita:", "dns_speed"),
            ("Uptime:", "dns_uptime"),
            ("Bytes ricevuti:", "dns_bytes_in"),
            ("Bytes inviati:", "dns_bytes_out"),
        ]
        for i, (text, obj_name) in enumerate(labels):
            row, col = divmod(i, 3)
            gl.addWidget(QLabel(text), row * 2, col * 2)
            lbl = QLabel("-")
            lbl.setFont(bold_font)
            lbl.setObjectName(obj_name)
            gl.addWidget(lbl, row * 2 + 1, col * 2)

        layout.addWidget(stats_g)

        g2 = QGroupBox("Query recenti")
        g2l = QVBoxLayout(g2)
        self.recent_edit = QTextEdit()
        self.recent_edit.setReadOnly(True)
        self.recent_edit.setFont(QFont("monospace", 9))
        self.recent_edit.setMaximumHeight(180)
        g2l.addWidget(self.recent_edit)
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
        key = self._settings.value("dns/provider", "cloudflare")
        idx = self.cb_provider.findData(key)
        if idx >= 0:
            self.cb_provider.setCurrentIndex(idx)
        port = self._settings.value("dns/port", 53, type=int)
        self.sp_port.setValue(port)
        bind_idx = self._settings.value("dns/bind_index", 0, type=int)
        if 0 <= bind_idx < self.cb_bind.count():
            self.cb_bind.setCurrentIndex(bind_idx)
        use_system_dns = self._settings.value(
            "dns/use_as_system", False, type=bool)
        self.chk_system_dns.setChecked(use_system_dns)
        self._on_port_changed()

    def _load_custom_providers(self):
        raw = self._settings.value("dns/custom_providers", "{}")
        try:
            providers = json.loads(raw) if isinstance(raw, str) else {}
        except (TypeError, json.JSONDecodeError):
            providers = {}
        if not isinstance(providers, dict):
            return

        for key, info in providers.items():
            if (not isinstance(key, str) or key in self._providers or
                    not isinstance(info, dict)):
                continue
            name = str(info.get("name", "")).strip()
            ip = str(info.get("ip", "")).strip()
            if name and self._valid_dns_ip(ip):
                self._providers[key] = {"name": name, "ip": ip}
                self._custom_provider_keys.add(key)

    def _save_custom_providers(self):
        providers = {
            key: self._providers[key]
            for key in self._custom_provider_keys
            if key in self._providers
        }
        self._settings.setValue(
            "dns/custom_providers", json.dumps(providers, sort_keys=True)
        )

    @staticmethod
    def _valid_dns_ip(value: str) -> bool:
        try:
            ipaddress.IPv4Address(value)
            return True
        except ipaddress.AddressValueError:
            return False

    def _new_dns_key(self, name: str) -> str:
        base = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
        base = base or "dns"
        key = f"custom_{base}"
        suffix = 2
        while key in self._providers:
            key = f"custom_{base}_{suffix}"
            suffix += 1
        return key

    def _dns_dialog_values(self, title: str, name: str = "", ip: str = ""):
        name, ok = QInputDialog.getText(self, title, "Nome:", text=name)
        if not ok or not name.strip():
            return None
        ip, ok = QInputDialog.getText(
            self, title, "Indirizzo IPv4 DNS:", text=ip
        )
        if not ok or not self._valid_dns_ip(ip.strip()):
            QMessageBox.warning(
                self, "DNS non valido", "Inserire un indirizzo IPv4 valido."
            )
            return None
        return name.strip(), ip.strip()

    def _add_dns_provider(self):
        values = self._dns_dialog_values("Aggiungi DNS")
        if not values:
            return
        name, ip = values
        key = self._new_dns_key(name)
        self._providers[key] = {"name": name, "ip": ip}
        self._custom_provider_keys.add(key)
        self.cb_provider.addItem(f"{name} ({ip})", key)
        self.cb_provider.setCurrentIndex(self.cb_provider.count() - 1)
        self._save_custom_providers()
        self._log(f"DNS personalizzato aggiunto: {name} ({ip})")

    def _edit_dns_provider(self):
        key = self.cb_provider.currentData()
        if key not in self._custom_provider_keys:
            return
        current = self._providers[key]
        values = self._dns_dialog_values(
            "Modifica DNS", current["name"], current["ip"]
        )
        if not values:
            return
        name, ip = values
        self._providers[key] = {"name": name, "ip": ip}
        idx = self.cb_provider.currentIndex()
        self.cb_provider.setItemText(idx, f"{name} ({ip})")
        self._save_custom_providers()
        self._save_settings()
        self._log(f"DNS personalizzato modificato: {name} ({ip})")

    def _remove_dns_provider(self):
        key = self.cb_provider.currentData()
        if key not in self._custom_provider_keys:
            return
        name = self._providers[key]["name"]
        answer = QMessageBox.question(
            self, "Rimuovi DNS", f"Rimuovere il DNS personalizzato '{name}'?"
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._custom_provider_keys.discard(key)
        self._providers.pop(key, None)
        self.cb_provider.removeItem(self.cb_provider.currentIndex())
        self._save_custom_providers()
        self._save_settings()
        self._log(f"DNS personalizzato rimosso: {name}")

    def _update_dns_actions(self):
        custom = self.cb_provider.currentData() in self._custom_provider_keys
        running = self._is_running()
        self.btn_add_dns.setEnabled(not running)
        self.btn_edit_dns.setEnabled(custom and not running)
        self.btn_remove_dns.setEnabled(custom and not running)

    def _save_settings(self):
        self._settings.setValue("dns/provider", self.cb_provider.currentData())
        self._settings.setValue("dns/port", self.sp_port.value())
        self._settings.setValue("dns/bind_index", self.cb_bind.currentIndex())
        self._settings.setValue(
            "dns/use_as_system", self.chk_system_dns.isChecked())

    def _on_port_changed(self):
        if not self._is_running():
            self.chk_system_dns.setEnabled(self.sp_port.value() == 53)

    def _get_config(self) -> dict:
        key = self.cb_provider.currentData()
        upstream_ip = self._providers[key]["ip"]
        port = self.sp_port.value()
        bind_host = "127.0.0.1" if self.cb_bind.currentIndex() == 0 else "0.0.0.0"
        return {
            "upstream_ip": upstream_ip,
            "upstream_key": key,
            "port": port,
            "bind_host": bind_host,
        }

    def _needs_sudo(self) -> bool:
        return self.sp_port.value() < 1024

    def _toggle(self):
        if self._is_running():
            self._stop_server()
        else:
            self._start_server()

    def _is_running(self) -> bool:
        if self._mode == "sudo":
            return (self._sudo_process is not None and
                    self._sudo_process.state() != QProcess.ProcessState.NotRunning)
        return self._server.running

    def _start_server(self):
        cfg = self._get_config()
        self._log(f"Avvio DNS server su {cfg['bind_host']}:{cfg['port']} "
                  f"(upstream: {cfg['upstream_ip']})")

        if self._needs_sudo():
            self._start_sudo(cfg)
        else:
            self._start_thread(cfg)

    def _start_sudo(self, cfg: dict):
        self._mode = "sudo"
        self._dns_override_applied = False
        self.btn_start.setEnabled(False)
        self.btn_start.setText("Richiedo sudo...")

        blocklist_file = STATS_DIR / "dns-blocklist.txt"
        parsed = TMP_DIR / "all_parsed.txt"
        if parsed.exists():
            blocklist_file.write_text(parsed.read_text())
        else:
            self._log("Nessuna blocklist scaricata. Esegui 'Scarica liste' "
                      "nel tab Liste di blocco prima di avviare.")
            self.btn_start.setEnabled(True)
            self.btn_start.setText("Avvia DNS Server (sudo)")
            return

        self._sync_allowlist_file()

        python_exe = sys.executable
        script = Path(__file__).resolve()

        args = [
            python_exe, "-u", "-c",
            f"import sys; sys.path.insert(0, '{script.parent.parent}'); "
            f"from midnh.dns_server import standalone_main; standalone_main()",
            "--port", str(cfg["port"]),
            "--host", cfg["bind_host"],
            "--upstream", cfg["upstream_ip"],
            "--upstream-key", cfg["upstream_key"],
            "--blocklist-file", str(blocklist_file),
            "--allowlist-file", str(self._allowlist_dest),
            "--stats-file", str(self._stats_path),
        ]

        want_system_dns = self.chk_system_dns.isChecked() and cfg["port"] == 53
        if want_system_dns:
            iface = _get_default_iface()
            if iface:
                args += ["--system-dns-iface", iface]
                self._dns_override_iface = iface
                self._dns_override_confirmed = False
                self._set_system_dns_status(
                    f"DNS di sistema: applicazione in corso su '{iface}'...",
                    "#e0a030")
            else:
                self._log("Impossibile determinare l'interfaccia di rete "
                          "predefinita; DNS di sistema non impostato.")
                self._set_system_dns_status(
                    "DNS di sistema: interfaccia non trovata", "#f44336")
        else:
            self._set_system_dns_status("", "#888")

        sudo_cmd = shutil.which("pkexec") or shutil.which("sudo")
        if not sudo_cmd:
            self._log("ERRORE: né pkexec né sudo trovati.")
            self._set_running_ui(False)
            return

        self._log(f"Comando: {sudo_cmd} {' '.join(args[:3])}...")

        self._sudo_process = QProcess(self)
        self._sudo_process.setProcessChannelMode(
            QProcess.ProcessChannelMode.MergedChannels
        )
        self._sudo_process.readyReadStandardOutput.connect(
            self._on_sudo_output
        )
        self._sudo_process.errorOccurred.connect(self._on_sudo_error)
        self._sudo_process.finished.connect(self._on_sudo_finished)

        full_cmd = [sudo_cmd] + args
        self._sudo_process.start(full_cmd[0], full_cmd[1:])

        if not self._sudo_process.waitForStarted(5000):
            self._log("ERRORE: il processo sudo non si e avviato.")
            self._sudo_process = None
            self._set_running_ui(False)
            return

        self._sudo_ready = False
        self.btn_start.setText("Avvio DNS server...")
        self._log("Autorizzazione ottenuta; attendo il bind della porta...")

    def _start_thread(self, cfg: dict):
        self._mode = "thread"
        self._server.upstream_key = cfg["upstream_key"]
        self._server.upstream_ip = cfg["upstream_ip"]
        self._server.set_port(cfg["port"])
        self._server._dns_host = cfg["bind_host"]
        self.btn_start.setEnabled(False)
        self.btn_start.setText("Avvio in corso...")
        self._server.start()

    def _stop_server(self):
        self._log("Arresto DNS server...")
        self.btn_start.setEnabled(False)

        if self._mode == "sudo" and self._sudo_process:
            self._sudo_process.terminate()
            if not self._sudo_process.waitForFinished(3000):
                self._log("Il server non risponde, forzo la chiusura "
                          "(il DNS di sistema verra ripristinato a parte).")
                self._sudo_process.kill()
                self._sudo_process.waitForFinished(2000)
            self._sudo_process = None

        elif self._mode == "thread":
            self._server.stop()
            self._server.wait(3000)

        self._ensure_system_dns_reverted()
        self._set_running_ui(False)
        self._log("DNS server fermato.")

    def _on_sudo_output(self):
        if self._sudo_process:
            data = self._sudo_process.readAllStandardOutput()
            text = bytes(data).decode("utf-8", errors="replace").strip()
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                if line.startswith("DNS server in ascolto"):
                    self._sudo_ready = True
                    self._set_running_ui(True)
                    self._log("DNS server avviato con privilegi root.")
                elif line.startswith("SYSTEM_DNS_OK:"):
                    iface = line.split(":", 1)[1]
                    self._dns_override_applied = True
                    self._set_system_dns_status(
                        f"DNS di sistema: attivo su '{iface}'", "#4caf50")
                elif line.startswith("SYSTEM_DNS_FAIL:"):
                    reason = line.split(":", 1)[1]
                    self._dns_override_iface = None
                    self._dns_override_applied = False
                    self._set_system_dns_status(
                        f"DNS di sistema: errore — {reason}", "#f44336")
                elif line.startswith("SYSTEM_DNS_DOMAIN_WARN:"):
                    self._log("Avviso: impostazione dominio DNS fallita "
                              f"({line.split(':', 1)[1]}); il DNS resta "
                              "comunque puntato al server locale.")
                elif line.startswith("SYSTEM_DNS_REVERTED:"):
                    iface = line.split(":", 1)[1]
                    self._dns_override_confirmed = True
                    self._dns_override_iface = None
                    self._dns_override_applied = False
                    self._set_system_dns_status(
                        f"DNS di sistema: ripristinato per '{iface}'", "#888")
                elif line.startswith("SYSTEM_DNS_REVERT_FAIL:"):
                    reason = line.split(":", 1)[1]
                    self._set_system_dns_status(
                        f"DNS di sistema: ripristino fallito — {reason}",
                        "#f44336")
                else:
                    self._log(line)

    def _on_sudo_error(self, error):
        self._log(f"ERRORE processo DNS: {error.name}")

    def _on_sudo_finished(self, exit_code, exit_status):
        self._on_sudo_output()
        self._sudo_process = None
        self._set_running_ui(False)
        if not self._sudo_ready and exit_code == 0:
            self._log("ERRORE: il DNS si e chiuso prima di diventare attivo "
                      "(porta gia in uso o bind fallito).")
        else:
            self._log(f"Processo DNS terminato (exit code: {exit_code}).")
        self._sudo_ready = False

    def _ensure_system_dns_reverted(self):
        """Fallback: se il processo privilegiato non ha confermato il
        ripristino da solo (es. e stato forzato con SIGKILL), lo rifacciamo
        qui — richiede un'ulteriore autenticazione sudo, ma capita solo
        nel caso anomalo di arresto non pulito."""
        iface = self._dns_override_iface
        if not iface or self._dns_override_confirmed or not self._dns_override_applied:
            return
        self._dns_override_iface = None
        self._dns_override_applied = False
        ok, msg = _resolvectl_privileged(["revert", iface])
        if ok:
            self._log(f"DNS di sistema ripristinato per '{iface}' "
                      "(fallback).")
            self._set_system_dns_status(
                f"DNS di sistema: ripristinato per '{iface}'", "#888")
        else:
            self._log(f"Ripristino DNS di sistema fallito per "
                      f"'{iface}': {msg}")
            self._set_system_dns_status(
                f"DNS di sistema: ripristino fallito — {msg}", "#f44336")

    def _set_system_dns_status(self, text: str, color: str):
        self.lbl_system_dns_status.setText(text)
        self.lbl_system_dns_status.setStyleSheet(
            f"color: {color}; font-size: 10px;")

    def _set_running_ui(self, running: bool):
        self.btn_start.setEnabled(True)
        if running:
            self.btn_start.setText("Ferma DNS Server")
            self.btn_start.setStyleSheet(
                "QPushButton{font-weight:bold;background:#c62828;"
                "color:white;border:1px solid #EF9A9A;border-radius:4px;"
                "padding:8px 20px;}"
                "QPushButton:hover{background:#d32f2f;}"
                "QPushButton:pressed{background:#8E0000;border-color:#FFCDD2;}"
            )
            self.sp_port.setEnabled(False)
            self.cb_provider.setEnabled(False)
            self.cb_bind.setEnabled(False)
            self.chk_system_dns.setEnabled(False)
            self._update_dns_actions()
        else:
            self.btn_start.setText("Avvia DNS Server (sudo)"
                                   if self._needs_sudo()
                                   else "Avvia DNS Server")
            self.btn_start.setStyleSheet(
                "QPushButton{font-weight:bold;background:#2E7D32;"
                "color:white;border:1px solid #66BB6A;border-radius:4px;"
                "padding:8px 20px;}"
                "QPushButton:hover{background:#388E3C;}"
                "QPushButton:pressed{background:#1B5E20;border-color:#A5D6A7;}"
            )
            self.sp_port.setEnabled(True)
            self.cb_provider.setEnabled(True)
            self.cb_bind.setEnabled(True)
            self.chk_system_dns.setEnabled(self.sp_port.value() == 53)
            self._update_dns_actions()

    def _on_status(self, running: bool, msg: str):
        self._set_running_ui(running)
        self._log(msg)

    def _sync_allowlist_file(self):
        try:
            content = ALLOWLIST_FILE.read_text("utf-8") \
                if ALLOWLIST_FILE.exists() else ""
            tmp = self._allowlist_dest.with_suffix(".tmp")
            tmp.write_text(content, "utf-8")
            os.replace(tmp, self._allowlist_dest)
        except OSError as e:
            self._log(f"ERRORE aggiornamento allowlist DNS: {e}")

    def _on_allowlist_changed(self, count: int):
        self._sync_allowlist_file()
        if self._mode == "sudo" and self._is_running():
            self._log(f"Allowlist DNS aggiornata: {count} domini (efficace subito).")

    def _refresh_stats(self):
        if not self._is_running():
            return

        s = {}
        if self._mode == "sudo":
            s = self._read_stats_file()
        else:
            s = self._server.get_summary()

        if not s:
            return

        for obj_name, value in [
            ("dns_total", f"{s.get('total_queries', 0):,}"),
            ("dns_blocked", f"{s.get('blocked_queries', 0):,}"),
            ("dns_allowed", f"{s.get('allowed_queries', 0):,}"),
            ("dns_bl_count", f"{s.get('blocklist_count', 0):,}"),
            ("dns_speed", f"{s.get('speed', 0):.1f} B/s"),
            ("dns_uptime", _uptime(s.get('uptime', 0))),
            ("dns_bytes_in", _human(s.get('bytes_received', 0))),
            ("dns_bytes_out", _human(s.get('bytes_sent', 0))),
        ]:
            w = self.findChild(QLabel, obj_name)
            if w:
                w.setText(value)

        recent = s.get("recent", [])
        lines = []
        for r in recent[:15]:
            icon = "BLK" if r["blocked"] else "OK "
            color = "#f44336" if r["blocked"] else "#4caf50"
            try:
                ts = datetime.fromtimestamp(r["timestamp"]).strftime(
                    "%H:%M:%S"
                )
            except Exception:
                ts = "--:--:--"
            lines.append(
                f'<span style="color:{color}">[{icon}]</span> '
                f'{ts}  {r["domain"][:55]}  '
                f'<span style="color:#888">{r["client"]}</span>'
            )
        self.recent_edit.setHtml("<br>".join(lines))

    def _read_stats_file(self) -> dict:
        p = self._stats_path
        if not p.exists():
            return {}
        try:
            with open(p) as f:
                return json.load(f)
        except Exception:
            return {}

    def _flush_dns(self):
        ok, cmd = flush_dns_cache()
        if ok:
            self._log(f"Flush DNS: {cmd} OK")
            QMessageBox.information(self, "OK", "Cache DNS svuotata.")
        else:
            QMessageBox.warning(
                self, "Errore",
                "Flush DNS fallito.\n"
                "Prova: resolvectl flush-caches"
            )

    def _log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_edit.append(f"[{ts}] {msg}")

    def shutdown(self):
        self._timer.stop()
        if self._mode == "sudo" and self._sudo_process:
            self._sudo_process.terminate()
            if not self._sudo_process.waitForFinished(3000):
                self._sudo_process.kill()
                self._sudo_process.waitForFinished(2000)
            self._sudo_process = None
        elif self._server.running:
            self._server.shutdown()
        self._ensure_system_dns_reverted()
