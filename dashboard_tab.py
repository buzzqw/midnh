from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QGroupBox,
                              QGridLayout, QLabel, QProgressBar, QTextEdit,
                              QPushButton, QFrame, QListWidget,
                              QListWidgetItem)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QColor, QPalette
import time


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


class DashboardTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._dns_server = None
        self._mitm_controller = None
        self._blocklist = None

        self._make_ui()
        self._timer = QTimer()
        self._timer.timeout.connect(self._refresh)
        self._timer.start(1000)

    def set_services(self, dns_server, mitm_controller, blocklist):
        self._dns_server = dns_server
        self._mitm_controller = mitm_controller
        self._blocklist = blocklist

    def _make_ui(self):
        layout = QVBoxLayout(self)

        title = QLabel("MIDnH Dashboard")
        title.setFont(QFont("sans-serif", 16, QFont.Weight.Bold))
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(title)

        status_row = QHBoxLayout()
        self._dns_status = self._make_status_box("DNS Server")
        self._mitm_status = self._make_status_box("MITM Tunnel")
        status_row.addWidget(self._dns_status)
        status_row.addWidget(self._mitm_status)
        layout.addLayout(status_row)

        g = QGroupBox("Statistiche globali")
        gl = QGridLayout(g)
        gl.setSpacing(8)

        labels = [
            ("Domini in blocklist:", self._lbl("blocklist_count")),
            ("Liste attive:", self._lbl("active_lists")),
            ("Query totali:", self._lbl("total_queries")),
            ("Bloccate:", self._lbl("blocked_queries")),
            ("Permesse:", self._lbl("allowed_queries")),
            ("Velocità:", self._lbl("speed")),
            ("Uptime:", self._lbl("uptime")),
            ("Bytes scaricati:", self._lbl("bytes_down")),
            ("Bytes inviati:", self._lbl("bytes_up")),
        ]

        bold_font = QFont("monospace", 12, QFont.Weight.Bold)
        for i, (label_text, value_widget) in enumerate(labels):
            row, col = divmod(i, 3)
            lbl = QLabel(label_text)
            lbl.setStyleSheet("color: #aaa;")
            gl.addWidget(lbl, row * 2, col * 2)
            value_widget.setFont(bold_font)
            gl.addWidget(value_widget, row * 2 + 1, col * 2)

        self._dns_stats_group = g
        layout.addWidget(g)

        g2 = QGroupBox("Top Host / Top Bloccati")
        g2l = QGridLayout(g2)
        g2l.setColumnStretch(0, 1)
        g2l.setColumnStretch(1, 1)
        self._top_hosts = QTextEdit()
        self._top_hosts.setReadOnly(True)
        self._top_hosts.setFont(QFont("monospace", 9))
        self._top_hosts.setMaximumHeight(160)
        self._top_blocked = QListWidget()
        self._top_blocked.setFont(QFont("monospace", 9))
        self._top_blocked.setMaximumHeight(160)
        self._top_blocked_entries = None
        self._top_blocked.currentItemChanged.connect(
            lambda current, previous: self._allow_blocked_btn.setEnabled(
                current is not None and self._blocklist is not None
            )
        )

        g2l.addWidget(QLabel("Top Hosts:"), 0, 0)
        g2l.addWidget(QLabel("Top Bloccati:"), 0, 1)
        g2l.addWidget(self._top_hosts, 1, 0)
        g2l.addWidget(self._top_blocked, 1, 1)
        self._allow_blocked_btn = QPushButton(
            "Aggiungi selezionato in allowlist"
        )
        self._allow_blocked_btn.setEnabled(False)
        self._allow_blocked_btn.clicked.connect(self._allow_selected_blocked)
        g2l.addWidget(
            self._allow_blocked_btn, 2, 1, Qt.AlignmentFlag.AlignCenter
        )
        layout.addWidget(g2)

        layout.addStretch()

    def _make_status_box(self, name: str) -> QGroupBox:
        g = QGroupBox(name)
        ly = QVBoxLayout(g)
        led = QWidget()
        led.setFixedSize(16, 16)
        led.setStyleSheet("background: #555; border-radius: 8px;")
        self._set_led(led, False)
        led.setObjectName(f"_led_{name.replace(' ', '_').lower()}")
        self.__dict__[f"_led_{name.replace(' ', '_').lower()}"] = led
        ly.addWidget(led)
        self.__dict__[f"_status_{name.replace(' ', '_').lower()}"] = \
            QLabel("Inattivo")
        ly.addWidget(self.__dict__[f"_status_{name.replace(' ', '_').lower()}"])
        return g

    @staticmethod
    def _lbl(name: str) -> QLabel:
        lbl = QLabel("—")
        lbl.setObjectName(name)
        return lbl

    def _set_led(self, widget, on: bool):
        if on:
            widget.setStyleSheet("background: #4caf50; border-radius: 8px;")
        else:
            widget.setStyleSheet("background: #555; border-radius: 8px;")

    def _find_label(self, name: str) -> QLabel:
        return self.findChild(QLabel, name)

    def _allow_selected_blocked(self):
        item = self._top_blocked.currentItem()
        if not item or not self._blocklist:
            return
        domain = item.data(Qt.ItemDataRole.UserRole)
        if domain and self._blocklist.add_allow(domain):
            self._allow_blocked_btn.setEnabled(False)
            item.setText(item.text() + "  [allowlist]")

    def _refresh(self):
        dns = None
        mitm = None
        if self._dns_server and self._dns_server.running:
            dns = self._dns_server.get_summary()
        if self._mitm_controller and self._mitm_controller.running:
            mitm = self._mitm_controller.get_summary()

        led_dns = self.findChild(QWidget, "_led_dns_server")
        if led_dns:
            self._set_led(led_dns, dns is not None)
        status_dns = self.__dict__.get("_status_dns_server")
        if status_dns:
            if dns:
                upstream = dns.get("upstream_name", "DNS")
                upstream_ip = dns.get("upstream_ip", "")
                endpoint = f"{upstream} ({upstream_ip})" if upstream_ip \
                    else upstream
                status_dns.setText(
                    f"Attivo — {endpoint} | "
                    f"{dns.get('total_queries', 0)} query | "
                    f"{dns.get('blocked_queries', 0)} bloccate")
            else:
                status_dns.setText("Inattivo")

        led_mitm = self.findChild(QWidget, "_led_mitm_tunnel")
        if led_mitm:
            self._set_led(led_mitm, mitm is not None)
        status_mitm = self.__dict__.get("_status_mitm_tunnel")
        if status_mitm:
            if mitm:
                status_mitm.setText(
                    f"Attivo — {mitm.get('requests', 0)} richieste | "
                    f"{mitm.get('blocked', 0)} bloccate")
            else:
                status_mitm.setText("Inattivo")

        combined = {}
        if dns:
            combined = dns
        if mitm:
            for k, v in mitm.items():
                if k in ("total_queries", "blocked_queries"):
                    combined[k] = combined.get(k, 0) + v
                elif k not in combined:
                    combined[k] = v

        blocklist_count = self._blocklist.count if self._blocklist else 0

        for name, value in [
            ("blocklist_count", f"{blocklist_count:,}"),
            ("active_lists", str(len(self._blocklist.active_urls) if self._blocklist else 0)),
            ("total_queries", f"{combined.get('total_queries', 0):,}"),
            ("blocked_queries", f"{combined.get('blocked_queries', 0):,}"),
            ("allowed_queries", f"{combined.get('allowed_queries', 0):,}"),
            ("speed", f"{combined.get('speed', 0):.1f} B/s"),
            ("uptime", _uptime(combined.get('uptime', 0))),
            ("bytes_down", _human(combined.get('bytes_down', 0) or combined.get('bytes_received', 0))),
            ("bytes_up", _human(combined.get('bytes_up', 0) or combined.get('bytes_sent', 0))),
        ]:
            w = self._find_label(name)
            if w:
                w.setText(value)

        if dns:
            top = dns.get("top_hosts", [])
            self._top_hosts.setText(
                "\n".join(f"  {c:>5}  {h}" for h, c in top) or "  —")
            topb = dns.get("top_blocked", [])
            self._set_top_blocked(topb)
        elif mitm:
            top = mitm.get("top_hosts", [])
            self._top_hosts.setText(
                "\n".join(f"  {c:>5}  {h}" for h, c in top) or "  —")
            topb = mitm.get("top_blocked", [])
            self._set_top_blocked(topb)

    def _set_top_blocked(self, entries):
        entries = list(entries)
        if self._blocklist:
            entries = [
                (domain, count) for domain, count in entries
                if not self._blocklist.is_allowed(domain)
            ]
        if entries == self._top_blocked_entries:
            return
        self._top_blocked_entries = entries
        self._top_blocked.clear()
        for domain, count in entries:
            item = QListWidgetItem(f"{count:>5}  {domain}")
            item.setData(Qt.ItemDataRole.UserRole, domain)
            self._top_blocked.addItem(item)
        self._allow_blocked_btn.setEnabled(
            self._top_blocked.currentItem() is not None and
            self._blocklist is not None
        )
