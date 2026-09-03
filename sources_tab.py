import subprocess
import tempfile
import os
import shutil
import re
import shlex
from datetime import datetime
from pathlib import Path

from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                              QPushButton, QListWidget, QListWidgetItem,
                              QTextEdit, QProgressBar, QGroupBox, QMessageBox,
                              QInputDialog, QMenu, QGridLayout, QSizePolicy)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QColor

from .blocklist import (BlocklistEngine, LISTS_CONF, ALLOWLIST_FILE,
                         CUSTOM_FILE, TMP_DIR, BACKUP_DIR,
                         HOSTS_FILE, REDIRECT_IP, flush_dns_cache)

# Blocchi gestiti da MIDnH o dal vecchio hostsman: vengono sempre
# rimossi tutti prima di riscrivere, per evitare accumulo di blocchi
# duplicati su applicazioni ripetute.
HOSTS_BLOCK_RE = re.compile(
    r'#>>> (?:HOSTSMAN|MIDNH) START.*?#>>> (?:HOSTSMAN|MIDNH) '
    r'END(?:\r?\n|$)',
    re.DOTALL
)
HOSTS_HEADER_RE = re.compile(
    r'#>>> (?:HOSTSMAN|MIDNH) START - (.*?) - (\d+) domini'
)


def _strip_managed_blocks(text: str) -> str:
    return HOSTS_BLOCK_RE.sub('', text)


def _read_hosts_status() -> dict:
    try:
        current = Path(HOSTS_FILE).read_text("utf-8", errors="ignore")
    except Exception:
        return {"applied": False, "count": 0, "timestamp": ""}
    m = HOSTS_HEADER_RE.search(current)
    if not m:
        return {"applied": False, "count": 0, "timestamp": ""}
    return {"applied": True, "timestamp": m.group(1), "count": int(m.group(2))}


class SourcesTab(QWidget):
    log_signal = pyqtSignal(str)

    def __init__(self, engine: BlocklistEngine, parent=None):
        super().__init__(parent)
        self.engine = engine
        self._pending_apply = False
        self.engine.allowlist_changed.connect(self._on_allowlist_changed)

        self._make_ui()
        self.refresh_list()
        self._refresh_hosts_status()
        self._sync_applied_hosts_if_needed()

    def _make_ui(self):
        layout = QVBoxLayout(self)

        hdr = QLabel(
            "Gestione liste di blocco\n"
            "☑ per abilitare/disabilitare. Doppio click = modifica URL. "
            "Click destro = menu contestuale."
        )
        hdr.setStyleSheet("color: #aaa;")
        layout.addWidget(hdr)

        self.list_widget = QListWidget()
        self.list_widget.setAlternatingRowColors(True)
        self.list_widget.setMinimumHeight(220)
        self.list_widget.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        self.list_widget.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.list_widget.customContextMenuRequested.connect(self._list_menu)
        self.list_widget.itemDoubleClicked.connect(self._edit_url)
        self.list_widget.itemChanged.connect(self._on_checkbox_toggled)
        layout.addWidget(self.list_widget)

        btns = QHBoxLayout()
        for text, slot in [
            ("+ Aggiungi URL", self._add_list),
            ("- Rimuovi", self._remove_list),
            ("Abilita categoria", self._enable_category),
            ("Disabilita categoria", self._disable_category),
            ("Aggiorna", self.refresh_list),
        ]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            btns.addWidget(b)
        btns.addStretch()
        layout.addLayout(btns)

        actions = QHBoxLayout()
        self.btn_dl = QPushButton("Scarica liste attive")
        self.btn_dl.setMinimumHeight(40)
        self.btn_dl.clicked.connect(self._start_download)
        actions.addWidget(self.btn_dl)

        self.btn_apply = QPushButton("Applica a /etc/hosts (sudo)")
        self.btn_apply.setMinimumHeight(40)
        self.btn_apply.clicked.connect(self._apply_hosts)
        self.btn_apply.setEnabled(False)
        actions.addWidget(self.btn_apply)

        self.btn_both = QPushButton("Scarica + Applica")
        self.btn_both.setMinimumHeight(40)
        self.btn_both.clicked.connect(self._download_and_apply)
        self.btn_both.setStyleSheet(
            "QPushButton{font-weight:bold;background:#2E7D32;color:white;"
            "border-radius:4px;}"
            "QPushButton:hover{background:#388E3C;}"
            "QPushButton:disabled{background:#555;color:#999;}"
        )
        actions.addWidget(self.btn_both)
        layout.addLayout(actions)

        status_row = QHBoxLayout()
        self.lbl_hosts_status = QLabel("Stato /etc/hosts: —")
        self.lbl_hosts_status.setStyleSheet("color: #aaa;")
        status_row.addWidget(self.lbl_hosts_status)
        status_row.addStretch()
        self.btn_quick_unblock = QPushButton("Sblocca navigazione")
        self.btn_quick_unblock.setToolTip(
            "Rimuove i blocchi MIDnH da /etc/hosts e svuota la cache DNS."
        )
        self.btn_quick_unblock.clicked.connect(self._clear_hosts_and_flush)
        self.btn_quick_unblock.setStyleSheet(
            "QPushButton{font-weight:bold;background:#8E5A00;color:white;"
            "border-radius:4px;padding:6px 12px;}"
            "QPushButton:hover{background:#A66A00;}"
            "QPushButton:disabled{background:#555;color:#999;}"
        )
        status_row.addWidget(self.btn_quick_unblock)
        layout.addLayout(status_row)

        self.progress = QProgressBar()
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        editors = QHBoxLayout()

        g1 = QGroupBox("Allowlist (mai bloccati)")
        g1l = QVBoxLayout(g1)
        self.allow_edit = QTextEdit()
        self.allow_edit.setFont(QFont("monospace", 9))
        self.allow_edit.setMaximumHeight(140)
        if ALLOWLIST_FILE.exists():
            self.allow_edit.setPlainText(ALLOWLIST_FILE.read_text("utf-8"))
        g1l.addWidget(self.allow_edit)
        g1btn = QHBoxLayout()
        g1btn.addWidget(QPushButton("Salva", clicked=self._save_allowlist))
        g1btn.addWidget(QPushButton("+ Aggiungi", clicked=self._add_allow_domain))
        g1l.addLayout(g1btn)
        editors.addWidget(g1)

        g2 = QGroupBox("Domini personalizzati")
        g2l = QVBoxLayout(g2)
        self.custom_edit = QTextEdit()
        self.custom_edit.setFont(QFont("monospace", 9))
        self.custom_edit.setMaximumHeight(140)
        if CUSTOM_FILE.exists():
            self.custom_edit.setPlainText(CUSTOM_FILE.read_text("utf-8"))
        g2l.addWidget(self.custom_edit)
        g2btn = QHBoxLayout()
        g2btn.addWidget(QPushButton("Salva", clicked=self._save_custom))
        g2btn.addWidget(QPushButton("+ Aggiungi", clicked=self._add_custom_domain))
        g2l.addLayout(g2btn)
        editors.addWidget(g2)

        layout.addLayout(editors)

        g3 = QGroupBox("Log")
        g3l = QVBoxLayout(g3)
        self.log_edit = QTextEdit()
        self.log_edit.setFont(QFont("monospace", 9))
        self.log_edit.setReadOnly(True)
        self.log_edit.setMinimumHeight(60)
        self.log_edit.setMaximumHeight(95)
        self.log_edit.setStyleSheet("QTextEdit{background:#1a1a2e;color:#c0c0c0;}")
        g3l.addWidget(self.log_edit)
        g3.setMaximumHeight(125)
        layout.addWidget(g3)

        self.log_signal.connect(self._append_log)

    def _append_log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_edit.append(f"[{ts}] {msg}")

    def refresh_list(self):
        try:
            self.list_widget.itemChanged.disconnect(self._on_checkbox_toggled)
        except Exception:
            pass

        self.list_widget.clear()
        catalog = self.engine.catalog
        header_font = QFont(self.list_widget.font())
        header_font.setBold(True)
        last_cat = None

        for entry in catalog:
            cat = entry["category"]
            if cat != last_cat:
                qi = QListWidgetItem(f"  {cat}")
                qi.setFont(header_font)
                qi.setForeground(QColor("#FF9800"))
                qi.setData(Qt.ItemDataRole.UserRole, "")
                qi.setFlags(qi.flags() & ~Qt.ItemFlag.ItemIsSelectable)
                self.list_widget.addItem(qi)
                last_cat = cat

            qi = QListWidgetItem(entry["url"])
            qi.setData(Qt.ItemDataRole.UserRole, entry["id"])
            qi.setFlags(qi.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            qi.setCheckState(
                Qt.CheckState.Checked if entry["enabled"]
                else Qt.CheckState.Unchecked
            )
            qi.setForeground(
                QColor("#66BB6A") if entry["enabled"] else QColor("#888")
            )
            self.list_widget.addItem(qi)

        self.list_widget.itemChanged.connect(self._on_checkbox_toggled)

    def _on_checkbox_toggled(self, item: QListWidgetItem):
        source_id = item.data(Qt.ItemDataRole.UserRole)
        if not source_id:
            return
        self.engine.toggle_source(source_id)
        checked = item.checkState() == Qt.CheckState.Checked
        item.setForeground(QColor("#66BB6A") if checked else QColor("#888"))
        self.log_signal.emit(
            f"{'Attivata' if checked else 'Disattivata'}: {item.text()}"
        )

    def _add_list(self):
        url, ok = QInputDialog.getText(self, "Aggiungi lista",
                                        "URL della blocklist:")
        if ok and url.strip():
            self.engine.add_source(url.strip())
            self.refresh_list()
            self.log_signal.emit(f"Aggiunta: {url.strip()}")

    def _remove_list(self):
        item = self.list_widget.currentItem()
        if not item:
            return
        source_id = item.data(Qt.ItemDataRole.UserRole)
        if not source_id:
            return
        r = QMessageBox.question(self, "Conferma",
                                 f"Rimuovere?\n{item.text()}")
        if r == QMessageBox.StandardButton.Yes:
            self.engine.remove_source(source_id)
            self.refresh_list()
            self.log_signal.emit(f"Rimossa: {item.text()}")

    def _edit_url(self, item: QListWidgetItem):
        source_id = item.data(Qt.ItemDataRole.UserRole)
        if not source_id:
            return
        entry = next((e for e in self.engine.catalog
                      if e["id"] == source_id), None)
        if not entry:
            return
        new, ok = QInputDialog.getText(self, "Modifica URL",
                                        "Nuovo URL:", text=entry["url"])
        if ok and new.strip() and new.strip() != entry["url"]:
            old = entry["url"]
            content = LISTS_CONF.read_text("utf-8")
            content = content.replace(old, new.strip())
            LISTS_CONF.write_text(content, "utf-8")
            self.engine.refresh_catalog()
            self.refresh_list()
            self.log_signal.emit(f"Modificato: {old} → {new.strip()}")

    def _list_menu(self, pos):
        item = self.list_widget.currentItem()
        if not item:
            return
        source_id = item.data(Qt.ItemDataRole.UserRole)
        menu = QMenu()
        a1 = menu.addAction("Abilita categoria")
        a2 = menu.addAction("Disabilita categoria")
        a3 = None
        if source_id:
            a3 = menu.addAction("Testa raggiungibilità")
        action = menu.exec(self.list_widget.viewport().mapToGlobal(pos))
        if action == a1:
            self._enable_category()
        elif action == a2:
            self._disable_category()
        elif a3 and action == a3:
            self._test_reachability(source_id)

    def _test_reachability(self, source_id: str):
        entry = next((e for e in self.engine.catalog
                      if e["id"] == source_id), None)
        if not entry:
            return
        from urllib.request import urlopen, Request
        from urllib.error import URLError
        try:
            req = Request(entry["url"],
                          headers={"User-Agent": "MIDnH/1.0"})
            with urlopen(req, timeout=15) as r:
                size = len(r.read())
            QMessageBox.information(self, "OK",
                                    f"Raggiungibile\n{size:,} byte")
            self.log_signal.emit(f"Test OK: {entry['url']}")
        except Exception as e:
            QMessageBox.warning(self, "Errore", str(e))
            self.log_signal.emit(f"Test FAIL: {entry['url']} — {e}")

    def _find_category_range(self, idx: int) -> tuple:
        cat_start = 0
        for i in range(idx, -1, -1):
            wi = self.list_widget.item(i)
            if wi and wi.data(Qt.ItemDataRole.UserRole) == "":
                cat_start = i
                break
        cat_end = self.list_widget.count()
        for i in range(cat_start + 1, self.list_widget.count()):
            wi = self.list_widget.item(i)
            if wi and wi.data(Qt.ItemDataRole.UserRole) == "":
                cat_end = i
                break
        return cat_start, cat_end

    def _enable_category(self):
        idx = self.list_widget.currentRow()
        if idx < 0:
            return
        cat_start, cat_end = self._find_category_range(idx)
        for i in range(cat_start + 1, cat_end):
            it = self.list_widget.item(i)
            if it and it.data(Qt.ItemDataRole.UserRole):
                if it.checkState() != Qt.CheckState.Checked:
                    it.setCheckState(Qt.CheckState.Checked)
        self.log_signal.emit("Categoria abilitata.")

    def _disable_category(self):
        idx = self.list_widget.currentRow()
        if idx < 0:
            return
        cat_start, cat_end = self._find_category_range(idx)
        for i in range(cat_start + 1, cat_end):
            it = self.list_widget.item(i)
            if it and it.data(Qt.ItemDataRole.UserRole):
                if it.checkState() != Qt.CheckState.Unchecked:
                    it.setCheckState(Qt.CheckState.Unchecked)
        self.log_signal.emit("Categoria disabilitata.")

    def _start_download(self):
        urls = self.engine.get_active_urls_from_conf()
        if not urls:
            QMessageBox.warning(self, "Attenzione",
                                "Nessuna lista attiva!")
            return

        self._busy(True)
        self.engine.progress.connect(self.progress.setValue)
        self.engine.status.connect(
            lambda s: self.log_signal.emit(s))
        self.engine.log.connect(
            lambda s: self.log_signal.emit(s))
        self.engine.finished.connect(self._on_dl_done)
        self.engine.error.connect(self._on_dl_error)

        from PyQt6.QtCore import QTimer
        QTimer.singleShot(50, self.engine.download_and_parse)

    def _on_dl_done(self, data: dict):
        self._busy(False)
        self.btn_apply.setEnabled(data["total"] > 0)
        self.log_signal.emit(
            f"Completato: {data['total']:,} domini | "
            f"OK: {data['ok']} | Fallite: {data['fail']} | "
            f"Allowlist: {data['allowlisted']} | Custom: {data['custom']}"
        )
        QMessageBox.information(
            self, "Download completato",
            f"{data['total']:,} domini unici.\n"
            f"Liste OK: {data['ok']}, Fallite: {data['fail']}"
        )
        if self._pending_apply:
            self._pending_apply = False
            self._apply_hosts()

    def _on_dl_error(self, msg: str):
        self._busy(False)
        self.log_signal.emit(f"ERRORE: {msg}")
        QMessageBox.critical(self, "Errore", msg)

    def _refresh_hosts_status(self):
        status = _read_hosts_status()
        if status["applied"]:
            self.lbl_hosts_status.setText(
                f"Stato /etc/hosts: ATTIVO — {status['count']:,} domini "
                f"bloccati (applicato il {status['timestamp']})"
            )
            self.lbl_hosts_status.setStyleSheet("color: #66BB6A;")
        else:
            self.lbl_hosts_status.setText(
                "Stato /etc/hosts: non applicato (nessun blocco MIDnH attivo)"
            )
            self.lbl_hosts_status.setStyleSheet("color: #aaa;")

    def _clear_hosts_and_flush(self):
        status = _read_hosts_status()
        blocked_count = status["count"] if status["applied"] else 0
        message = (
            f"Rimuovere {blocked_count:,} domini bloccati da {HOSTS_FILE} e "
            "svuotare la cache DNS?\n"
            "Viene creato un backup automatico."
            if status["applied"] else
            "Non ci sono blocchi MIDnH gestiti in /etc/hosts.\n\n"
            "Svuotare comunque la cache DNS?"
        )
        r = QMessageBox.question(
            self, "Sblocca navigazione", message,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        if status["applied"]:
            try:
                current = Path(HOSTS_FILE).read_text(
                    "utf-8", errors="ignore"
                )
            except Exception as e:
                QMessageBox.critical(self, "Errore", str(e))
                return

            bak_name = f"hosts.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            new = _strip_managed_blocks(current)
            tmp = tempfile.NamedTemporaryFile(
                mode="w", suffix=".hosts", delete=False
            )
            tmp.write(new)
            tmp.close()

            ok, out = _run_root_commands([
                ["cp", HOSTS_FILE, str(BACKUP_DIR / bak_name)],
                ["cp", tmp.name, HOSTS_FILE],
            ], flush_dns=True)
            try:
                os.unlink(tmp.name)
            except Exception:
                pass
        else:
            # Anche senza blocchi hosts, una cache DNS precedente puo ancora
            # contenere risposte negative o puntare a un indirizzo bloccato.
            ok, out = flush_dns_cache()

        if ok:
            self.log_signal.emit(
                "Navigazione sbloccata: hosts pulito e cache DNS svuotata."
            )
            QMessageBox.information(
                self, "OK",
                "Blocco hosts rimosso e cache DNS svuotata.\n\n"
                "Se il DNS Server o il MITM Tunnel sono attivi, "
                "possono continuare a filtrare il traffico."
            )
            self._refresh_hosts_status()
        else:
            self.log_signal.emit(f"ERRORE: {out}")
            QMessageBox.critical(self, "Errore", out)

    def _apply_hosts(self):
        parsed = TMP_DIR / "all_parsed.txt"
        if not parsed.exists():
            r = QMessageBox.question(
                self, "Scaricare?",
                "Nessun file domini trovato. Scaricare le liste ora?",
                QMessageBox.StandardButton.Yes |
                QMessageBox.StandardButton.No
            )
            if r == QMessageBox.StandardButton.Yes:
                self._pending_apply = True
                self._start_download()
            return

        r = QMessageBox.question(
            self, "Conferma",
            f"Scrivere {HOSTS_FILE}?\nViene creato backup automatico.",
            QMessageBox.StandardButton.Yes |
            QMessageBox.StandardButton.No
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        domains = self._get_hosts_domains(parsed)
        self._write_hosts(domains)

    def _get_hosts_domains(self, parsed: Path) -> list[str]:
        """Restituisce i domini del file che non sono in allowlist."""
        return sorted({
            d.strip() for d in parsed.read_text("utf-8").splitlines()
            if d.strip() and not self.engine.is_allowed(d.strip())
        })

    def _write_hosts(self, domains: list[str], notify: bool = True):
        try:
            current = Path(HOSTS_FILE).read_text("utf-8", errors="ignore")
        except Exception:
            current = ""

        total = len(domains)

        bak_name = f"hosts.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        new = _strip_managed_blocks(current)

        if new and not new.endswith("\n"):
            new += "\n"

        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        new += f"#>>> MIDNH START - {ts} - {total} domini\n"
        for d in domains:
            new += f"{REDIRECT_IP} {d}\n"
        new += "#>>> MIDNH END\n"

        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".hosts", delete=False
        )
        tmp.write(new)
        tmp.close()

        ok, out = _run_root_commands([
            ["cp", HOSTS_FILE, str(BACKUP_DIR / bak_name)],
            ["cp", tmp.name, HOSTS_FILE],
        ], flush_dns=True)
        try:
            os.unlink(tmp.name)
        except Exception:
            pass

        if ok:
            self.log_signal.emit(
                f"Hosts aggiornato: {total:,} domini bloccati."
            )
            if notify:
                QMessageBox.information(
                    self, "OK", f"Hosts aggiornato! {total:,} domini."
                )
            self._refresh_hosts_status()
        else:
            self.log_signal.emit(f"ERRORE: {out}")
            if notify:
                QMessageBox.critical(self, "Errore", out)

    def _download_and_apply(self):
        urls = self.engine.get_active_urls_from_conf()
        if not urls:
            QMessageBox.warning(self, "Attenzione",
                                "Nessuna lista attiva!")
            return
        r = QMessageBox.question(
            self, "Conferma",
            f"Scaricare {len(urls)} liste e applicare a {HOSTS_FILE}?",
            QMessageBox.StandardButton.Yes |
            QMessageBox.StandardButton.No
        )
        if r != QMessageBox.StandardButton.Yes:
            return
        self._pending_apply = True
        self._start_download()

    def _busy(self, busy: bool):
        for w in [self.btn_dl, self.btn_apply, self.btn_both]:
            w.setEnabled(not busy)
        self.progress.setVisible(busy)
        if not busy:
            self.progress.setValue(0)

    def _save_allowlist(self):
        text = self.allow_edit.toPlainText().strip()
        self.engine.set_allowlist(text.splitlines())
        self._sync_allowlist_editor()
        self.log_signal.emit(
            f"Allowlist salvata ({len(self.engine.get_allowlist())} domini)."
        )

    def _sync_allowlist_editor(self):
        domains = self.engine.get_allowlist()
        text = "# Allowlist - domains never blocked\n"
        text += "\n".join(domains)
        self.allow_edit.setPlainText(text)

    def _on_allowlist_changed(self, count: int):
        self._sync_allowlist_editor()
        self.log_signal.emit(
            f"Allowlist attiva: {count} domini (efficace subito)."
        )
        # Se /etc/hosts e gia attivo, rimuove subito i domini allowlisted
        # anche da quel livello di blocco, non solo dal DNS server.
        parsed = TMP_DIR / "all_parsed.txt"
        if _read_hosts_status()["applied"] and parsed.exists():
            self._sync_applied_hosts(parsed)

    def _sync_applied_hosts(self, parsed: Path):
        domains = self._get_hosts_domains(parsed)
        self._write_hosts(domains, notify=False)

    def _sync_applied_hosts_if_needed(self):
        parsed = TMP_DIR / "all_parsed.txt"
        if not _read_hosts_status()["applied"] or not parsed.exists():
            return
        try:
            current = Path(HOSTS_FILE).read_text("utf-8", errors="ignore")
        except OSError:
            return

        match = HOSTS_BLOCK_RE.search(current)
        if not match:
            return
        applied = set(re.findall(
            r"^0\.0\.0\.0\s+(\S+)", match.group(), re.MULTILINE
        ))
        expected = set(self._get_hosts_domains(parsed))
        if applied != expected:
            self.log_signal.emit(
                "Aggiornamento /etc/hosts per allinearlo alla allowlist..."
            )
            self._write_hosts(sorted(expected), notify=False)

    def _add_allow_domain(self):
        domain, ok = QInputDialog.getText(
            self, "Aggiungi dominio",
            "Dominio da NON bloccare (es. good-tracker.com):"
        )
        if ok and domain.strip():
            cur = self.allow_edit.toPlainText().strip()
            self.allow_edit.setPlainText(
                cur + ("\n" if cur else "") + domain.strip()
            )
            self._save_allowlist()

    def _save_custom(self):
        text = self.custom_edit.toPlainText().strip()
        CUSTOM_FILE.write_text(text + "\n" if text else "", "utf-8")
        self.log_signal.emit(
            f"Domini personalizzati salvati ({len(text.splitlines())})."
        )

    def _add_custom_domain(self):
        domain, ok = QInputDialog.getText(
            self, "Aggiungi dominio",
            "Dominio da bloccare (es. bad-ad.com):"
        )
        if ok and domain.strip():
            cur = self.custom_edit.toPlainText().strip()
            self.custom_edit.setPlainText(
                cur + ("\n" if cur else "") + domain.strip()
            )
            self._save_custom()


def _run_root(cmd: list) -> tuple:
    try:
        if shutil.which("pkexec"):
            r = subprocess.run(
                ["pkexec"] + cmd, capture_output=True,
                text=True, timeout=120
            )
        else:
            r = subprocess.run(
                ["sudo"] + cmd, capture_output=True,
                text=True, timeout=120
            )
        return r.returncode == 0, r.stdout + r.stderr
    except Exception as e:
        return False, str(e)


def _run_root_commands(commands: list[list], flush_dns: bool = False) -> tuple:
    """Esegue piu comandi privilegiati con una sola autenticazione."""
    script = " && ".join(
        " ".join(shlex.quote(str(arg)) for arg in command)
        for command in commands
    )
    if flush_dns:
        script += (
            " && (command -v resolvectl >/dev/null 2>&1 && "
            "resolvectl flush-caches || "
            "command -v systemd-resolve >/dev/null 2>&1 && "
            "systemd-resolve --flush-caches || true)"
        )
    return _run_root(["sh", "-c", script])
