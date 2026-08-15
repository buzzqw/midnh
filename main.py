#!/usr/bin/env python3
"""
MIDnH — Multi-layered Internet Defense & Hosts
Unified desktop application for DNS ad blocking and MITM filtering.
"""

import sys
from pathlib import Path

from PyQt6.QtWidgets import (QApplication, QMainWindow, QTabWidget,
                             QSystemTrayIcon, QMenu)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QIcon, QAction

from . import VERSION
from .styles import apply_dark_theme
from .blocklist import BlocklistEngine
from .dashboard_tab import DashboardTab
from .sources_tab import SourcesTab
from .dns_tab import DnsTab
from .mitm_tab import MitmTab

APP_ICON_PATH = Path(__file__).resolve().parent / "assets" / "midnh-icon.svg"


def app_icon() -> QIcon:
    return QIcon(str(APP_ICON_PATH))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"MIDnH v{VERSION}")
        self.setWindowIcon(app_icon())
        self.setMinimumSize(960, 680)
        self.resize(1050, 750)

        self._engine = BlocklistEngine()
        self._engine.log.connect(self._on_blocklist_log)

        self._tabs = QTabWidget()
        self.setCentralWidget(self._tabs)

        self._dashboard = DashboardTab()
        self._sources = SourcesTab(self._engine)
        self._dns = DnsTab(self._engine)
        self._mitm = MitmTab(self._engine)

        self._dashboard.set_services(
            self._dns,
            self._mitm.controller,
            self._engine,
        )

        self._tabs.addTab(self._dashboard, "Panoramica")
        self._tabs.addTab(self._sources, "Liste di blocco")
        self._tabs.addTab(self._dns, "DNS Server")
        self._tabs.addTab(self._mitm, "MITM Tunnel")

        self._tabs.setTabToolTip(0, "Dashboard con statistiche globali")
        self._tabs.setTabToolTip(1, "Gestisci le liste di blocco (hostsman)")
        self._tabs.setTabToolTip(2, "Avvia/ferma il server DNS locale")
        self._tabs.setTabToolTip(3, "Avvia/ferma il tunnel MITM + browser")

        self._quitting = False
        self._tray = self._make_tray()

    def _on_blocklist_log(self, msg: str):
        pass

    def _make_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return None

        tray = QSystemTrayIcon(self.windowIcon(), self)
        tray.setToolTip(f"MIDnH v{VERSION}")

        menu = QMenu()
        show_action = QAction("Mostra finestra", self)
        show_action.triggered.connect(self._restore_from_tray)
        menu.addAction(show_action)
        menu.addSeparator()
        quit_action = QAction("Ferma tutto ed esci", self)
        quit_action.triggered.connect(self._quit_from_tray)
        menu.addAction(quit_action)

        tray.setContextMenu(menu)
        tray.activated.connect(self._on_tray_activated)
        tray.show()
        return tray

    def _on_tray_activated(self, reason):
        if reason in (QSystemTrayIcon.ActivationReason.Trigger,
                     QSystemTrayIcon.ActivationReason.DoubleClick):
            self._restore_from_tray()

    def _restore_from_tray(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _quit_from_tray(self):
        self._quitting = True
        self.close()

    def closeEvent(self, event):
        if self._tray and not self._quitting:
            event.ignore()
            self.hide()
            self._tray.showMessage(
                "MIDnH",
                "In esecuzione in background. Usa l'icona nella tray "
                "per riaprire o uscire definitivamente.",
                QSystemTrayIcon.MessageIcon.Information,
                3000,
            )
            return

        self._dns.shutdown()
        self._mitm.shutdown()
        if self._tray:
            self._tray.hide()
        event.accept()
        QApplication.instance().quit()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("MIDnH")
    app.setApplicationVersion(VERSION)
    app.setWindowIcon(app_icon())
    app.setQuitOnLastWindowClosed(False)

    apply_dark_theme(app)

    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
