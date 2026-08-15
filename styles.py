from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QPalette

DARK_PALETTE = QPalette()
DARK_PALETTE.setColor(QPalette.ColorRole.Window, QColor(40, 40, 45))
DARK_PALETTE.setColor(QPalette.ColorRole.WindowText, QColor(220, 220, 220))
DARK_PALETTE.setColor(QPalette.ColorRole.Base, QColor(30, 30, 35))
DARK_PALETTE.setColor(QPalette.ColorRole.AlternateBase, QColor(50, 50, 55))
DARK_PALETTE.setColor(QPalette.ColorRole.Text, QColor(220, 220, 220))
DARK_PALETTE.setColor(QPalette.ColorRole.Button, QColor(55, 55, 60))
DARK_PALETTE.setColor(QPalette.ColorRole.ButtonText, QColor(220, 220, 220))
DARK_PALETTE.setColor(QPalette.ColorRole.BrightText, QColor(255, 80, 80))
DARK_PALETTE.setColor(QPalette.ColorRole.Link, QColor(42, 130, 218))
DARK_PALETTE.setColor(QPalette.ColorRole.Highlight, QColor(42, 130, 218))
DARK_PALETTE.setColor(QPalette.ColorRole.HighlightedText, QColor(255, 255, 255))
DARK_PALETTE.setColor(QPalette.ColorRole.PlaceholderText, QColor(130, 130, 135))


def apply_dark_theme(app):
    app.setStyle("Fusion")
    app.setPalette(DARK_PALETTE)

    app.setStyleSheet("""
        QToolTip {
            background-color: #2a2a2f;
            color: #dcdcdc;
            border: 1px solid #555;
            padding: 4px;
        }
        QGroupBox {
            font-weight: bold;
            border: 1px solid #555;
            border-radius: 4px;
            margin-top: 1ex;
            padding-top: 1ex;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 10px;
            padding: 0 5px;
            color: #aaa;
        }
        QProgressBar {
            border: 1px solid #555;
            border-radius: 3px;
            text-align: center;
        }
        QProgressBar::chunk {
            background-color: #2E7D32;
            border-radius: 2px;
        }
        QTabWidget::pane {
            border: 1px solid #555;
        }
        QTabBar::tab {
            padding: 6px 16px;
            margin-right: 2px;
        }
        QTabBar::tab:selected {
            background: #3a3a40;
            border-bottom: 2px solid #2A82DA;
        }
        QListWidget {
            alternate-background-color: #2e2e33;
        }
        QListWidget::item:selected {
            background-color: #2A82DA;
        }
        QTextEdit, QPlainTextEdit {
            background-color: #1a1a2e;
            color: #c0c0c0;
            border: 1px solid #555;
            border-radius: 3px;
        }
        QSpinBox, QComboBox {
            background-color: #3a3a40;
            color: #dcdcdc;
            border: 1px solid #555;
            border-radius: 3px;
            padding: 3px 6px;
        }
        QPushButton {
            padding: 5px 14px;
            border-radius: 3px;
        }
        QPushButton:hover {
            background-color: #555;
        }
        QPushButton:pressed {
            background-color: #444;
        }
        QPushButton:disabled {
            color: #777;
        }
        QCheckBox::indicator {
            width: 16px;
            height: 16px;
        }
        QCheckBox::indicator:unchecked {
            border: 1px solid #777;
            border-radius: 2px;
            background: #3a3a40;
        }
        QCheckBox::indicator:checked {
            border: 1px solid #4caf50;
            border-radius: 2px;
            background: #4caf50;
        }
        QStatusBar {
            background: #2a2a2f;
            color: #aaa;
            border-top: 1px solid #555;
        }
        QScrollBar:vertical {
            background: #2a2a2f;
            width: 10px;
        }
        QScrollBar::handle:vertical {
            background: #555;
            border-radius: 4px;
            min-height: 20px;
        }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
            height: 0px;
        }
    """)
