"""QApplication bootstrap for Linux Wayland/X11 and DPI-aware Qt Widgets."""

import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import QApplication

from network_diagnostic.gui.main_window import MainWindow
from network_diagnostic.gui.resources import icon, load_theme, palette


def create_application(argv=None) -> QApplication:
    """Create and style QApplication without forcing a display platform."""
    QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    application = QApplication.instance()
    if application is None:
        arguments = sys.argv
        if argv is not None:
            arguments = argv
        application = QApplication(arguments)
    application.setApplicationName("Netrivux")
    application.setApplicationDisplayName("Netrivux")
    application.setOrganizationName("NetworkDiagnosticTool")
    application.setWindowIcon(icon("app"))
    application.setStyle("Fusion")
    application.setPalette(palette())
    application.setStyleSheet(load_theme())
    font = QFontDatabase.systemFont(QFontDatabase.GeneralFont)
    if font.pointSize() > 0 and font.pointSize() < 10:
        font.setPointSize(10)
    application.setFont(font)
    return application


def main(argv=None) -> int:
    application = create_application(argv)
    window = MainWindow()
    window.show()
    return application.exec_()
