"""Trusted local resources and shared visual constants for Netrivux."""

from pathlib import Path

from PySide6.QtCore import QFile, QIODevice
from PySide6.QtGui import QColor, QIcon, QPalette

NEON_GREEN = "#39FF14"
EMERALD_GREEN = "#00D96F"
BACKGROUND = "#050B08"
SURFACE = "#0D1813"
ELEVATED_SURFACE = "#14251C"
BORDER = "#28513A"
PRIMARY_TEXT = "#E4EDE6"
SECONDARY_TEXT = "#89998D"
DANGER = "#FF4545"
WARNING = "#FFB020"
INFO = "#45B7FF"

RESOURCE_ROOT = Path(__file__).resolve().parent / "resources"


def resource_path(name: str) -> str:
    """Return one fixed, package-owned resource path without remote resolution."""
    path = RESOURCE_ROOT.joinpath(name)
    if not path.is_file() or RESOURCE_ROOT not in path.resolve().parents:
        raise FileNotFoundError("missing Netrivux package resource")
    return str(path)


def icon(name: str) -> QIcon:
    """Load only a named SVG shipped in the Netrivux package."""
    return QIcon(resource_path("icons/" + name + ".svg"))


def palette() -> QPalette:
    """Create an accessible dark palette for standard and custom widgets."""
    result = QPalette()
    result.setColor(QPalette.Window, QColor(BACKGROUND))
    result.setColor(QPalette.WindowText, QColor(PRIMARY_TEXT))
    result.setColor(QPalette.Base, QColor(SURFACE))
    result.setColor(QPalette.AlternateBase, QColor(ELEVATED_SURFACE))
    result.setColor(QPalette.Text, QColor(PRIMARY_TEXT))
    result.setColor(QPalette.Button, QColor(SURFACE))
    result.setColor(QPalette.ButtonText, QColor(PRIMARY_TEXT))
    result.setColor(QPalette.Highlight, QColor(EMERALD_GREEN))
    result.setColor(QPalette.HighlightedText, QColor(BACKGROUND))
    result.setColor(QPalette.PlaceholderText, QColor(SECONDARY_TEXT))
    result.setColor(QPalette.ToolTipBase, QColor(ELEVATED_SURFACE))
    result.setColor(QPalette.ToolTipText, QColor(PRIMARY_TEXT))
    result.setColor(QPalette.Disabled, QPalette.Text, QColor(SECONDARY_TEXT))
    result.setColor(QPalette.Disabled, QPalette.ButtonText, QColor(SECONDARY_TEXT))
    return result


def load_theme() -> str:
    """Read the bundled QSS without using a filesystem path from user input."""
    source = QFile(resource_path("neon_dark.qss"))
    if not source.open(QIODevice.ReadOnly | QIODevice.Text):
        raise RuntimeError("unable to load Netrivux theme")
    data = bytes(source.readAll()).decode("utf-8")
    source.close()
    return data
