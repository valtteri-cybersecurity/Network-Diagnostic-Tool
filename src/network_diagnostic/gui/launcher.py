"""Optional-dependency boundary for both Netrivux launch commands."""


def _missing_pyside(error) -> bool:
    if error.name is not None and error.name.startswith("PySide6"):
        return True
    cause = error.__cause__
    if type(cause) is ModuleNotFoundError and cause.name is not None:
        return cause.name.startswith("PySide6")
    return False


def run() -> int:
    """Start the GUI or explain how to install its optional dependency."""
    try:
        from network_diagnostic.gui.app import main
    except ModuleNotFoundError as error:
        if _missing_pyside(error):
            raise SystemExit(
                "Netrivux requires PySide6. Install the project with the 'gui' extra: "
                "python -m pip install 'network-diagnostic[gui]'"
            ) from None
        raise
    return main()
