from pathlib import Path

_plugin = Path(__file__).resolve().parent
_pkg_raw = _plugin / "astakos_followup_bridge"
if _pkg_raw.exists() or _pkg_raw.is_symlink():
    _pkg = _pkg_raw.resolve()
    if (
        not _pkg.is_relative_to(_plugin)
        or any(not p.resolve().is_relative_to(_pkg) for p in _pkg.rglob("*"))
    ):
        raise ImportError("unsafe profile package path outside plugin root")
    from .astakos_followup_bridge.hermes_plugin import register
else:
    from astakos_followup_bridge.hermes_plugin import register
