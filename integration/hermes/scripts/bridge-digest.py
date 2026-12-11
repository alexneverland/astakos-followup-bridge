#!/usr/bin/env python3
from pathlib import Path
import sys

_home = Path(__file__).resolve().parent.parent
_plugin_raw = _home / "plugins" / "astakos-followup-bridge"
_plugin = _plugin_raw.resolve()
if (_plugin_raw.exists() or _plugin_raw.is_symlink()) and not _plugin.is_relative_to(_home):
    raise ImportError("unsafe profile plugin path outside Hermes home")
_pkg_raw = _plugin / "astakos_followup_bridge"
if _pkg_raw.exists() or _pkg_raw.is_symlink():
    _pkg = _pkg_raw.resolve()
    if (
        not _pkg.is_relative_to(_plugin)
        or not (_pkg / "__init__.py").is_file()
        or any(not p.resolve().is_relative_to(_pkg) for p in _pkg.rglob("*"))
    ):
        raise ImportError("unsafe profile package path outside plugin root")
    _plugin_str = str(_plugin)
    if sys.path[:1] != [_plugin_str]:
        sys.path[:] = [_plugin_str, *[p for p in sys.path if p != _plugin_str]]

from astakos_followup_bridge.hermes_cron import script_main

if __name__ == "__main__":
    script_main("digest", __file__)
