#!/usr/bin/env python3
from pathlib import Path
import sys

_home = Path(__file__).resolve().parent.parent
_plugin = (_home / "plugins" / "astakos-followup-bridge").resolve()
_pkg_entry = (_plugin / "astakos_followup_bridge" / "__init__.py").resolve()
if _plugin.is_relative_to(_home) and _pkg_entry.is_relative_to(_plugin) and _pkg_entry.is_file():
    _plugin_str = str(_plugin)
    if _plugin_str not in sys.path:
        sys.path.insert(0, _plugin_str)

from astakos_followup_bridge.hermes_cron import script_main

if __name__ == "__main__":
    script_main("digest", __file__)
