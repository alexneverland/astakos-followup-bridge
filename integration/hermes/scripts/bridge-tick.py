#!/usr/bin/env python3
from pathlib import Path
import sys

import stat


def _entry(path, *, optional=False, directory=False):
    """Distinguish a missing deployment from unusable filesystem entries."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        if optional:
            return False
        raise
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ImportError("unsafe profile package path: linked entry")
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode):
        raise ImportError("unsafe profile package path: wrong entry type")
    path.resolve(strict=True)
    return True


def _check_package(package):
    pending = [package]
    while pending:
        for path in pending.pop().iterdir():
            if path.is_dir() and not path.is_symlink():
                _entry(path, directory=True)
                pending.append(path)
            else:
                _entry(path)
    _entry(package / "__init__.py")

def _load():
    home = Path(__file__).resolve().parent.parent
    plugins = home / "plugins"
    plugin = plugins / "astakos-followup-bridge"
    package = plugin / "astakos_followup_bridge"
    try:
        local = (
            _entry(plugins, optional=True, directory=True)
            and _entry(plugin, optional=True, directory=True)
            and _entry(package, optional=True, directory=True)
        )
        if local:
            _check_package(package)
            expected = package.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ImportError("unsafe profile package path") from exc
    if local:
        prefix = str(plugin)
        sys.path[:] = [prefix, *(entry for entry in sys.path if entry != prefix)]
        namespace = "astakos_followup_bridge"
        cached = [name for name in sys.modules if name == namespace or name.startswith(namespace + ".")]
        if any(not _from_package(sys.modules[name], expected) for name in cached):
            for name in cached:
                del sys.modules[name]
    from astakos_followup_bridge import hermes_cron
    if local and not _from_package(hermes_cron, expected):
        raise ImportError("unsafe profile package path: wrong module origin")
    return hermes_cron.script_main


def _from_package(module, package):
    try:
        return Path(module.__file__).resolve(strict=True).is_relative_to(package)
    except (AttributeError, TypeError, OSError, RuntimeError):
        return False


try:
    script_main = _load()
except (ImportError, OSError, RuntimeError):
    if __name__ != "__main__":
        raise
    print('{"bridge":"unavailable","wakeAgent":false}')
else:
    if __name__ == "__main__":
        script_main('tick', __file__)
