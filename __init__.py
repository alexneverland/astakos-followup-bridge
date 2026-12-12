from pathlib import Path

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


_plugin = Path(__file__).absolute().parent
_package = _plugin / "astakos_followup_bridge"
try:
    _entry(_plugin.parent, directory=True)
    _entry(_plugin, directory=True)
    _local = _entry(_package, optional=True, directory=True)
    if _local:
        _check_package(_package)
except (OSError, RuntimeError) as exc:
    raise ImportError("unsafe profile package path") from exc

if _local:
    from .astakos_followup_bridge.hermes_plugin import register
else:
    from astakos_followup_bridge.hermes_plugin import register
