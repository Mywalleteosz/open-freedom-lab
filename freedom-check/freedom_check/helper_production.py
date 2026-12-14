"""Explicit production wiring for the optional privileged Helper.

Constructing this collector performs no filesystem inspection and starts no
process. The fixed-path metadata preflight and pkexec launch occur only if the
collector is explicitly included in an audit and the orchestrator grants its
privileged_helper capability.
"""
import os
import stat

from .helper_adapter import HelperAdapterCollector
from .helper_launcher import ProductionHelperLauncher
from .helper_transport import HelperTransport


def _read_path_metadata(path):
    """Return minimal lstat metadata without following symlinks."""
    info = os.lstat(path)
    mode = stat.S_IMODE(info.st_mode)
    return {
        "uid": info.st_uid,
        "mode": mode,
        "is_directory": stat.S_ISDIR(info.st_mode),
        "is_regular": stat.S_ISREG(info.st_mode),
        "is_symlink": stat.S_ISLNK(info.st_mode),
    }


def create_production_helper_collector(process_factory=None):
    """Build, but do not execute, the fixed-path production Helper collector.

    `process_factory` is an injection seam for tests. Production callers should
    omit it so ProductionHelperLauncher uses subprocess.Popen.
    """
    launcher = ProductionHelperLauncher(process_factory=process_factory)
    transport = HelperTransport(launcher, _read_path_metadata)
    return HelperAdapterCollector(transport)
