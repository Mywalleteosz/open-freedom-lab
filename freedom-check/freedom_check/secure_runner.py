"""Constrained Linux command execution for Freedom Check.

Only immutable, code-defined command specifications may be executed. No shell,
user-supplied executable, user-supplied argument, sudo, or network API exists.
"""
import os
import signal
import stat
import subprocess
import time
import selectors
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


TRUSTED_EXECUTABLE_DIRS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin")
MAX_COMMAND_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 64 * 1024
MAX_COMMAND_STDOUT_BYTES = 512 * 1024
READ_CHUNK_BYTES = 4096
TERMINATE_GRACE_SECONDS = 0.25
MINIMAL_ENVIRONMENT = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C",
    "LC_ALL": "C",
    "HOME": "/",
}


class RunnerError(Exception):
    """Base class for safe runner configuration errors."""


class UnknownCommandError(RunnerError):
    """Raised when a caller requests an unregistered command."""


@dataclass(frozen=True)
class CommandSpec:
    command_id: str
    executable: str
    args: Tuple[str, ...] = ()
    timeout_seconds: float = 5.0
    max_stdout_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    max_stderr_bytes: int = DEFAULT_MAX_OUTPUT_BYTES

    def __post_init__(self):
        if not isinstance(self.command_id, str) or not self.command_id.strip():
            raise ValueError("command_id must be non-empty")
        if not isinstance(self.executable, str) or not self.executable.startswith("/"):
            raise ValueError("executable must be an absolute path")
        if not isinstance(self.args, tuple) or not all(isinstance(x, str) for x in self.args):
            raise ValueError("args must be a tuple of strings")
        if not isinstance(self.timeout_seconds, (int, float)) or isinstance(self.timeout_seconds, bool):
            raise ValueError("timeout_seconds must be numeric")
        if self.timeout_seconds <= 0 or self.timeout_seconds > MAX_COMMAND_TIMEOUT_SECONDS:
            raise ValueError("timeout_seconds exceeds the allowed range")
        for name in ("max_stdout_bytes", "max_stderr_bytes"):
            value = getattr(self, name)
            maximum = MAX_COMMAND_STDOUT_BYTES if name == "max_stdout_bytes" else MAX_OUTPUT_BYTES
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0 or value > maximum:
                raise ValueError("{} exceeds the allowed range".format(name))
        if any("\x00" in arg for arg in self.args):
            raise ValueError("arguments cannot contain NUL bytes")


@dataclass
class CommandResult:
    command_id: str
    status: str
    returncode: Optional[int] = None
    stdout: bytes = b""
    stderr: bytes = b""
    duration_ms: int = 0
    error_code: Optional[str] = None
    truncated: bool = False


class CommandRegistry:
    """Immutable lookup table of commands compiled into trusted application code."""

    def __init__(self, specs):
        entries = {}
        for spec in specs:
            if not isinstance(spec, CommandSpec):
                raise ValueError("registry entries must be CommandSpec instances")
            if spec.command_id in entries:
                raise ValueError("duplicate command_id: {}".format(spec.command_id))
            entries[spec.command_id] = spec
        self._entries = entries

    def get(self, command_id):
        try:
            return self._entries[command_id]
        except KeyError:
            raise UnknownCommandError("command is not registered")

    def ids(self):
        return tuple(sorted(self._entries.keys()))


# Static command IDs and arguments. Collectors request IDs only.
DEFAULT_REGISTRY = CommandRegistry((
    CommandSpec("system.uname", "/bin/uname", ("-a",)),
    CommandSpec("network.ip_addresses", "/sbin/ip", ("-brief", "address")),
    CommandSpec("network.ip_links", "/sbin/ip", ("-json", "link", "show")),
    CommandSpec("network.routes", "/sbin/ip", ("-json", "route", "show", "table", "all")),
    CommandSpec("network.udp_listeners", "/usr/sbin/ss", ("-H", "-lun")),
    CommandSpec("network.connections", "/usr/sbin/ss", ("-H", "-tun", "state", "established")),
    CommandSpec("network.listener_processes", "/usr/sbin/ss", ("-H", "-lntup")),
    CommandSpec("network.ipv6", "/sbin/ip", ("-6", "-json", "address", "show")),
    CommandSpec("network.local_services", "/usr/sbin/ss", ("-H", "-lntu")),
    CommandSpec("network.vpn_interfaces", "/sbin/ip", ("-json", "link", "show")),
    CommandSpec("network.tcp_listeners", "/usr/sbin/ss", ("-lnt",)),
    CommandSpec("system.mounts", "/bin/findmnt", ("-rn",)),
    CommandSpec("privacy.mount_inventory", "/bin/findmnt", ("-rn", "-o", "TARGET,FSTYPE")) ,
    CommandSpec("system.rpm_version", "/usr/bin/rpm", ("--version",)),
    CommandSpec(
        "system.rpm_packages", "/usr/bin/rpm",
        ("-qa", "--qf", "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\n"),
        timeout_seconds=5.0, max_stdout_bytes=512 * 1024,
    ),
    CommandSpec("system.smb_active", "/bin/systemctl", ("is-active", "smb")),
    CommandSpec("system.nmb_active", "/bin/systemctl", ("is-active", "nmb")),
    CommandSpec(
        "systemd.active_services", "/bin/systemctl",
        ("list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"),
    ),
    CommandSpec(
        "systemd.enabled_services", "/bin/systemctl",
        ("list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--no-pager"),
    ),
    CommandSpec("security.nft_ruleset", "/usr/sbin/nft", ("-j", "list", "ruleset")),
    CommandSpec(
        "systemd.nftables_state", "/bin/systemctl",
        ("show", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
         "-p", "UnitFileState", "nftables.service"),
    ),
    CommandSpec(
        "systemd.sshd_state", "/bin/systemctl",
        ("show", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
         "-p", "UnitFileState", "sshd.service"),
    ),
    CommandSpec(
        "systemd.smb_state", "/bin/systemctl",
        ("show", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
         "-p", "UnitFileState", "smb.service"),
    ),
    CommandSpec(
        "systemd.nmb_state", "/bin/systemctl",
        ("show", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
         "-p", "UnitFileState", "nmb.service"),
    ),
    CommandSpec(
        "systemd.smb_services", "/bin/systemctl",
        ("list-units", "--all", "--type=service", "--no-legend", "--no-pager"),
    ),
    CommandSpec(
        "systemd.smb_sockets", "/bin/systemctl",
        ("list-units", "--all", "--type=socket", "--no-legend", "--no-pager"),
    ),
    CommandSpec("security.smb_processes", "/bin/ps", ("-eo", "comm=")),
    CommandSpec("security.smb_listeners", "/usr/sbin/ss", ("-H", "-lntu")),
    CommandSpec(
        "systemd.ssh_units", "/bin/systemctl",
        ("list-unit-files", "--type=service", "--no-legend", "--no-pager"),
    ),
    CommandSpec(
        "security.suid_sgid", "/bin/find",
        ("/usr/bin", "/usr/sbin", "-xdev", "-type", "f", "(", "-perm", "-4000",
         "-o", "-perm", "-2000", ")", "-printf", "%m %U %G %p\n"),
    ),
))


def _trusted_directory(path):
    return any(path == base or path.startswith(base + "/") for base in TRUSTED_EXECUTABLE_DIRS)


def _open_verified_executable(path):
    """Open an executable through no-follow directory FDs and verify its inode."""
    if not isinstance(path, str) or not path.startswith("/") or os.path.normpath(path) != path:
        raise ValueError("executable path must be normalized and absolute")
    if not _trusted_directory(path):
        raise ValueError("executable is outside trusted directories")

    parts = [part for part in path.split("/") if part]
    if len(parts) < 2:
        raise ValueError("executable path is incomplete")

    flags_dir = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags_file = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    current_fd = os.open("/", flags_dir)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, flags_dir, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
            info = os.fstat(current_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
                raise ValueError("executable directory is not trusted")
            if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise ValueError("executable directory is writable by non-root users")

        executable_fd = os.open(parts[-1], flags_file, dir_fd=current_fd)
    finally:
        os.close(current_fd)

    info = os.fstat(executable_fd)
    if not stat.S_ISREG(info.st_mode):
        os.close(executable_fd)
        raise ValueError("executable is not a regular file")
    if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        os.close(executable_fd)
        raise ValueError("executable owner or permissions are unsafe")
    if not info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
        os.close(executable_fd)
        raise ValueError("file is not executable")
    return executable_fd


def _kill_process_group(process, sig):
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            process.send_signal(sig)
        except OSError:
            pass


def _nonzero_error_code(stderr):
    """Map narrowly recognized permission failures without exposing stderr."""
    lowered = bytes(stderr).lower()
    permission_markers = (
        b"operation not permitted", b"permission denied",
        b"perhaps you must be root", b"you must be root",
    )
    if any(marker in lowered for marker in permission_markers):
        return "COMMAND_PERMISSION_DENIED"
    return "COMMAND_NONZERO_EXIT"


def _stop_process_group(process):
    # Kill the process group even if its leader exited: descendants may remain.
    _kill_process_group(process, signal.SIGTERM)
    if process.poll() is None:
        try:
            process.wait(timeout=TERMINATE_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
    # Escalate to ensure descendants holding inherited pipes are also stopped.
    _kill_process_group(process, signal.SIGKILL)
    if process.poll() is None:
        try:
            process.wait(timeout=TERMINATE_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass


class SecureRunner:
    """Runs only pre-registered commands with bounded time and output."""

    def __init__(self, registry=DEFAULT_REGISTRY):
        self._registry = registry

    def run(self, command_id):
        spec = self._registry.get(command_id)
        started = time.monotonic()
        executable_fd = None
        process = None
        stdout_data = bytearray()
        stderr_data = bytearray()
        selector = selectors.DefaultSelector()
        status = "error"
        error_code = None
        truncated = False

        try:
            executable_fd = _open_verified_executable(spec.executable)
            executable_path = "/proc/self/fd/{}".format(executable_fd)
            process = subprocess.Popen(
                [executable_path] + list(spec.args),
                executable=executable_path,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd="/",
                env=dict(MINIMAL_ENVIRONMENT),
                close_fds=True,
                pass_fds=(executable_fd,),
                shell=False,
                start_new_session=True,
                bufsize=0,
            )
            os.set_blocking(process.stdout.fileno(), False)
            os.set_blocking(process.stderr.fileno(), False)
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            limits = {"stdout": spec.max_stdout_bytes, "stderr": spec.max_stderr_bytes}
            buffers = {"stdout": stdout_data, "stderr": stderr_data}
            deadline = started + spec.timeout_seconds
            status = "ok"

            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    status = "timeout"
                    error_code = "EXECUTION_TIMEOUT"
                    break
                events = selector.select(min(remaining, 0.1))
                for key, _ in events:
                    stream_name = key.data
                    stream = key.fileobj
                    room = limits[stream_name] - len(buffers[stream_name])
                    try:
                        chunk = os.read(stream.fileno(), min(READ_CHUNK_BYTES, room + 1))
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(stream)
                        stream.close()
                        continue
                    if len(chunk) > room:
                        if room > 0:
                            buffers[stream_name].extend(chunk[:room])
                        status = "limit_exceeded"
                        error_code = "OUTPUT_LIMIT_EXCEEDED"
                        truncated = True
                        break
                    buffers[stream_name].extend(chunk)
                if status != "ok":
                    break

            if status != "ok":
                _stop_process_group(process)
            try:
                remaining = max(0.01, deadline - time.monotonic())
                returncode = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                status = "timeout"
                error_code = "EXECUTION_TIMEOUT"
                _stop_process_group(process)
                returncode = process.poll()
            if status == "ok" and returncode != 0:
                status = "error"
                error_code = _nonzero_error_code(stderr_data)
            return CommandResult(
                command_id=spec.command_id,
                status=status,
                returncode=returncode,
                stdout=bytes(stdout_data),
                stderr=bytes(stderr_data),
                duration_ms=int((time.monotonic() - started) * 1000),
                error_code=error_code,
                truncated=truncated,
            )
        except FileNotFoundError:
            if process is not None:
                _stop_process_group(process)
            return CommandResult(command_id, "unavailable", duration_ms=int((time.monotonic() - started) * 1000), error_code="EXECUTABLE_NOT_FOUND")
        except PermissionError:
            if process is not None:
                _stop_process_group(process)
            return CommandResult(command_id, "unavailable", duration_ms=int((time.monotonic() - started) * 1000), error_code="SOURCE_PERMISSION_DENIED")
        except (OSError, ValueError, subprocess.SubprocessError):
            if process is not None:
                _stop_process_group(process)
            return CommandResult(command_id, "error", duration_ms=int((time.monotonic() - started) * 1000), error_code="COLLECTOR_INTERNAL_ERROR")
        finally:
            try:
                selector.close()
            except Exception:
                pass
            if process is not None:
                for stream in (process.stdout, process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
            if executable_fd is not None:
                os.close(executable_fd)
