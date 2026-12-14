"""Bounded Linux subprocess launcher for the separately installed Helper.

Importing this module does not spawn a process. A launcher instance is only
active when explicitly called by an injected HelperTransport.
"""
import os
import selectors
import signal
import subprocess
import time

from .helper_protocol import MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES
from .helper_transport import (
    DEFAULT_TIMEOUT_SECONDS, HELPER_PATH, MAX_STDERR_BYTES, PKEXEC_PATH,
)

TERMINATION_GRACE_SECONDS = 0.5
ENVIRONMENT = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"}


class HelperLauncherError(RuntimeError):
    """Stable launcher failure; never contains OS or child-process details."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class ProductionHelperLauncher:
    """Callable launcher with injectable process factory for isolated tests."""
    def __init__(self, process_factory=None, clock=None, grace_seconds=TERMINATION_GRACE_SECONDS):
        self._process_factory = process_factory or subprocess.Popen
        self._clock = clock or time.monotonic
        if (not isinstance(grace_seconds, (int, float)) or isinstance(grace_seconds, bool)
                or grace_seconds < 0 or grace_seconds > 2):
            raise ValueError("grace_seconds must be between 0 and 2")
        self._grace_seconds = float(grace_seconds)

    @staticmethod
    def _terminate_group(process, grace_seconds):
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                process.terminate()
            except Exception:
                pass
        try:
            process.wait(timeout=grace_seconds)
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass

        # The direct child may exit while a descendant in the same session
        # remains alive with inherited pipes. Check the process group itself,
        # not only Popen.poll(), before deciding cleanup is complete.
        group_alive = False
        try:
            os.killpg(process.pid, 0)
            group_alive = True
        except ProcessLookupError:
            group_alive = False
        except PermissionError:
            group_alive = True
        except Exception:
            group_alive = True
        if group_alive:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass
        try:
            process.wait(timeout=grace_seconds or 0.1)
        except Exception:
            pass

    def _cleanup_after_call(self, process, selector):
        """Close local resources and make a best-effort process-group cleanup.

        Cleanup must never replace the primary result or exception. If poll()
        itself fails, assume the child may still be running and attempt group
        termination rather than silently treating the process as finished.
        """
        if selector is not None:
            try:
                selector.close()
            except Exception:
                pass

        if process is None:
            return

        try:
            streams = (process.stdin, process.stdout, process.stderr)
        except Exception:
            streams = ()
        for stream in streams:
            try:
                if stream is not None and not stream.closed:
                    stream.close()
            except Exception:
                pass

        try:
            still_running = process.poll() is None
        except Exception:
            still_running = True
        if still_running:
            try:
                self._terminate_group(process, self._grace_seconds)
            except Exception:
                pass

    def __call__(self, argv, request_bytes, timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
                 max_stdout_bytes=MAX_RESPONSE_BYTES):
        if (tuple(argv) != (PKEXEC_PATH, HELPER_PATH)
                or not isinstance(request_bytes, bytes)
                or not 0 < len(request_bytes) <= MAX_REQUEST_BYTES
                or not isinstance(timeout_seconds, (int, float))
                or isinstance(timeout_seconds, bool)
                or not 1 <= timeout_seconds <= 30
                or not isinstance(max_stdout_bytes, int)
                or isinstance(max_stdout_bytes, bool)
                or max_stdout_bytes != MAX_RESPONSE_BYTES):
            raise HelperLauncherError("HELPER_LAUNCH_ARGUMENT_INVALID")
        if not hasattr(os, "killpg") or not hasattr(os, "set_blocking"):
            raise HelperLauncherError("HELPER_LAUNCH_UNSUPPORTED")

        process = None
        selector = None
        timed_out = False
        failure = None
        stdout = bytearray()
        stderr_size = 0
        input_offset = 0
        stdin_open = True
        open_reads = 0
        deadline = self._clock() + float(timeout_seconds)
        try:
            try:
                process = self._process_factory(
                    (PKEXEC_PATH, HELPER_PATH), stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    cwd="/", env=dict(ENVIRONMENT), shell=False,
                    close_fds=True, start_new_session=True, bufsize=0,
                )
            except Exception:
                raise HelperLauncherError("HELPER_LAUNCH_FAILED")

            if (process.stdin is None or process.stdout is None or process.stderr is None
                    or not isinstance(process.pid, int) or process.pid <= 0):
                raise HelperLauncherError("HELPER_PIPE_IO_FAILED")

            selector = selectors.DefaultSelector()
            os.set_blocking(process.stdin.fileno(), False)
            os.set_blocking(process.stdout.fileno(), False)
            os.set_blocking(process.stderr.fileno(), False)
            selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            open_reads = 2

            while open_reads or process.poll() is None:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    timed_out = True
                    break
                events = selector.select(min(remaining, 0.1))
                for key, _mask in events:
                    stream = key.fileobj
                    kind = key.data
                    if kind == "stdin":
                        try:
                            written = os.write(stream.fileno(), request_bytes[input_offset:input_offset + 4096])
                        except BlockingIOError:
                            continue
                        except (BrokenPipeError, OSError):
                            raise HelperLauncherError("HELPER_PIPE_IO_FAILED")
                        if written <= 0:
                            raise HelperLauncherError("HELPER_PIPE_IO_FAILED")
                        input_offset += written
                        if input_offset == len(request_bytes):
                            selector.unregister(stream)
                            stream.close()
                            stdin_open = False
                    else:
                        if kind == "stdout":
                            read_limit = min(8192, max_stdout_bytes - len(stdout) + 1)
                        else:
                            read_limit = min(8192, MAX_STDERR_BYTES - stderr_size + 1)
                        try:
                            chunk = os.read(stream.fileno(), max(1, read_limit))
                        except BlockingIOError:
                            continue
                        except OSError:
                            raise HelperLauncherError("HELPER_PIPE_IO_FAILED")
                        if not chunk:
                            selector.unregister(stream)
                            stream.close()
                            open_reads -= 1
                            continue
                        if kind == "stdout":
                            if len(stdout) + len(chunk) > max_stdout_bytes:
                                raise HelperLauncherError("HELPER_STDOUT_LIMIT_EXCEEDED")
                            stdout.extend(chunk)
                        else:
                            stderr_size += len(chunk)
                            if stderr_size > MAX_STDERR_BYTES:
                                raise HelperLauncherError("HELPER_STDERR_LIMIT_EXCEEDED")

                if process.poll() is not None and stdin_open:
                    raise HelperLauncherError("HELPER_PIPE_IO_FAILED")

            if timed_out:
                self._terminate_group(process, self._grace_seconds)
                return {"returncode": process.returncode if process.returncode is not None else -signal.SIGKILL,
                        "stdout": b"", "stderr": b"", "timed_out": True,
                        "auth_denied": False}

            if input_offset != len(request_bytes) or open_reads:
                raise HelperLauncherError("HELPER_PIPE_IO_FAILED")
            remaining = deadline - self._clock()
            if remaining <= 0:
                self._terminate_group(process, self._grace_seconds)
                return {"returncode": process.returncode if process.returncode is not None else -signal.SIGKILL,
                        "stdout": b"", "stderr": b"", "timed_out": True,
                        "auth_denied": False}
            try:
                returncode = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                self._terminate_group(process, self._grace_seconds)
                return {"returncode": process.returncode if process.returncode is not None else -signal.SIGKILL,
                        "stdout": b"", "stderr": b"", "timed_out": True,
                        "auth_denied": False}
            return {"returncode": returncode, "stdout": bytes(stdout),
                    "stderr": b"", "timed_out": False, "auth_denied": False}
        except HelperLauncherError as exc:
            failure = exc
            if process is not None:
                self._terminate_group(process, self._grace_seconds)
            raise
        except Exception:
            failure = HelperLauncherError("HELPER_PIPE_IO_FAILED")
            if process is not None:
                self._terminate_group(process, self._grace_seconds)
            raise failure
        finally:
            self._cleanup_after_call(process, selector)
