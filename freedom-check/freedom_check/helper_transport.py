"""Fail-closed transport boundary for the separately installed Helper.

A trusted launcher and metadata reader must be explicitly injected. The
production launcher exists as a separate component but is not wired by the
application or CLI. This module never invokes pkexec, sudo, a shell, or
subprocess itself.
"""
from .helper_protocol import (
    MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, ProtocolError, parse_request,
)

HELPER_PATH = "/usr/local/libexec/freedom-check-helper"
PKEXEC_PATH = "/usr/bin/pkexec"
DEFAULT_TIMEOUT_SECONDS = 10
MAX_STDERR_BYTES = 64 * 1024


class HelperTransportError(RuntimeError):
    """Safe, non-sensitive transport failure with a stable error code."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _validate_metadata(path, metadata, is_helper=False):
    if not isinstance(metadata, dict):
        raise HelperTransportError("HELPER_METADATA_UNAVAILABLE")
    required = {"uid", "mode", "is_directory", "is_regular", "is_symlink"}
    if set(metadata) != required:
        raise HelperTransportError("HELPER_METADATA_INVALID")
    if (not isinstance(metadata["uid"], int) or isinstance(metadata["uid"], bool)
            or not all(type(metadata[key]) is bool for key in
                       ("is_directory", "is_regular", "is_symlink"))):
        raise HelperTransportError("HELPER_METADATA_INVALID")
    if metadata["is_symlink"] or metadata["uid"] != 0:
        raise HelperTransportError("HELPER_NOT_TRUSTED")
    mode = metadata["mode"]
    if not isinstance(mode, int) or isinstance(mode, bool) or mode < 0:
        raise HelperTransportError("HELPER_METADATA_INVALID")
    if mode & 0o022:
        raise HelperTransportError("HELPER_NOT_TRUSTED")
    if is_helper:
        if metadata["is_directory"] or not metadata["is_regular"] or not mode & 0o100:
            raise HelperTransportError("HELPER_NOT_EXECUTABLE")
    elif (not metadata["is_directory"] or metadata["is_regular"]
          or not mode & 0o100):
        raise HelperTransportError("HELPER_PARENT_NOT_TRUSTED")


class HelperTransport:
    """Bounded request/response exchange with an injected trusted launcher.

    `metadata_reader(path)` returns exactly uid/mode/is_directory/is_regular/
    is_symlink metadata obtained with lstat semantics.
    `launcher(argv, stdin_bytes, timeout_seconds, max_stdout_bytes)` returns
    an exact mapping with returncode/stdout/stderr/timed_out/auth_denied.
    stderr is deliberately discarded and never included in exceptions.
    """
    def __init__(self, launcher, metadata_reader, timeout_seconds=DEFAULT_TIMEOUT_SECONDS):
        if not callable(launcher) or not callable(metadata_reader):
            raise TypeError("launcher and metadata_reader must be injected callables")
        if (not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool)
                or timeout_seconds < 1 or timeout_seconds > 30):
            raise ValueError("timeout_seconds must be between 1 and 30")
        self._launcher = launcher
        self._metadata_reader = metadata_reader
        self.timeout_seconds = timeout_seconds

    def _preflight(self):
        # Fixed path and complete parent chain; no caller-supplied executable.
        paths = (
            ("/", False), ("/usr", False), ("/usr/local", False),
            ("/usr/local/libexec", False), (HELPER_PATH, True),
            ("/usr", False), ("/usr/bin", False), (PKEXEC_PATH, True),
        )
        for path, is_executable in paths:
            try:
                metadata = self._metadata_reader(path)
            except Exception:
                raise HelperTransportError("HELPER_METADATA_UNAVAILABLE")
            _validate_metadata(path, metadata, is_helper=is_executable)

    def __call__(self, request_bytes):
        if not isinstance(request_bytes, bytes) or len(request_bytes) > MAX_REQUEST_BYTES:
            raise HelperTransportError("HELPER_REQUEST_INVALID")
        try:
            request = parse_request(request_bytes)
        except ProtocolError:
            raise HelperTransportError("HELPER_REQUEST_INVALID")
        self._preflight()
        argv = (PKEXEC_PATH, HELPER_PATH)
        try:
            result = self._launcher(
                argv, request_bytes, self.timeout_seconds, MAX_RESPONSE_BYTES
            )
        except Exception as exc:
            candidate = getattr(exc, "code", None)
            allowed = {
                "HELPER_LAUNCH_FAILED", "HELPER_LAUNCH_ARGUMENT_INVALID",
                "HELPER_LAUNCH_UNSUPPORTED", "HELPER_STDOUT_LIMIT_EXCEEDED",
                "HELPER_STDERR_LIMIT_EXCEEDED", "HELPER_PIPE_IO_FAILED",
            }
            code = candidate if candidate in allowed else "HELPER_LAUNCH_FAILED"
            raise HelperTransportError(code)
        required = {"returncode", "stdout", "stderr", "timed_out", "auth_denied"}
        if not isinstance(result, dict) or set(result) != required:
            raise HelperTransportError("HELPER_LAUNCH_RESULT_INVALID")
        if (not isinstance(result["returncode"], int)
                or isinstance(result["returncode"], bool)
                or type(result["timed_out"]) is not bool
                or type(result["auth_denied"]) is not bool
                or not isinstance(result["stderr"], bytes)
                or len(result["stderr"]) > MAX_STDERR_BYTES):
            raise HelperTransportError("HELPER_LAUNCH_RESULT_INVALID")
        if result["auth_denied"]:
            raise HelperTransportError("HELPER_AUTHORIZATION_DENIED")
        if result["timed_out"]:
            raise HelperTransportError("HELPER_TIMEOUT")
        if result["returncode"] != 0:
            raise HelperTransportError("HELPER_EXIT_NONZERO")
        response = result["stdout"]
        if not isinstance(response, bytes) or not response or len(response) > MAX_RESPONSE_BYTES:
            raise HelperTransportError("HELPER_RESPONSE_INVALID")
        # Validate the protocol response against this exact request before
        # returning it to the application adapter.
        from .helper_protocol import validate_response
        try:
            validate_response(response, request)
        except ProtocolError:
            raise HelperTransportError("HELPER_RESPONSE_REJECTED")
        return response
