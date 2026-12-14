import json
import unittest

from freedom_check.helper_adapter import build_helper_request
from freedom_check.helper_protocol import MAX_RESPONSE_BYTES
from freedom_check.helper_transport import (
    HELPER_PATH, PKEXEC_PATH, MAX_STDERR_BYTES, HelperTransport,
    HelperTransportError,
)
from helper.freedom_check_helper import handle_request

AUDIT_ID = "18304f44-1b70-4101-89e2-6b06115b7da3"


def trusted_metadata(path):
    if path in ("/", "/usr", "/usr/local", "/usr/local/libexec", "/usr/bin"):
        return {"uid": 0, "mode": 0o755, "is_directory": True,
                "is_regular": False, "is_symlink": False}
    return {"uid": 0, "mode": 0o755, "is_directory": False,
            "is_regular": True, "is_symlink": False}


def fixture_response(request_bytes):
    def runner(key):
        if key == "nft": return b'{"nftables":[]}'
        if key in ("nft_service", "ssh_service"):
            return b"LoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nUnitFileState=disabled\\n"
        if key == "ssh_units": return b"sshd.service disabled\\n"
        if key == "sockets":
            return b'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=7,fd=3))\\n'
        return b""
    return handle_request(request_bytes, runner, lambda _path: b"1\\n")


class HelperTransportTests(unittest.TestCase):
    def _transport(self, launcher=None, metadata_reader=trusted_metadata):
        if launcher is None:
            launcher = lambda argv, data, timeout, cap: {
                "returncode": 0, "stdout": fixture_response(data),
                "stderr": b"ignored", "timed_out": False, "auth_denied": False,
            }
        return HelperTransport(launcher, metadata_reader)

    def test_uses_only_fixed_pkexec_and_helper_paths(self):
        seen = []
        def launcher(argv, data, timeout, cap):
            seen.append((argv, timeout, cap))
            return {"returncode": 0, "stdout": fixture_response(data),
                    "stderr": b"", "timed_out": False, "auth_denied": False}
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        self._transport(launcher)(request)
        self.assertEqual(seen[0][0], (PKEXEC_PATH, HELPER_PATH))
        self.assertEqual(seen[0][1], 10)
        self.assertEqual(seen[0][2], MAX_RESPONSE_BYTES)

    def test_rejects_untrusted_parent_and_never_launches(self):
        called = []
        def metadata(path):
            item = trusted_metadata(path)
            if path == "/usr/local/libexec": item["mode"] = 0o777
            return item
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(lambda *args: called.append(args), metadata)(request)
        self.assertEqual(caught.exception.code, "HELPER_NOT_TRUSTED")
        self.assertEqual(called, [])

    def test_rejects_symlinked_helper(self):
        def metadata(path):
            item = trusted_metadata(path)
            if path == HELPER_PATH: item["is_symlink"] = True
            return item
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        with self.assertRaises(HelperTransportError):
            self._transport(metadata_reader=metadata)(request)

    def test_authorization_denial_is_explicit(self):
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        def launcher(*args):
            return {"returncode": 126, "stdout": b"", "stderr": b"secret detail",
                    "timed_out": False, "auth_denied": True}
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(launcher)(request)
        self.assertEqual(caught.exception.code, "HELPER_AUTHORIZATION_DENIED")
        self.assertNotIn("secret", str(caught.exception))

    def test_timeout_fails_closed(self):
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        def launcher(*args):
            return {"returncode": -9, "stdout": b"", "stderr": b"",
                    "timed_out": True, "auth_denied": False}
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(launcher)(request)
        self.assertEqual(caught.exception.code, "HELPER_TIMEOUT")

    def test_nonzero_exit_fails_closed(self):
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        def launcher(*args):
            return {"returncode": 1, "stdout": b"", "stderr": b"",
                    "timed_out": False, "auth_denied": False}
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(launcher)(request)
        self.assertEqual(caught.exception.code, "HELPER_EXIT_NONZERO")

    def test_rejects_response_bound_to_another_request(self):
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        wrong, _ = build_helper_request("system.kernel_security",
                                        "46b85934-f854-443e-9a1c-363dc573cf30")
        def launcher(*args):
            return {"returncode": 0, "stdout": fixture_response(wrong),
                    "stderr": b"", "timed_out": False, "auth_denied": False}
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(launcher)(request)
        self.assertEqual(caught.exception.code, "HELPER_RESPONSE_REJECTED")

    def test_rejects_oversized_request_before_metadata_or_launch(self):
        called = []
        transport = HelperTransport(lambda *args: called.append(args),
                                    lambda path: called.append(path))
        with self.assertRaises(HelperTransportError) as caught:
            transport(b"x" * (16 * 1024 + 1))
        self.assertEqual(caught.exception.code, "HELPER_REQUEST_INVALID")
        self.assertEqual(called, [])

    def test_rejects_helper_without_owner_execute_bit(self):
        def metadata(path):
            item = trusted_metadata(path)
            if path == HELPER_PATH: item["mode"] = 0o0444
            return item
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(metadata_reader=metadata)(request)
        self.assertEqual(caught.exception.code, "HELPER_NOT_EXECUTABLE")

    def test_rejects_empty_or_oversized_response(self):
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        for output in (b"", b"x" * (MAX_RESPONSE_BYTES + 1)):
            def launcher(*args):
                return {"returncode": 0, "stdout": output, "stderr": b"",
                        "timed_out": False, "auth_denied": False}
            with self.subTest(size=len(output)):
                with self.assertRaises(HelperTransportError) as caught:
                    self._transport(launcher)(request)
                self.assertEqual(caught.exception.code, "HELPER_RESPONSE_INVALID")

    def test_launcher_result_must_have_exact_shape(self):
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(lambda *args: {"returncode": 0})(request)
        self.assertEqual(caught.exception.code, "HELPER_LAUNCH_RESULT_INVALID")

    def test_rejects_malformed_launcher_result_types(self):
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        malformed = {"returncode": "0", "stdout": b"{}", "stderr": b"",
                     "timed_out": False, "auth_denied": False}
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(lambda *args: malformed)(request)
        self.assertEqual(caught.exception.code, "HELPER_LAUNCH_RESULT_INVALID")

    def test_rejects_parent_without_owner_search_permission(self):
        def metadata(path):
            item = trusted_metadata(path)
            if path == "/usr/local/libexec": item["mode"] = 0o600
            return item
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(metadata_reader=metadata)(request)
        self.assertEqual(caught.exception.code, "HELPER_PARENT_NOT_TRUSTED")

    def test_metadata_reader_exception_is_normalized(self):
        def metadata(path):
            if path == "/usr": raise OSError("private filesystem detail")
            return trusted_metadata(path)
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(metadata_reader=metadata)(request)
        self.assertEqual(caught.exception.code, "HELPER_METADATA_UNAVAILABLE")
        self.assertNotIn("private", str(caught.exception))

    def test_rejects_oversized_stderr_contract_result(self):
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        def launcher(*args):
            return {"returncode": 0, "stdout": fixture_response(request),
                    "stderr": b"x" * (MAX_STDERR_BYTES + 1),
                    "timed_out": False, "auth_denied": False}
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(launcher)(request)
        self.assertEqual(caught.exception.code, "HELPER_LAUNCH_RESULT_INVALID")

    def test_launcher_stable_overflow_error_is_preserved(self):
        class Failure(Exception):
            code = "HELPER_STDOUT_LIMIT_EXCEEDED"
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(lambda *args: (_ for _ in ()).throw(Failure()))(request)
        self.assertEqual(caught.exception.code, "HELPER_STDOUT_LIMIT_EXCEEDED")

    def test_launcher_unknown_exception_is_redacted(self):
        request, _ = build_helper_request("system.kernel_security", AUDIT_ID)
        def fail(*args): raise RuntimeError("secret process detail")
        with self.assertRaises(HelperTransportError) as caught:
            self._transport(fail)(request)
        self.assertEqual(caught.exception.code, "HELPER_LAUNCH_FAILED")
        self.assertNotIn("secret", str(caught.exception))

    def test_timeout_configuration_is_bounded(self):
        with self.assertRaises(ValueError):
            HelperTransport(lambda *a: None, trusted_metadata, timeout_seconds=60)


if __name__ == "__main__":
    unittest.main()
