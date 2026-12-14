import subprocess
import sys
import time
import unittest
import os
import tempfile
from unittest import mock

import freedom_check.helper_launcher as launcher_module

from freedom_check.helper_launcher import (
    ENVIRONMENT, HelperLauncherError, ProductionHelperLauncher,
)
from freedom_check.helper_protocol import MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES
from freedom_check.helper_transport import HELPER_PATH, PKEXEC_PATH, MAX_STDERR_BYTES


class HelperLauncherTests(unittest.TestCase):
    def _launcher(self, code, seen=None, grace=0.05):
        def factory(argv, **kwargs):
            if seen is not None:
                seen.append((argv, kwargs))
            return subprocess.Popen([sys.executable, "-c", code], **kwargs)
        return ProductionHelperLauncher(process_factory=factory, grace_seconds=grace)

    def test_fixed_argv_environment_and_process_isolation(self):
        seen = []
        launcher = self._launcher("import sys; sys.stdin.buffer.read()", seen)
        result = launcher((PKEXEC_PATH, HELPER_PATH), b"request", 2, MAX_RESPONSE_BYTES)
        self.assertEqual(result["returncode"], 0)
        argv, kwargs = seen[0]
        self.assertEqual(argv, (PKEXEC_PATH, HELPER_PATH))
        self.assertEqual(kwargs["cwd"], "/")
        self.assertEqual(kwargs["env"], ENVIRONMENT)
        self.assertIs(kwargs["shell"], False)
        self.assertIs(kwargs["close_fds"], True)
        self.assertIs(kwargs["start_new_session"], True)
        self.assertIsNone(kwargs.get("preexec_fn"))

    def test_request_is_delivered_once_and_stdin_closes(self):
        code = "import sys; data=sys.stdin.buffer.read(); sys.stdout.buffer.write(data)"
        payload = b"A" * MAX_REQUEST_BYTES
        result = self._launcher(code)((PKEXEC_PATH, HELPER_PATH), payload, 2,
                                      MAX_RESPONSE_BYTES)
        self.assertEqual(result["stdout"], payload)
        self.assertEqual(result["stderr"], b"")

    def test_exact_stdout_and_stderr_limits_are_accepted_and_stderr_discarded(self):
        code = ("import sys; sys.stdin.buffer.read(); "
                "sys.stdout.buffer.write(b'O'*" + str(MAX_RESPONSE_BYTES) + "); "
                "sys.stderr.buffer.write(b'E'*" + str(MAX_STDERR_BYTES) + ")")
        result = self._launcher(code)((PKEXEC_PATH, HELPER_PATH), b"x", 3,
                                      MAX_RESPONSE_BYTES)
        self.assertEqual(len(result["stdout"]), MAX_RESPONSE_BYTES)
        self.assertEqual(result["stderr"], b"")
        self.assertFalse(result["timed_out"])

    def test_stdout_overflow_terminates_and_returns_stable_error(self):
        code = ("import sys; sys.stdin.buffer.read(); "
                "sys.stdout.buffer.write(b'X'*" + str(MAX_RESPONSE_BYTES + 1) + ")")
        with self.assertRaises(HelperLauncherError) as caught:
            self._launcher(code)((PKEXEC_PATH, HELPER_PATH), b"x", 3,
                                 MAX_RESPONSE_BYTES)
        self.assertEqual(caught.exception.code, "HELPER_STDOUT_LIMIT_EXCEEDED")

    def test_stderr_overflow_terminates_and_never_exposes_content(self):
        code = ("import sys; sys.stdin.buffer.read(); "
                "sys.stderr.buffer.write(b'S'*" + str(MAX_STDERR_BYTES + 1) + ")")
        with self.assertRaises(HelperLauncherError) as caught:
            self._launcher(code)((PKEXEC_PATH, HELPER_PATH), b"x", 3,
                                 MAX_RESPONSE_BYTES)
        self.assertEqual(caught.exception.code, "HELPER_STDERR_LIMIT_EXCEEDED")
        self.assertNotIn("SSSS", str(caught.exception))

    def test_deadline_kills_child_and_returns_timeout(self):
        code = "import sys,time; sys.stdin.buffer.read(); time.sleep(5)"
        result = self._launcher(code, grace=0.05)((PKEXEC_PATH, HELPER_PATH),
                                                   b"x", 1, MAX_RESPONSE_BYTES)
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["stdout"], b"")
        self.assertFalse(result["auth_denied"])

    def test_sigterm_ignored_child_is_killed_and_reaped(self):
        captured = []
        code = ("import sys,time,signal; sys.stdin.buffer.read(); "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(5)")
        def factory(argv, **kwargs):
            proc = subprocess.Popen([sys.executable, "-c", code], **kwargs)
            captured.append(proc)
            return proc
        started = time.monotonic()
        result = ProductionHelperLauncher(process_factory=factory, grace_seconds=0.05)(
            (PKEXEC_PATH, HELPER_PATH), b"x", 1, MAX_RESPONSE_BYTES)
        self.assertTrue(result["timed_out"])
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(captured[0].poll(), -9)

    def test_selector_setup_failure_terminates_and_reaps_child(self):
        captured = []
        def factory(argv, **kwargs):
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"], **kwargs)
            captured.append(proc)
            return proc
        launcher = ProductionHelperLauncher(process_factory=factory, grace_seconds=0.05)
        with mock.patch.object(launcher_module.selectors, "DefaultSelector",
                               side_effect=OSError("selector failure")):
            with self.assertRaises(HelperLauncherError) as caught:
                launcher((PKEXEC_PATH, HELPER_PATH), b"x", 2, MAX_RESPONSE_BYTES)
        self.assertEqual(caught.exception.code, "HELPER_PIPE_IO_FAILED")
        self.assertIsNotNone(captured[0].poll())

    def test_early_child_exit_returns_empty_output_for_transport_rejection(self):
        code = "import sys; sys.exit(0)"
        result = self._launcher(code)((PKEXEC_PATH, HELPER_PATH), b"request", 2,
                                      MAX_RESPONSE_BYTES)
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["stdout"], b"")
        self.assertEqual(result["stderr"], b"")

    def test_timeout_kills_descendant_in_same_process_group(self):
        with tempfile.NamedTemporaryFile(prefix="fc-helper-pid-", delete=False) as handle:
            pid_path = handle.name
        child_code = ("import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                      "time.sleep(5)")
        parent_code = (
            "import subprocess,sys,signal,time; "
            "p=subprocess.Popen([sys.executable,'-c'," + repr(child_code) + "]); "
            "open(" + repr(pid_path) + ",'w').write(str(p.pid)); "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(5)"
        )
        captured = []
        def factory(argv, **kwargs):
            proc = subprocess.Popen([sys.executable, "-c", parent_code], **kwargs)
            captured.append(proc)
            return proc
        try:
            result = ProductionHelperLauncher(process_factory=factory, grace_seconds=0.05)(
                (PKEXEC_PATH, HELPER_PATH), b"x", 1, MAX_RESPONSE_BYTES)
            self.assertTrue(result["timed_out"])
            self.assertEqual(captured[0].poll(), -9)
            with open(pid_path, "r") as handle:
                descendant_pid = int(handle.read())
            # The descendant must no longer be executing; it may briefly
            # remain as a zombie until the system reaper collects it.
            deadline = time.monotonic() + 1
            while time.monotonic() < deadline:
                try:
                    with open("/proc/{}/stat".format(descendant_pid), "r") as proc_stat:
                        state = proc_stat.read().split()[2]
                    if state == "Z":
                        break
                except IOError:
                    break
                time.sleep(0.02)
            else:
                self.fail("descendant process survived process-group termination")
        finally:
            try: os.unlink(pid_path)
            except OSError: pass

    def test_nonzero_exit_is_not_classified_as_authorization_denial(self):
        code = "import sys; sys.stdin.buffer.read(); sys.exit(77)"
        result = self._launcher(code)((PKEXEC_PATH, HELPER_PATH), b"x", 2,
                                      MAX_RESPONSE_BYTES)
        self.assertEqual(result["returncode"], 77)
        self.assertFalse(result["auth_denied"])

    def test_rejects_invalid_arguments_before_process_creation(self):
        called = []
        launcher = ProductionHelperLauncher(process_factory=lambda *a, **k: called.append(a))
        with self.assertRaises(HelperLauncherError) as caught:
            launcher(("/bin/sh", "-c", "id"), b"x", 2, MAX_RESPONSE_BYTES)
        self.assertEqual(caught.exception.code, "HELPER_LAUNCH_ARGUMENT_INVALID")
        self.assertEqual(called, [])

    def test_final_cleanup_handles_poll_exception_and_attempts_group_cleanup(self):
        class BrokenPollProcess(object):
            pid = 12345
            def __init__(self):
                self.stdin = mock.Mock()
                self.stdout = mock.Mock()
                self.stderr = mock.Mock()
                for stream in (self.stdin, self.stdout, self.stderr):
                    stream.closed = False
            def poll(self):
                raise RuntimeError("poll failed")

        process = BrokenPollProcess()
        selector = mock.Mock()
        launcher = ProductionHelperLauncher(grace_seconds=0.05)
        with mock.patch.object(ProductionHelperLauncher, "_terminate_group") as terminate:
            launcher._cleanup_after_call(process, selector)
        selector.close.assert_called_once_with()
        process.stdin.close.assert_called_once_with()
        process.stdout.close.assert_called_once_with()
        process.stderr.close.assert_called_once_with()
        terminate.assert_called_once_with(process, launcher._grace_seconds)

    def test_final_cleanup_suppresses_selector_and_stream_close_errors(self):
        class BrokenResourcesProcess(object):
            pid = 12346
            def __init__(self):
                self.stdin = mock.Mock()
                self.stdout = mock.Mock()
                self.stderr = mock.Mock()
                for stream in (self.stdin, self.stdout, self.stderr):
                    stream.closed = False
                    stream.close.side_effect = OSError("close failed")
            def poll(self):
                return 0

        process = BrokenResourcesProcess()
        selector = mock.Mock()
        selector.close.side_effect = OSError("selector close failed")
        launcher = ProductionHelperLauncher(grace_seconds=0.05)
        with mock.patch.object(ProductionHelperLauncher, "_terminate_group") as terminate:
            launcher._cleanup_after_call(process, selector)
        selector.close.assert_called_once_with()
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close.assert_called_once_with()
        terminate.assert_not_called()

    def test_spawn_error_is_normalized(self):
        def fail(*args, **kwargs):
            raise OSError("sensitive filesystem detail")
        launcher = ProductionHelperLauncher(process_factory=fail)
        with self.assertRaises(HelperLauncherError) as caught:
            launcher((PKEXEC_PATH, HELPER_PATH), b"x", 2, MAX_RESPONSE_BYTES)
        self.assertEqual(caught.exception.code, "HELPER_LAUNCH_FAILED")
        self.assertNotIn("sensitive", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
