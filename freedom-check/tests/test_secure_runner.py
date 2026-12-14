"""Safe configuration and boundary tests; no child process is executed."""
import unittest
from unittest import mock

from freedom_check.secure_runner import (
    CommandRegistry,
    CommandSpec,
    DEFAULT_REGISTRY,
    SecureRunner,
    UnknownCommandError,
    _nonzero_error_code,
    _open_verified_executable,
)


class SecureRunnerContractTests(unittest.TestCase):
    def test_default_registry_contains_only_static_ids(self):
        self.assertIn("system.uname", DEFAULT_REGISTRY.ids())
        self.assertIn("network.tcp_listeners", DEFAULT_REGISTRY.ids())
        self.assertIn("systemd.active_services", DEFAULT_REGISTRY.ids())
        self.assertIn("systemd.enabled_services", DEFAULT_REGISTRY.ids())
        self.assertIn("security.nft_ruleset", DEFAULT_REGISTRY.ids())
        self.assertIn("systemd.nftables_state", DEFAULT_REGISTRY.ids())
        self.assertEqual(
            DEFAULT_REGISTRY.get("systemd.nftables_state").args[-1],
            "nftables.service",
        )
        self.assertIn("systemd.sshd_state", DEFAULT_REGISTRY.ids())
        self.assertIn("systemd.ssh_units", DEFAULT_REGISTRY.ids())
        self.assertEqual(
            DEFAULT_REGISTRY.get("systemd.ssh_units").args,
            ("list-unit-files", "--type=service", "--no-legend", "--no-pager"),
        )
        self.assertIn("security.suid_sgid", DEFAULT_REGISTRY.ids())
        self.assertIn("systemd.smb_services", DEFAULT_REGISTRY.ids())
        self.assertIn("systemd.smb_sockets", DEFAULT_REGISTRY.ids())
        self.assertIn("security.smb_processes", DEFAULT_REGISTRY.ids())
        self.assertIn("security.smb_listeners", DEFAULT_REGISTRY.ids())
        self.assertIn("privacy.mount_inventory", DEFAULT_REGISTRY.ids())
        mount_spec = DEFAULT_REGISTRY.get("privacy.mount_inventory")
        self.assertEqual(mount_spec.executable, "/bin/findmnt")
        self.assertEqual(mount_spec.args, ("-rn", "-o", "TARGET,FSTYPE"))

    def test_rpm_inventory_command_is_fixed_bounded_and_tab_delimited(self):
        spec = DEFAULT_REGISTRY.get("system.rpm_packages")
        self.assertEqual(spec.executable, "/usr/bin/rpm")
        self.assertEqual(spec.args[:2], ("-qa", "--qf"))
        self.assertIn("\t", spec.args[2])
        self.assertIn("\n", spec.args[2])
        self.assertEqual(spec.max_stdout_bytes, 512 * 1024)
        self.assertNotIn("shell", spec.args)

    def test_new_security_commands_have_fixed_executables_and_arguments(self):
        self.assertEqual(
            DEFAULT_REGISTRY.get("security.nft_ruleset").executable,
            "/usr/sbin/nft",
        )
        self.assertEqual(
            DEFAULT_REGISTRY.get("security.suid_sgid").executable,
            "/bin/find",
        )
        self.assertEqual(
            DEFAULT_REGISTRY.get("systemd.active_services").executable,
            "/bin/systemctl",
        )

    def test_p13_network_commands_are_static_and_shell_free(self):
        expected = {
            "network.ip_links": ("/sbin/ip", ("-json", "link", "show")),
            "network.routes": ("/sbin/ip", ("-json", "route", "show", "table", "all")),
            "network.udp_listeners": ("/usr/sbin/ss", ("-H", "-lun")),
            "network.connections": ("/usr/sbin/ss", ("-H", "-tun", "state", "established")),
            "network.listener_processes": ("/usr/sbin/ss", ("-H", "-lntup")),
            "network.ipv6": ("/sbin/ip", ("-6", "-json", "address", "show")),
            "network.local_services": ("/usr/sbin/ss", ("-H", "-lntu")),
            "network.vpn_interfaces": ("/sbin/ip", ("-json", "link", "show")),
        }
        for command_id, (executable, args) in expected.items():
            spec = DEFAULT_REGISTRY.get(command_id)
            self.assertEqual(spec.executable, executable)
            self.assertEqual(spec.args, args)
            self.assertNotIn("shell", spec.args)

    def test_sshd_state_command_uses_fixed_systemctl_arguments(self):
        spec = DEFAULT_REGISTRY.get("systemd.sshd_state")
        self.assertEqual(spec.executable, "/bin/systemctl")
        self.assertEqual(spec.args, (
            "show", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
            "-p", "UnitFileState", "sshd.service",
        ))

    def test_samba_state_commands_use_fixed_systemctl_arguments(self):
        expected = {
            "systemd.smb_state": "smb.service",
            "systemd.nmb_state": "nmb.service",
        }
        for command_id, unit in expected.items():
            with self.subTest(command_id=command_id):
                spec = DEFAULT_REGISTRY.get(command_id)
                self.assertEqual(spec.executable, "/bin/systemctl")
                self.assertEqual(spec.args, (
                    "show", "-p", "LoadState", "-p", "ActiveState",
                    "-p", "SubState", "-p", "UnitFileState", unit,
                ))

    def test_smb_inventory_commands_are_fixed_and_shell_free(self):
        expected = {
            "systemd.smb_services": (
                "/bin/systemctl",
                ("list-units", "--all", "--type=service", "--no-legend", "--no-pager"),
            ),
            "systemd.smb_sockets": (
                "/bin/systemctl",
                ("list-units", "--all", "--type=socket", "--no-legend", "--no-pager"),
            ),
            "security.smb_processes": ("/bin/ps", ("-eo", "comm=")),
            "security.smb_listeners": ("/usr/sbin/ss", ("-H", "-lntu")),
        }
        for command_id, (executable, args) in expected.items():
            with self.subTest(command_id=command_id):
                spec = DEFAULT_REGISTRY.get(command_id)
                self.assertEqual(spec.executable, executable)
                self.assertEqual(spec.args, args)
                self.assertNotIn("shell", spec.args)

    def test_nonzero_permission_error_is_classified_without_retaining_text(self):
        self.assertEqual(_nonzero_error_code(b"netlink: Error: Operation not permitted"),
                         "COMMAND_PERMISSION_DENIED")
        self.assertEqual(_nonzero_error_code(b"Permission denied"),
                         "COMMAND_PERMISSION_DENIED")
        self.assertEqual(_nonzero_error_code(b"some unrelated error"),
                         "COMMAND_NONZERO_EXIT")

    def test_duplicate_command_ids_are_rejected(self):
        spec = CommandSpec("test.command", "/bin/uname", ("-a",))
        with self.assertRaises(ValueError):
            CommandRegistry((spec, spec))

    def test_relative_executable_is_rejected(self):
        with self.assertRaises(ValueError):
            CommandSpec("bad", "uname")

    def test_timeout_above_global_limit_is_rejected(self):
        with self.assertRaises(ValueError):
            CommandSpec("bad", "/bin/uname", timeout_seconds=6)

    def test_zero_output_limit_is_rejected(self):
        with self.assertRaises(ValueError):
            CommandSpec("bad", "/bin/uname", max_stdout_bytes=0)

    def test_output_limit_above_global_limit_is_rejected(self):
        with self.assertRaises(ValueError):
            CommandSpec("bad", "/bin/uname", max_stderr_bytes=65537)

    def test_mutable_argument_list_is_rejected(self):
        with self.assertRaises(ValueError):
            CommandSpec("bad", "/bin/uname", ["-a"])  # type: ignore[arg-type]

    def test_nul_byte_argument_is_rejected(self):
        with self.assertRaises(ValueError):
            CommandSpec("bad", "/bin/uname", ("bad\x00arg",))

    def test_unknown_command_is_rejected_before_process_creation(self):
        runner = SecureRunner()
        with mock.patch("freedom_check.secure_runner.subprocess.Popen") as popen:
            with self.assertRaises(UnknownCommandError):
                runner.run("system.run-anything")
            popen.assert_not_called()

    def test_path_outside_trusted_directories_is_rejected(self):
        with self.assertRaises(ValueError):
            _open_verified_executable("/tmp/untrusted-tool")

    def test_non_normalized_path_is_rejected(self):
        with self.assertRaises(ValueError):
            _open_verified_executable("/bin/../bin/uname")

    def test_runner_exposes_only_command_id_argument(self):
        import inspect
        parameters = list(inspect.signature(SecureRunner.run).parameters)
        self.assertEqual(parameters, ["self", "command_id"])


if __name__ == "__main__":
    unittest.main()
