import os
import stat
import tempfile
import unittest
from unittest import mock

from freedom_check.helper_adapter import HelperAdapterCollector
from freedom_check.helper_launcher import ProductionHelperLauncher
from freedom_check.helper_production import (
    _read_path_metadata, create_production_helper_collector,
)
from freedom_check.helper_transport import HelperTransport


class HelperProductionFactoryTests(unittest.TestCase):
    def test_lstat_metadata_reports_regular_file_without_following_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "target")
            link = os.path.join(directory, "link")
            with open(target, "w") as handle:
                handle.write("fixture")
            os.chmod(target, 0o750)
            os.symlink(target, link)

            regular = _read_path_metadata(target)
            symlink = _read_path_metadata(link)

        self.assertTrue(regular["is_regular"])
        self.assertFalse(regular["is_symlink"])
        self.assertEqual(regular["mode"], 0o750)
        self.assertTrue(symlink["is_symlink"])
        self.assertFalse(symlink["is_regular"])

    def test_factory_builds_exact_production_chain_without_spawning(self):
        process_factory = mock.Mock()
        collector = create_production_helper_collector(process_factory)

        self.assertIs(type(collector), HelperAdapterCollector)
        self.assertIs(type(collector.transport), HelperTransport)
        self.assertIs(type(collector.transport._launcher), ProductionHelperLauncher)
        self.assertIs(collector.transport._launcher._process_factory, process_factory)
        process_factory.assert_not_called()

    def test_factory_default_does_not_spawn_at_construction(self):
        with mock.patch("freedom_check.helper_launcher.subprocess.Popen") as popen:
            collector = create_production_helper_collector()
        self.assertIs(type(collector), HelperAdapterCollector)
        popen.assert_not_called()

    def test_metadata_reader_propagates_missing_path_for_fail_closed_transport(self):
        with self.assertRaises(OSError):
            _read_path_metadata("/definitely-not-a-freedom-check-helper")


if __name__ == "__main__":
    unittest.main()
