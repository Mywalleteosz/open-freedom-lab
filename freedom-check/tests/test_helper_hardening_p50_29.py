import stat
import unittest
from types import SimpleNamespace
from unittest import mock
from helper import freedom_check_helper as helper
def fake_stat(mode, uid=0):
    return SimpleNamespace(st_mode=mode, st_uid=uid)
class HelperHardeningP5029Tests(unittest.TestCase):
    def test_self_integrity_accepts_root_owned_executable(self):
        path=helper.os.path.abspath("/usr/local/libexec/freedom-check-helper")
        parent=fake_stat(stat.S_IFDIR|0o755); artifact=fake_stat(stat.S_IFREG|0o755)
        with mock.patch.object(helper.os,"lstat",side_effect=[parent,parent,parent,artifact]):
            helper.verify_self_integrity(path)
    def test_self_integrity_rejects_parent_without_owner_search_permission(self):
        path=helper.os.path.abspath("/usr/local/libexec/freedom-check-helper")
        unsearchable=fake_stat(stat.S_IFDIR|0o644)
        with mock.patch.object(helper.os,"lstat",return_value=unsearchable):
            with self.assertRaisesRegex(helper.HelperError,"Helper parent directory is not trusted"):
                helper.verify_self_integrity(path)

    def test_executable_rejects_parent_without_owner_search_permission(self):
        unsearchable=fake_stat(stat.S_IFDIR|0o644)
        with mock.patch.object(helper.os,"lstat",return_value=unsearchable):
            with self.assertRaisesRegex(helper.HelperError,"untrusted executable directory"):
                helper.verify_executable("/usr/bin/systemctl")

    def test_sysctl_parent_rejects_missing_owner_search_permission(self):
        path=helper.KERNEL["randomize_va_space"]
        unsearchable=fake_stat(stat.S_IFDIR|0o644)
        with mock.patch.object(helper.os,"lstat",return_value=unsearchable):
            with self.assertRaisesRegex(helper.HelperError,"sysctl parent directory is not trusted"):
                helper.verify_sysctl_path(path)

    def test_self_integrity_rejects_non_root_owned_file(self):
        path=helper.os.path.abspath("/usr/local/libexec/freedom-check-helper")
        parent=fake_stat(stat.S_IFDIR|0o755); artifact=fake_stat(stat.S_IFREG|0o755,uid=500)
        with mock.patch.object(helper.os,"lstat",side_effect=[parent,parent,parent,artifact]):
            with self.assertRaisesRegex(helper.HelperError,"Helper file is not trusted"):
                helper.verify_self_integrity(path)
    def test_self_integrity_rejects_non_executable_file(self):
        path=helper.os.path.abspath("/usr/local/libexec/freedom-check-helper")
        parent=fake_stat(stat.S_IFDIR|0o755); artifact=fake_stat(stat.S_IFREG|0o644)
        with mock.patch.object(helper.os,"lstat",side_effect=[parent,parent,parent,artifact]):
            with self.assertRaisesRegex(helper.HelperError,"Helper file is not trusted"):
                helper.verify_self_integrity(path)
    def test_json_depth_limit_rejects_nesting_above_eight(self):
        raw='{"protocol":'+('['*9)+'"x"'+(']'*9)+'}'
        with self.assertRaisesRegex(helper.HelperError,"nesting depth exceeded"):
            helper.parse_request(raw)
    def test_json_depth_limit_allows_eight_levels(self):
        raw='{"protocol":'+('['*7)+'"x"'+(']'*7)+'}'
        with self.assertRaisesRegex(helper.HelperError,"invalid request fields"):
            helper.parse_request(raw)
    def test_json_depth_scanner_ignores_brackets_inside_strings(self):
        raw='{"protocol":"text [ {{{ ] ]","version":"1.1","request_id":"7f13c9d0-4c83-4b61-a2c2-123456789abc","audit_id":"18304f44-1b70-4101-89e2-6b06115b7da3","operation":"system.kernel_security"}'
        with self.assertRaisesRegex(helper.HelperError,"unsupported protocol"):
            helper.parse_request(raw)
    def test_json_depth_scanner_handles_escaped_quotes(self):
        raw='{"protocol":"x\\\"' + ('['*9) + '","version":"1.1","request_id":"7f13c9d0-4c83-4b61-a2c2-123456789abc","audit_id":"18304f44-1b70-4101-89e2-6b06115b7da3","operation":"system.kernel_security"}'
        with self.assertRaisesRegex(helper.HelperError,"unsupported protocol"):
            helper.parse_request(raw)

    def test_sysctl_parent_path_checker_rejects_unapproved_path(self):
        with self.assertRaisesRegex(helper.HelperError,"unapproved sysctl path"):
            helper.verify_sysctl_path("/etc/shadow")
    def test_sysctl_parent_path_checker_rejects_symlink_or_non_directory(self):
        path=helper.KERNEL["randomize_va_space"]
        with mock.patch.object(helper.os,"lstat",return_value=fake_stat(stat.S_IFLNK|0o777)):
            with self.assertRaisesRegex(helper.HelperError,"sysctl parent directory is not trusted"):
                helper.verify_sysctl_path(path)
    def test_sysctl_parent_path_checker_rejects_untrusted_owner(self):
        path=helper.KERNEL["randomize_va_space"]
        with mock.patch.object(helper.os,"lstat",return_value=fake_stat(stat.S_IFDIR|0o755,uid=500)):
            with self.assertRaisesRegex(helper.HelperError,"sysctl parent directory is not trusted"):
                helper.verify_sysctl_path(path)
if __name__=="__main__": unittest.main()
