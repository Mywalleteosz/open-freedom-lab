"""ALTRepo advisory cache and RPM EVR comparison tests."""
import io
import json
import os
import stat
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from freedom_check.advisory_cache import (
    AdvisoryCacheError, API_URL, advisory_cache_path, load_advisory_cache,
    refresh_advisory_cache, rpmvercmp, compare_evr,
)


class FakeResponse:
    def __init__(self, payload, final_url=None):
        self._stream = io.BytesIO(payload)
        self.status = 200
        self.final_url = final_url

    def geturl(self):
        return self.final_url or API_URL

    def read(self, size=-1):
        return self._stream.read(size)

    def close(self):
        self._stream.close()


def sample_page():
    return {
        "request_args": {
            "branch": "p10", "type": "packages", "page": 1,
            "limit": 100, "state": "all", "public_only": True,
        },
        "length": 2,
        "erratas": [
            {
                "is_discarded": False, "branch": "p10", "eh_type": "task",
                "errata_id": "ALT-PU-2026-1234-1",
                "vulnerabilities": [
                    {"id": "CVE-2026-12345", "type": "vuln"},
                    {"id": "50000", "type": "bug"},
                ],
                "packages": [{
                    "pkg_name": "openssl", "pkg_version": "3.2.1",
                    "pkg_release": "alt1",
                }],
            },
            {
                "is_discarded": False, "branch": "p10", "eh_type": "task",
                "errata_id": "ALT-PU-2026-1235-1",
                "vulnerabilities": [{"id": "50001", "type": "bug"}],
                "packages": [{
                    "pkg_name": "not-security", "pkg_version": "1.0",
                    "pkg_release": "alt1",
                }],
            },
        ],
    }


class RPMVersionTests(unittest.TestCase):
    def test_numeric_segments_are_compared_numerically(self):
        self.assertGreater(rpmvercmp("1.10", "1.9"), 0)

    def test_tilde_sorts_before_base_release(self):
        self.assertLess(rpmvercmp("1.0~rc1", "1.0"), 0)

    def test_caret_sorts_after_base_before_next_segment(self):
        self.assertGreater(rpmvercmp("1.0^git1", "1.0"), 0)
        self.assertLess(rpmvercmp("1.0^git1", "1.0.1"), 0)

    def test_release_is_compared_after_version(self):
        self.assertGreater(
            compare_evr((0, "1.0", "alt2"), (0, "1.0", "alt1")), 0
        )

    def test_epoch_is_compared_first(self):
        self.assertGreater(
            compare_evr((1, "1.0", "alt1"), (0, "99.0", "alt99")), 0
        )


class AdvisoryCacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"XDG_CACHE_HOME": self.temp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_refresh_writes_owner_only_cache_and_filters_non_vulnerability_updates(self):
        payload = json.dumps(sample_page()).encode("utf-8")
        calls = []

        def opener(request, timeout):
            calls.append((request.full_url, timeout))
            return FakeResponse(payload)

        now = datetime.now(timezone.utc)
        cache = refresh_advisory_cache(opener=opener, now=now)
        loaded, error, age = load_advisory_cache("p10")
        path = advisory_cache_path("p10")

        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0][0].startswith(API_URL + "?"))
        self.assertEqual(cache["errata_records_scanned"], 2)
        self.assertEqual([item["name"] for item in cache["packages"]], ["openssl"])
        self.assertEqual(cache["packages"][0]["vulnerability_count"], 1)
        self.assertIsNone(error)
        self.assertEqual(loaded["packages"], cache["packages"])
        self.assertIsNotNone(age)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_refresh_rejects_redirect_to_another_host(self):
        payload = json.dumps(sample_page()).encode("utf-8")
        with self.assertRaises(AdvisoryCacheError):
            refresh_advisory_cache(
                opener=lambda request, timeout: FakeResponse(
                    payload, "https://example.invalid/api/errata/find_erratas"
                )
            )
        self.assertFalse(os.path.exists(advisory_cache_path("p10")))

    def test_stale_cache_is_not_accepted(self):
        payload = json.dumps(sample_page()).encode("utf-8")
        old = datetime.now(timezone.utc) - timedelta(days=8)
        refresh_advisory_cache(opener=lambda request, timeout: FakeResponse(payload), now=old)
        cache, error, _ = load_advisory_cache("p10")
        self.assertIsNone(cache)
        self.assertEqual(error, "SECURITY_ADVISORY_CACHE_STALE")

    def test_unsupported_branch_is_rejected(self):
        with self.assertRaises(AdvisoryCacheError):
            advisory_cache_path("sisyphus")

    def test_audit_cache_read_does_not_call_network(self):
        with mock.patch("freedom_check.advisory_cache.urlopen",
                        side_effect=AssertionError("network access is forbidden")):
            cache, error, _ = load_advisory_cache("p10")
        self.assertIsNone(cache)
        self.assertEqual(error, "SECURITY_ADVISORY_CACHE_MISSING")


if __name__ == "__main__":
    unittest.main()
