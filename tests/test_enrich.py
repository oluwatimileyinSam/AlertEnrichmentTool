"""Tests for the IOC handling in checker.py: refang, type detection, private IPs, URL lookups, JSON report."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import checker


def fake_response(status_code, json_data=None):
    response = mock.Mock()
    response.status_code = status_code
    response.json.return_value = json_data
    return response


def vt_json(malicious, suspicious=0):
    return {"data": {"attributes": {"last_analysis_stats": {"malicious": malicious, "suspicious": suspicious}}}}


def run_quietly(func, *args):
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        result = func(*args)
    return result, buffer.getvalue()


class BaseTest(unittest.TestCase):
    def setUp(self):
        checker.flagged.clear()
        checker.results.clear()


class TestRefang(unittest.TestCase):
    def test_defanged_url(self):
        self.assertEqual(checker.refang("hxxp://evil[.]com/login"), "http://evil.com/login")

    def test_defanged_https_url(self):
        self.assertEqual(checker.refang("hXXps[://]bad[.]site"), "https://bad.site")

    def test_defanged_ip(self):
        self.assertEqual(checker.refang("185.220.101[.]4"), "185.220.101.4")

    def test_other_dot_styles(self):
        self.assertEqual(checker.refang("evil(.)com"), "evil.com")
        self.assertEqual(checker.refang("evil[dot]com"), "evil.com")

    def test_normal_ioc_unchanged(self):
        self.assertEqual(checker.refang("  google.com \n"), "google.com")


class TestDetectType(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(checker.detect_type("8.8.8.8"), "ip")

    def test_ipv6(self):
        self.assertEqual(checker.detect_type("2001:4860:4860::8888"), "ip")

    def test_domain(self):
        self.assertEqual(checker.detect_type("malware.wicar.org"), "domain")

    def test_url(self):
        self.assertEqual(checker.detect_type("http://evil.com/login.php"), "url")

    def test_hashes(self):
        self.assertEqual(checker.detect_type("44d88612fea8a8f36de82e1278abb02f"), "hash")
        self.assertEqual(checker.detect_type("a" * 40), "hash")
        self.assertEqual(checker.detect_type("B" * 64), "hash")

    def test_garbage(self):
        self.assertIsNone(checker.detect_type("not an ioc"))
        self.assertIsNone(checker.detect_type("999.1.1.1"))


class TestPrivateIP(unittest.TestCase):
    def test_private_and_reserved(self):
        for ip in ["10.0.0.5", "192.168.1.1", "172.16.4.4", "127.0.0.1", "169.254.1.1"]:
            self.assertTrue(checker.is_private_ip(ip), ip)

    def test_public(self):
        self.assertFalse(checker.is_private_ip("8.8.8.8"))

    def test_not_an_ip(self):
        self.assertFalse(checker.is_private_ip("google.com"))


class TestURLLookup(BaseTest):
    @mock.patch("checker.requests.get")
    def test_url_uses_base64_id(self, mock_get):
        mock_get.return_value = fake_response(200, vt_json(7))
        _, out = run_quietly(checker.check_url, "http://evil.com/")
        self.assertTrue(mock_get.call_args[0][0].endswith("/urls/aHR0cDovL2V2aWwuY29tLw"))
        self.assertIn("[SUSPICIOUS] http://evil.com/", out)
        self.assertEqual(checker.flagged, ["http://evil.com/ (VirusTotal: 7 engines)"])


class TestEnrich(BaseTest):
    @mock.patch("checker.time.sleep")
    @mock.patch("checker.check_hash")
    @mock.patch("checker.check_url")
    @mock.patch("checker.check_domain")
    @mock.patch("checker.check_ip", return_value=True)
    def test_mixed_list_goes_to_the_right_lookup(self, m_ip, m_domain, m_url, m_hash, m_sleep):
        iocs = ["8.8.8.8", "evil[.]com", "hxxp://evil[.]com/a", "44d88612fea8a8f36de82e1278abb02f"]
        run_quietly(checker.enrich, iocs)
        m_ip.assert_called_once_with("8.8.8.8")
        m_domain.assert_called_once_with("evil.com")
        m_url.assert_called_once_with("http://evil.com/a")
        m_hash.assert_called_once_with("44d88612fea8a8f36de82e1278abb02f")
        self.assertEqual(m_sleep.call_count, 2)  # waits between the 3 VirusTotal calls, not before the first

    @mock.patch("checker.check_ip")
    def test_private_ip_is_skipped(self, m_ip):
        _, out = run_quietly(checker.enrich, ["192.168.1.10"])
        m_ip.assert_not_called()
        self.assertIn("[SKIPPED] 192.168.1.10", out)
        self.assertEqual(checker.results[0]["verdict"], "SKIPPED")

    @mock.patch("checker.check_ip", return_value=True)
    def test_duplicates_checked_once(self, m_ip):
        run_quietly(checker.enrich, ["8.8.8.8", "8.8.8[.]8", "8.8.8.8"])
        m_ip.assert_called_once_with("8.8.8.8")

    @mock.patch("checker.check_ip", return_value=False)
    def test_abuseipdb_stops_after_bad_key(self, m_ip):
        _, out = run_quietly(checker.enrich, ["8.8.8.8", "1.1.1.1"])
        m_ip.assert_called_once_with("8.8.8.8")
        self.assertIn("[NOT CHECKED] 1.1.1.1", out)
        self.assertEqual(checker.results[-1]["verdict"], "NO DATA")

    def test_unknown_type_is_reported(self):
        _, out = run_quietly(checker.enrich, ["hello world"])
        self.assertIn("[UNKNOWN TYPE] hello world", out)


class TestCollect(unittest.TestCase):
    def test_ioc_and_file_together(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# alert 4471\nevil[.]com\n\n1.2.3.4\n")
        try:
            args = checker.parse_args(["--ioc", "8.8.8.8", "--file", f.name])
            self.assertEqual(checker.collect_iocs(args), ["8.8.8.8", "evil.com", "1.2.3.4"])
        finally:
            os.remove(f.name)


class TestJSONReport(BaseTest):
    def test_report_file_contents(self):
        checker.record("1.2.3.4", "ip", "AbuseIPDB", "SUSPICIOUS", "score: 90")
        checker.flagged.append("1.2.3.4 (AbuseIPDB score: 90)")
        with tempfile.TemporaryDirectory() as folder:
            path = checker.save_json(folder)
            with open(path) as f:
                report = json.load(f)
        self.assertEqual(report["total"], 1)
        self.assertEqual(report["flagged"], 1)
        self.assertEqual(report["results"][0]["indicator"], "1.2.3.4")
        self.assertEqual(report["results"][0]["verdict"], "SUSPICIOUS")

    @mock.patch("checker.requests.get")
    def test_vt_result_is_recorded(self, mock_get):
        mock_get.return_value = fake_response(200, vt_json(0))
        run_quietly(checker.check_domain, "google.com")
        self.assertEqual(checker.results[0]["type"], "domain")
        self.assertEqual(checker.results[0]["verdict"], "CLEAN")

    @mock.patch("checker.requests.get")
    def test_no_data_is_recorded(self, mock_get):
        mock_get.return_value = fake_response(404)
        run_quietly(checker.check_hash, "a" * 64)
        self.assertEqual(checker.results[0]["verdict"], "NO DATA")


if __name__ == "__main__":
    unittest.main()