"""Unit tests for checker.py. All API calls are mocked."""
import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

import requests

import checker


def fake_response(status_code, json_data=None):
    response = mock.Mock()
    response.status_code = status_code
    response.json.return_value = json_data
    return response


def vt_json(malicious, suspicious=0):
    return {"data": {"attributes": {"last_analysis_stats": {"malicious": malicious, "suspicious": suspicious}}}}


def abuse_json(score, country="US", reports=10):
    return {"data": {"abuseConfidenceScore": score, "countryCode": country, "totalReports": reports}}


def run_quietly(func, *args):
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        result = func(*args)
    return result, buffer.getvalue()


class BaseTest(unittest.TestCase):
    def setUp(self):
        checker.flagged.clear()
        checker.results.clear()


class TestAbuseIPDB(BaseTest):
    @mock.patch("checker.requests.get")
    def test_high_score_ip_is_flagged(self, mock_get):
        mock_get.return_value = fake_response(200, abuse_json(66, reports=54))
        keep_going, out = run_quietly(checker.check_ip, "181.215.65.37")
        self.assertTrue(keep_going)
        self.assertIn("SUSPICIOUS 181.215.65.37", out)
        self.assertEqual(checker.flagged, ["181.215.65.37 (AbuseIPDB score: 66)"])

    @mock.patch("checker.requests.get")
    def test_score_25_is_the_threshold(self, mock_get):
        mock_get.return_value = fake_response(200, abuse_json(25))
        run_quietly(checker.check_ip, "10.0.0.1")
        self.assertEqual(len(checker.flagged), 1)

    @mock.patch("checker.requests.get")
    def test_low_score_ip_is_not_flagged(self, mock_get):
        mock_get.return_value = fake_response(200, abuse_json(24))
        keep_going, out = run_quietly(checker.check_ip, "8.8.8.8")
        self.assertTrue(keep_going)
        self.assertNotIn("SUSPICIOUS", out)
        self.assertEqual(checker.flagged, [])

    @mock.patch("checker.requests.get")
    def test_bad_key_stops_the_run(self, mock_get):
        mock_get.return_value = fake_response(401)
        keep_going, out = run_quietly(checker.check_ip, "8.8.8.8")
        self.assertFalse(keep_going)
        self.assertIn("AbuseIPDB key rejected", out)

    @mock.patch("checker.requests.get")
    def test_rate_limit_stops_the_run(self, mock_get):
        mock_get.return_value = fake_response(429)
        keep_going, out = run_quietly(checker.check_ip, "8.8.8.8")
        self.assertFalse(keep_going)
        self.assertIn("rate limit", out)

    @mock.patch("checker.requests.get")
    def test_server_error_skips_ip(self, mock_get):
        mock_get.return_value = fake_response(500)
        keep_going, out = run_quietly(checker.check_ip, "8.8.8.8")
        self.assertTrue(keep_going)
        self.assertIn("request failed: 500", out)

    @mock.patch("checker.requests.get")
    def test_network_error_does_not_crash(self, mock_get):
        mock_get.side_effect = requests.ConnectionError("no internet")
        keep_going, out = run_quietly(checker.check_ip, "8.8.8.8")
        self.assertTrue(keep_going)
        self.assertIn("network problem", out)


class TestVirusTotal(BaseTest):
    @mock.patch("checker.requests.get")
    def test_malicious_domain_is_flagged(self, mock_get):
        mock_get.return_value = fake_response(200, vt_json(13, 1))
        _, out = run_quietly(checker.check_domain, "malware.wicar.org")
        self.assertIn("[SUSPICIOUS] malware.wicar.org", out)
        self.assertEqual(checker.flagged, ["malware.wicar.org (VirusTotal: 13 engines)"])
        self.assertTrue(mock_get.call_args[0][0].endswith("/domains/malware.wicar.org"))

    @mock.patch("checker.requests.get")
    def test_clean_domain_is_not_flagged(self, mock_get):
        mock_get.return_value = fake_response(200, vt_json(0))
        _, out = run_quietly(checker.check_domain, "google.com")
        self.assertIn("[CLEAN] google.com", out)
        self.assertEqual(checker.flagged, [])

    @mock.patch("checker.requests.get")
    def test_malicious_hash_is_flagged(self, mock_get):
        file_hash = "44d88612fea8a8f36de82e1278abb02f"
        mock_get.return_value = fake_response(200, vt_json(64))
        _, out = run_quietly(checker.check_hash, file_hash)
        self.assertIn(f"[SUSPICIOUS] {file_hash}", out)
        self.assertTrue(mock_get.call_args[0][0].endswith(f"/files/{file_hash}"))

    @mock.patch("checker.requests.get")
    def test_unknown_hash_returns_none(self, mock_get):
        mock_get.return_value = fake_response(404)
        data, out = run_quietly(checker.vt_get, "https://example/x", "abc123")
        self.assertIsNone(data)
        self.assertIn("[UNKNOWN] abc123", out)

    @mock.patch("checker.requests.get")
    def test_bad_key_returns_none(self, mock_get):
        mock_get.return_value = fake_response(401)
        data, out = run_quietly(checker.vt_get, "https://example/x", "google.com")
        self.assertIsNone(data)
        self.assertIn("VirusTotal key rejected", out)

    @mock.patch("checker.requests.get")
    def test_rate_limit_returns_none(self, mock_get):
        mock_get.return_value = fake_response(429)
        data, out = run_quietly(checker.vt_get, "https://example/x", "google.com")
        self.assertIsNone(data)
        self.assertIn("rate limit", out)

    @mock.patch("checker.requests.get")
    def test_network_error_returns_none(self, mock_get):
        mock_get.side_effect = requests.Timeout("too slow")
        data, out = run_quietly(checker.vt_get, "https://example/x", "google.com")
        self.assertIsNone(data)
        self.assertIn("network problem", out)


class TestVerdict(BaseTest):
    def test_verdict_lists_flagged_items(self):
        checker.flagged.extend(["1.2.3.4 (AbuseIPDB score: 90)", "bad.com (VirusTotal: 5 engines)"])
        _, out = run_quietly(checker.print_verdict)
        self.assertIn("2 item(s) need investigation", out)
        self.assertIn(" - bad.com (VirusTotal: 5 engines)", out)

    def test_verdict_when_nothing_flagged(self):
        _, out = run_quietly(checker.print_verdict)
        self.assertIn("Nothing flagged. All items clean.", out)

    def test_failed_lookups_are_not_called_clean(self):
        checker.record("8.8.8.8", "ip", "AbuseIPDB", "NO DATA", "API key rejected")
        _, out = run_quietly(checker.print_verdict)
        self.assertNotIn("All items clean", out)
        self.assertIn("NOT a clean result", out)
        self.assertIn("1 item(s) could not be checked", out)
        self.assertIn(" - 8.8.8.8", out)

    def test_flagged_and_failed_both_shown(self):
        checker.flagged.append("1.2.3.4 (AbuseIPDB score: 90)")
        checker.record("bad.com", "domain", "VirusTotal", "NO DATA")
        _, out = run_quietly(checker.print_verdict)
        self.assertIn("1 item(s) need investigation", out)
        self.assertIn("1 item(s) could not be checked", out)

    @mock.patch("checker.requests.get")
    def test_bad_key_is_recorded_as_no_data(self, mock_get):
        mock_get.return_value = fake_response(401)
        run_quietly(checker.check_ip, "8.8.8.8")
        self.assertEqual(checker.results[0]["verdict"], "NO DATA")


if __name__ == "__main__":
    unittest.main()
