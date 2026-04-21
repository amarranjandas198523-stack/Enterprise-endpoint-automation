import unittest
from unittest.mock import patch, MagicMock
import os
import sys

# Add directory to sys.path to allow importing appsec_scanner
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import appsec_scanner

class TestAppSecScanner(unittest.TestCase):

    @patch('appsec_scanner.requests.get')
    @patch('appsec_scanner.time.sleep') # Mock sleep to speed up tests
    def test_run_zap_scan_success(self, mock_sleep, mock_get):
        # Setup mock responses for Spider start, Spider status, AScan start, AScan status, Alerts
        mock_resp_spider_start = MagicMock()
        mock_resp_spider_start.json.return_value = {"scan": "1"}

        mock_resp_spider_status = MagicMock()
        mock_resp_spider_status.json.return_value = {"status": "100"}

        mock_resp_ascan_start = MagicMock()
        mock_resp_ascan_start.json.return_value = {"scan": "2"}

        mock_resp_ascan_status = MagicMock()
        mock_resp_ascan_status.json.return_value = {"status": "100"}

        mock_resp_alerts = MagicMock()
        mock_resp_alerts.json.return_value = {"alerts": [{"risk": "High"}, {"risk": "Low"}]}

        mock_get.side_effect = [
            mock_resp_spider_start,
            mock_resp_spider_status,
            mock_resp_ascan_start,
            mock_resp_ascan_status,
            mock_resp_alerts
        ]

        # Should execute without raising exceptions
        appsec_scanner.run_zap_scan("http://example.com", "http://zap:8080", "api_key")

        self.assertEqual(mock_get.call_count, 5)

    @patch('appsec_scanner.requests.post')
    @patch('appsec_scanner.time.sleep') # Mock sleep
    def test_run_burp_scan_success(self, mock_sleep, mock_post):
        mock_resp_scan_start = MagicMock()
        mock_resp_scan_start.headers = {'Location': '12345'}
        mock_post.return_value = mock_resp_scan_start

        # Should execute without raising exceptions
        appsec_scanner.run_burp_scan("http://example.com", "http://burp:1337", "api_key")

        mock_post.assert_called_once()
        self.assertEqual(mock_post.call_args[1]['json']['urls'][0], "http://example.com")


if __name__ == '__main__':
    unittest.main()
