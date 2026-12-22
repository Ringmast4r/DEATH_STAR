import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dashboard import IPIntelligence  # noqa: E402

IP2LOCATION_KEYLESS = {
    "ip": "8.8.8.8", "country_code": "US", "country_name": "United States of America",
    "region_name": "California", "city_name": "Mountain View",
    "latitude": 37.38605, "longitude": -122.08385, "asn": "15169", "as": "Google LLC",
}


def fake_urlopen(payload):
    response = MagicMock()
    response.read.return_value = json.dumps(payload).encode()
    cm = MagicMock()
    cm.__enter__.return_value = response
    cm.__exit__.return_value = False
    return MagicMock(return_value=cm)


def requested_url(mock_urlopen):
    request = mock_urlopen.call_args[0][0]
    return request.full_url


class TestIP2LocationProvider(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {}, clear=False)
        self.env.start()
        os.environ.pop("IP2LOCATION_API_KEY", None)
        os.environ.pop("GEOIP_PROVIDER", None)

    def tearDown(self):
        self.env.stop()

    def test_ip2location_keyless_lookup(self):
        intel = IPIntelligence(provider="ip2location")
        with patch("urllib.request.urlopen", fake_urlopen(IP2LOCATION_KEYLESS)) as mock_open:
            geo = intel.get_geolocation("8.8.8.8")
        self.assertEqual(requested_url(mock_open), "https://api.ip2location.io/?ip=8.8.8.8")
        self.assertEqual(geo["country"], "United States of America")
        self.assertEqual(geo["countryCode"], "US")
        self.assertEqual(geo["city"], "Mountain View")
        self.assertEqual(geo["isp"], "Unknown")  # keyless responses have no isp
        self.assertEqual(geo["org"], "Google LLC")
        self.assertEqual(geo["as"], "AS15169 Google LLC")

    def test_ip2location_api_key_lookup(self):
        payload = dict(IP2LOCATION_KEYLESS, isp="Google LLC")
        intel = IPIntelligence(provider="ip2location", api_key="flag-key")
        with patch("urllib.request.urlopen", fake_urlopen(payload)) as mock_open:
            geo = intel.get_geolocation("8.8.8.8")
        self.assertEqual(requested_url(mock_open), "https://api.ip2location.io/?ip=8.8.8.8&key=flag-key")
        self.assertEqual(geo["isp"], "Google LLC")

        os.environ["IP2LOCATION_API_KEY"] = "env-key"
        intel = IPIntelligence(provider="ip2location")
        with patch("urllib.request.urlopen", fake_urlopen(payload)) as mock_open:
            intel.get_geolocation("8.8.8.8")
        self.assertEqual(requested_url(mock_open), "https://api.ip2location.io/?ip=8.8.8.8&key=env-key")

    def test_ip2location_error_fallback(self):
        intel = IPIntelligence(provider="ip2location", api_key="bad-key")
        error = {"error": {"error_code": 10000, "error_message": "Invalid API key."}}
        with patch("urllib.request.urlopen", fake_urlopen(error)):
            geo = intel.get_geolocation("8.8.8.8")
        self.assertEqual(geo["country"], "Unknown")
        self.assertEqual(geo["countryCode"], "??")
        self.assertNotIn("8.8.8.8", intel.cache)

    def test_default_provider_is_ip_api(self):
        intel = IPIntelligence()
        self.assertEqual(intel.provider, "ip-api")
        payload = {"status": "success", "country": "United States", "countryCode": "US",
                   "city": "Ashburn", "isp": "Google LLC", "org": "Google Public DNS",
                   "as": "AS15169 Google LLC"}
        with patch("urllib.request.urlopen", fake_urlopen(payload)) as mock_open:
            geo = intel.get_geolocation("8.8.8.8")
        self.assertTrue(requested_url(mock_open).startswith("http://ip-api.com/json/8.8.8.8"))
        self.assertEqual(geo["city"], "Ashburn")

        os.environ["GEOIP_PROVIDER"] = "ip2location"
        self.assertEqual(IPIntelligence().provider, "ip2location")

    def test_invalid_provider(self):
        with self.assertRaises(ValueError):
            IPIntelligence(provider="unknown")

