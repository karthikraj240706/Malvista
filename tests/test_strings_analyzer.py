import unittest

from backend.analyzer.strings_analyzer import classify, extract_strings


class StringTests(unittest.TestCase):
    def test_finds_ascii_url(self):
        data = b"\x00\x01http://example.test/payload.exe\x00\x02"
        result = extract_strings(data)
        values = [item["value"] for item in result["items"]]
        self.assertIn("http://example.test/payload.exe", values)
        self.assertGreaterEqual(result["category_counts"]["URL"], 1)

    def test_finds_utf16_registry_path(self):
        text = "HKEY_CURRENT_USER\\Software\\Test"
        data = b"\x00\x00" + text.encode("utf-16-le") + b"\x00\x00"
        result = extract_strings(data)
        self.assertGreaterEqual(result["category_counts"]["Registry path"], 1)

    def test_real_ip_is_flagged_but_version_numbers_are_not(self):
        self.assertIn("IP address", classify("connect to 192.168.1.10 now"))
        self.assertEqual(classify("10.0.19041.1"), [])
        self.assertEqual(classify("6.1.7601.17514"), [])

    def test_manifest_version_is_not_an_ip(self):
        self.assertEqual(classify('version="6.0.0.0"'), [])
        self.assertEqual(classify('<assemblyIdentity version="5.1.0.0"'), [])
        self.assertIn("IP address", classify("beacon to 203.0.113.7:8080"))

    def test_plain_text_is_not_flagged(self):
        self.assertEqual(classify("Hello world"), [])


if __name__ == "__main__":
    unittest.main()