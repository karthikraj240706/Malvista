import tempfile
import unittest
from pathlib import Path

from backend.analyzer.yara_analyzer import analyze_yara


def scan(payload: bytes):
    with tempfile.TemporaryDirectory() as folder:
        sample = Path(folder) / "sample.bin"
        sample.write_bytes(payload)
        result = analyze_yara(sample)
    return result, [m["rule"] for m in result["matches"]]


class YaraTests(unittest.TestCase):
    def test_demo_marker_matches(self):
        result, names = scan(b"MZ" + b"\x00" * 64 + b"MALVISTA-DEMO-TEST-MARKER")
        self.assertTrue(result["available"])
        self.assertIn("MALVISTA_Demo_Marker", names)

    def test_clean_file_has_no_matches(self):
        _, names = scan(b"MZ" + b"\x00" * 200)
        self.assertEqual(names, [])

    def test_injection_api_names_match_when_all_three_present(self):
        payload = b"MZ" + b"\x00" * 64 + b"VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread"
        _, names = scan(payload)
        self.assertIn("MALVISTA_Process_Injection_API_Names", names)

    def test_two_of_three_injection_apis_do_not_match(self):
        payload = b"MZ" + b"\x00" * 64 + b"VirtualAllocEx\x00WriteProcessMemory"
        _, names = scan(payload)
        self.assertNotIn("MALVISTA_Process_Injection_API_Names", names)

    def test_rules_only_apply_to_files_starting_with_mz(self):
        _, names = scan(b"NOTPE" + b"\x00" * 64 + b"MALVISTA-DEMO-TEST-MARKER")
        self.assertEqual(names, [])


if __name__ == "__main__":
    unittest.main()