import unittest

from backend.analyzer.imports_analyzer import find_combinations


class CombinationTests(unittest.TestCase):
    def test_process_injection_is_detected(self):
        imported = {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}
        names = [c["name"] for c in find_combinations(imported)]
        self.assertIn("Classic process injection", names)

    def test_partial_set_is_not_flagged(self):
        imported = {"VirtualAllocEx", "WriteProcessMemory"}
        self.assertEqual(find_combinations(imported), [])

    def test_ordinary_apis_are_not_flagged(self):
        imported = {"CreateFile", "ReadFile", "WriteFile", "CloseHandle"}
        self.assertEqual(find_combinations(imported), [])


if __name__ == "__main__":
    unittest.main()