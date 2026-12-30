import json
import unittest

from backend.analyzer.feature_extractor import DNA_CONFIG, build_digital_dna, extract_features

PE = {
    "architecture": "x64 (64-bit)",
    "format": "PE32+ (64-bit)",
    "file_kind": "EXE (program)",
    "subsystem": "Windows GUI",
    "compile_time_utc": "1979-02-19 18:32:04 UTC",
}
SECTIONS = [
    {"name": ".text", "permissions": "R-X", "entropy": 6.24},
    {"name": ".data", "permissions": "RW-", "entropy": 1.62},
]
STRINGS = {
    "items": [
        {"value": "https://example.test/a", "encoding": "ASCII", "categories": ["URL"]},
        {"value": "kernel32.dll", "encoding": "ASCII", "categories": ["Executable name"]},
        {"value": "plain text here", "encoding": "ASCII", "categories": []},
    ]
}


def features(api="CreateFileW", size=360448):
    imports = {
        "dll_count": 2,
        "api_count": 3,
        "ordinal_imports": 0,
        "dlls": [
            {"name": "KERNEL32.dll", "apis": [api, "ReadFile"]},
            {"name": "USER32.dll", "apis": ["MessageBoxW"]},
        ],
    }
    return extract_features(PE, SECTIONS, imports, STRINGS, 6.48, size)


class DnaTests(unittest.TestCase):
    def test_same_input_gives_the_same_fingerprint(self):
        a = build_digital_dna(features())
        b = build_digital_dna(features())
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(a["rows"], b["rows"])

    def test_one_changed_api_changes_the_id_but_barely_changes_the_grid(self):
        a = build_digital_dna(features(api="CreateFileW"))
        b = build_digital_dna(features(api="CreateFileA"))
        self.assertNotEqual(a["id"], b["id"])
        rows_a = {r["key"]: r["cells"] for r in a["rows"]}
        rows_b = {r["key"]: r["cells"] for r in b["rows"]}
        differing = sum(x != y for x, y in zip(rows_a["apis"], rows_b["apis"]))
        self.assertLessEqual(differing, 2)
        for key in rows_a:
            if key != "apis":
                self.assertEqual(rows_a[key], rows_b[key])

    def test_api_names_are_case_insensitive(self):
        self.assertEqual(
            build_digital_dna(features(api="CreateFileW"))["id"],
            build_digital_dna(features(api="createfilew"))["id"],
        )

    def test_only_flagged_non_executable_strings_are_used(self):
        self.assertEqual(features()["strings"], ["https://example.test/a"])

    def test_hashes_and_compile_time_are_not_features(self):
        f = features()
        self.assertEqual(
            set(f), {"apis", "dlls", "sections", "strings", "structure", "entropy_histogram"}
        )
        self.assertNotIn("1979", json.dumps(f))

    def test_grid_shape_and_levels(self):
        dna = build_digital_dna(features())
        for row in dna["rows"]:
            expected = DNA_CONFIG["entropy_bands"] if row["key"] == "entropy" else DNA_CONFIG["cells"][row["key"]]
            self.assertEqual(len(row["cells"]), expected)
            self.assertTrue(all(0 <= level <= 4 for level in row["cells"]))

    def test_id_has_the_expected_format(self):
        dna_id = build_digital_dna(features())["id"]
        self.assertTrue(dna_id.startswith("MVD1-"))
        self.assertEqual(len(dna_id), 31)


if __name__ == "__main__":
    unittest.main()