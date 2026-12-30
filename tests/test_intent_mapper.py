import unittest

from backend.intelligence.intent_mapper import map_intent

INJECTION = {
    "name": "Classic process injection",
    "apis_found": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
    "confidence": "Medium",
}


def run(sections=None, caps=None, combos=None, items=None, counts=None, matches=None, api_count=300):
    return map_intent(
        sections or [],
        {"capabilities": caps or [], "combinations": combos or [], "api_count": api_count},
        {"items": items or [], "category_counts": counts or {}},
        {"matches": matches or []},
    )


def get(result, key):
    return next(c for c in result["categories"] if c["key"] == key)


class IntentTests(unittest.TestCase):
    def test_no_evidence_means_none_everywhere(self):
        result = run()
        self.assertEqual(len(result["categories"]), 8)
        self.assertTrue(all(c["confidence"] == "None" for c in result["categories"]))

    def test_single_api_is_only_low_and_has_no_attack_reference(self):
        caps = [{"api": "RegSetValueExW", "dll": "advapi32.dll", "category": "Persistence", "description": "x"}]
        cat = get(run(caps=caps), "Persistence")
        self.assertEqual(cat["confidence"], "Low")
        self.assertEqual(cat["mitre"], [])

    def test_api_plus_string_is_still_low_without_attack_reference(self):
        caps = [{"api": "RegSetValueExW", "dll": "advapi32.dll", "category": "Persistence", "description": "x"}]
        items = [{"value": "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "encoding": "ASCII",
                  "categories": ["Persistence-related", "Registry path"]}]
        cat = get(run(caps=caps, items=items), "Persistence")
        self.assertEqual(cat["confidence"], "Low")
        self.assertEqual(cat["mitre"], [])

    def test_injection_combination_reaches_medium_with_attack_reference(self):
        cat = get(run(combos=[INJECTION]), "Process Injection")
        self.assertEqual(cat["confidence"], "Medium")
        self.assertIn("T1055", [m["id"] for m in cat["mitre"]])

    def test_corroboration_from_yara_raises_confidence_to_high(self):
        matches = [{"rule": "R", "severity": "medium", "category": "Process Injection"}]
        cat = get(run(combos=[INJECTION], matches=matches), "Process Injection")
        self.assertEqual(cat["confidence"], "High")

    def test_keyword_strings_go_to_the_right_category(self):
        items = [
            {"value": "your ransom note", "encoding": "ASCII", "categories": ["Suspicious keyword"]},
            {"value": "enter password", "encoding": "ASCII", "categories": ["Suspicious keyword"]},
        ]
        result = run(items=items)
        self.assertEqual(get(result, "Cryptographic / Ransomware")["strings"], ["your ransom note"])
        self.assertEqual(get(result, "Credential Access")["strings"], ["enter password"])

    def test_every_category_explains_its_limitations(self):
        for cat in run()["categories"]:
            self.assertTrue(cat["limitations"])


if __name__ == "__main__":
    unittest.main()