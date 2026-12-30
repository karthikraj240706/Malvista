import unittest

from backend.intelligence.intent_mapper import map_intent
from backend.intelligence.timeline_generator import generate_timeline

PE = {
    "file_kind": "EXE (program)",
    "entry_point_rva": "0x19C0",
    "subsystem": "Windows GUI",
    "architecture": "x64 (64-bit)",
}
INJECTION = {
    "name": "Classic process injection",
    "apis_found": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
    "confidence": "Medium",
}
DEBUG_API = {"api": "IsDebuggerPresent", "dll": "kernel32.dll", "category": "Anti-Analysis", "description": "x"}


def build(sections=None, caps=None, combos=None, items=None, counts=None, matches=None, api_count=300):
    sections = sections or []
    imports = {"capabilities": caps or [], "combinations": combos or [], "api_count": api_count}
    strings = {"items": items or [], "category_counts": counts or {}}
    yara = {"matches": matches or []}
    intent = map_intent(sections, imports, strings, yara)
    return generate_timeline(PE, sections, imports, strings, yara, intent)


def keys(timeline):
    return [e["key"] for e in timeline["events"]]


class TimelineTests(unittest.TestCase):
    def test_clean_file_has_only_the_structural_entry_event(self):
        t = build()
        self.assertEqual(keys(t), ["entry"])
        self.assertEqual(t["events"][0]["confidence"], "Informational")

    def test_every_event_carries_evidence_and_an_explanation(self):
        t = build(caps=[DEBUG_API], combos=[INJECTION])
        for e in t["events"]:
            self.assertTrue(e["evidence"], e["key"])
            self.assertTrue(e["support"], e["key"])
            self.assertTrue(e["explanation"], e["key"])
            self.assertTrue(e["description"], e["key"])

    def test_injection_combination_produces_a_medium_event(self):
        t = build(combos=[INJECTION])
        event = next(e for e in t["events"] if e["key"] == "injection")
        self.assertEqual(event["confidence"], "Medium")

    def test_events_without_evidence_are_not_invented(self):
        t = build(caps=[DEBUG_API])
        self.assertEqual(keys(t), ["entry", "anti_analysis"])

    def test_steps_are_numbered_in_sequence(self):
        t = build(caps=[DEBUG_API], combos=[INJECTION])
        self.assertEqual([e["step"] for e in t["events"]], list(range(1, len(t["events"]) + 1)))

    def test_unpacking_event_needs_evidence_and_scales_with_it(self):
        sections = [{"name": ".x", "entropy": 7.8, "flags": [{"text": "High entropy"}]}]
        one = next(e for e in build(sections=sections)["events"] if e["key"] == "unpack")
        two = next(e for e in build(sections=sections, api_count=5)["events"] if e["key"] == "unpack")
        self.assertEqual(one["confidence"], "Low")
        self.assertEqual(two["confidence"], "Medium")
        self.assertNotIn("unpack", keys(build()))

    def test_timeline_is_labelled_as_a_static_hypothesis(self):
        t = build()
        self.assertIn("not an execution trace", t["label"].lower())
        self.assertIn("never run", t["label"].lower())


if __name__ == "__main__":
    unittest.main()