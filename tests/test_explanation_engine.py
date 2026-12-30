"""These tests use made-up analysis dictionaries. They are not real files or real detections."""
import unittest

from backend.intelligence.explanation_engine import (
    SUGGESTED_QUESTIONS, answer_question, classify_question,
)


def section(name, entropy, raw=4096, perms="R--", flags=None):
    return {"name": name, "entropy": entropy, "raw_size": raw, "virtual_size": raw, "permissions": perms, "flags": flags or []}


def factor(key, label, points, maximum, evidence=None):
    return {"key": key, "label": label, "points": points, "max": maximum, "evidence": evidence or []}


def intent_category(key, confidence="None", **extra):
    base = {
        "key": key, "title": key + " Indicators", "confidence": confidence, "apis": [], "strings": [],
        "strings_total": 0, "yara_rules": [], "structural": [], "combinations": [], "mitre": [],
        "explanation": "Ability explanation.", "limitations": "Legitimate software does this too.", "basis": [],
    }
    base.update(extra)
    return base


def make(score=4, band="Low", factors=None, categories=None, combos=None, caps=None, items=None,
         counts=None, matches=None, sections=None, api_count=300):
    default_factors = [
        factor("capabilities", "Capability hints (single APIs)", 3, 6, ["Persistence APIs present"]),
        factor("api_combinations", "Suspicious API combinations", 0, 30),
    ]
    return {
        "file_name": "sample.exe",
        "size_bytes": 360448,
        "sha256": "a" * 64,
        "pe": {"file_kind": "EXE (program)", "architecture": "x64 (64-bit)"},
        "risk": {"score": score, "category": band, "factors": factors if factors is not None else default_factors},
        "intent": {"categories": categories if categories is not None else [intent_category("Process Injection")]},
        "imports": {"capabilities": caps or [], "combinations": combos or [], "api_count": api_count},
        "strings": {"items": items or [], "category_counts": counts or {}},
        "yara": {"available": True, "rules_loaded": 5, "matches": matches or []},
        "sections": sections if sections is not None else [section(".text", 6.2, 159744, "R-X")],
    }


def text_of(answer):
    return " ".join(answer["answer"] + answer["evidence"])


class InvestigatorTests(unittest.TestCase):
    def test_questions_are_routed_to_the_right_answers(self):
        expected = {
            "Why was this file marked suspicious?": "why_score",
            "Which APIs are responsible for the risk score?": "apis",
            "Which APIs are responsible for the high risk score?": "apis",
            "Does the file contain potential process injection indicators?": "injection",
            "What are the suspicious strings?": "strings",
            "Why does this section have high entropy?": "entropy",
            "What additional investigation should be performed?": "next_steps",
            "Explain this analysis like I'm a beginner.": "beginner",
            "Is this file malicious?": "verdict",
        }
        for question, intent in expected.items():
            with self.subTest(question=question):
                self.assertEqual(classify_question(question), intent)
        self.assertEqual(set(SUGGESTED_QUESTIONS) - set(expected), set())

    def test_a_low_score_is_not_described_as_suspicious_and_a_high_one_is_rated(self):
        low = answer_question(make(), "Why was this file marked suspicious?")
        self.assertIn("not marked as suspicious", low["answer"][0])
        high = answer_question(make(score=65, band="High"), "Why was this file marked suspicious?")
        self.assertIn("rated High", high["answer"][0])

    def test_injection_answer_reports_no_evidence_when_there_is_none(self):
        result = answer_question(make(), "Does the file contain potential process injection indicators?")
        self.assertIn("No process injection indicators were found", result["answer"][0])
        self.assertEqual(result["evidence"], [])
        self.assertTrue(result["limitations"])

    def test_injection_answer_uses_only_the_real_evidence(self):
        category = intent_category(
            "Process Injection", "Medium",
            apis=[{"api": "VirtualAllocEx", "dll": "kernel32.dll"}, {"api": "WriteProcessMemory", "dll": "kernel32.dll"}],
            combinations=["Classic process injection"],
            mitre=[{"id": "T1055", "name": "Process Injection", "why": "x"}],
            basis=["2 supporting API(s) found (+1)"],
        )
        result = answer_question(make(categories=[category]), "Does the file contain potential process injection indicators?")
        self.assertTrue(result["answer"][0].startswith("Yes"))
        joined = text_of(result)
        self.assertIn("WriteProcessMemory", joined)
        self.assertIn("T1055", joined)
        self.assertNotIn("CreateRemoteThread", joined)

    def test_a_named_section_is_explained_from_its_real_values(self):
        sections = [
            section(".rsrc", 6.97, 126976),
            section(".packed", 7.8, 8192, "RWX", flags=[{"text": "High entropy", "explanation": "Very random data."}]),
        ]
        a = make(sections=sections)
        rsrc = text_of(answer_question(a, "Why does .rsrc have high entropy?"))
        self.assertIn("6.97", rsrc)
        self.assertIn("was not flagged", rsrc)
        packed = text_of(answer_question(a, "Why does .packed have high entropy?"))
        self.assertIn("7.80", packed)
        self.assertIn("was flagged", packed)

    def test_strings_answer_lists_real_strings_and_says_which_ones_score(self):
        items = [
            {"value": "https://example.test/a", "encoding": "ASCII", "categories": ["URL"]},
            {"value": "powershell -enc AAA", "encoding": "ASCII", "categories": ["PowerShell"]},
        ]
        result = answer_question(make(items=items, counts={"URL": 1, "PowerShell": 1, "IP address": 0}), "What are the suspicious strings?")
        url_line = next(e for e in result["evidence"] if e.startswith("URL"))
        ps_line = next(e for e in result["evidence"] if e.startswith("PowerShell"))
        self.assertIn("https://example.test/a", url_line)
        self.assertIn("adds no points", url_line)
        self.assertIn("powershell -enc AAA", ps_line)
        self.assertIn("adds points to the risk score", ps_line)
        self.assertFalse(any(e.startswith("IP address") for e in result["evidence"]))

    def test_an_unknown_question_gets_suggestions_and_nothing_invented(self):
        result = answer_question(make(), "what is the weather today")
        self.assertEqual(result["intent"], "unknown")
        self.assertEqual(result["evidence"], SUGGESTED_QUESTIONS)

    def test_the_verdict_answer_refuses_to_call_a_file_malicious_or_safe(self):
        result = answer_question(make(), "Is this file malicious?")
        text = " ".join(result["answer"]).lower()
        self.assertIn("cannot determine whether this file is malicious", text)
        self.assertIn("does not prove a file is safe", " ".join(result["limitations"]))

    def test_every_answer_names_its_sources_and_says_no_external_ai_was_used(self):
        for question in SUGGESTED_QUESTIONS:
            with self.subTest(question=question):
                result = answer_question(make(), question)
                self.assertTrue(result["sources"])
                self.assertIn("No external AI service", result["note"])

    def test_next_steps_adapt_to_the_findings(self):
        clean = text_of(answer_question(make(), "What additional investigation should be performed?"))
        self.assertIn("isolated virtual machine", clean)
        self.assertIn("a" * 64, clean)
        combo = {"name": "Classic process injection", "apis_found": ["OpenProcess"], "confidence": "Medium"}
        flagged = text_of(answer_question(make(combos=[combo]), "What additional investigation should be performed?"))
        self.assertIn("Classic process injection", flagged)
        self.assertNotIn("Classic process injection", clean)


if __name__ == "__main__":
    unittest.main()