"""These tests use made-up bytes. Nothing here is real malware."""
import random
import unittest

from backend.analyzer.triage_engine import triage_bytes

CLEAN_PDF = b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Type /ObjStm /N 1 >>\nendobj\n%%EOF\n"
JS_PDF = b'%PDF-1.4\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert("demo")) >> >>\nendobj\n%%EOF'


class TriageChecksTests(unittest.TestCase):
    def test_a_clean_pdf_lists_every_check_as_not_triggered(self):
        result = triage_bytes(CLEAN_PDF, "plain.pdf")
        self.assertEqual(len(result["checks"]), 17)
        self.assertFalse(any(c["triggered"] for c in result["checks"]))
        self.assertIn(("Active content", "JavaScript inside the document"), [(c["group"], c["label"]) for c in result["checks"]])

    def test_triggered_checks_are_marked_with_their_points(self):
        result = triage_bytes(JS_PDF, "a.pdf")
        check = next(c for c in result["checks"] if c["label"] == "JavaScript inside the document")
        self.assertTrue(check["triggered"])
        self.assertEqual(check["points"], 15)

    def test_observations_explain_normal_features_of_a_clean_file(self):
        text = " ".join(triage_bytes(CLEAN_PDF, "plain.pdf")["observations"]).lower()
        self.assertIn("object stream", text)
        self.assertIn("none of the checks triggered", text)

    def test_high_entropy_is_explained_for_compressed_formats(self):
        data = b"%PDF-1.4\n1 0 obj\n<< >>\nendobj\n" + random.Random(1).randbytes(100000) + b"\n%%EOF"
        text = " ".join(triage_bytes(data, "a.pdf")["observations"])
        self.assertIn("expected for this kind of file", text)


if __name__ == "__main__":
    unittest.main()