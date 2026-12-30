"""These tests use made-up bytes. Nothing here is real malware."""
import io
import unittest
import zipfile

from backend.analyzer.triage_assessment import build_assessment
from backend.analyzer.triage_engine import triage_bytes

CLEAN_PDF = b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\n2 0 obj\n<< /Type /ObjStm /N 1 >>\nendobj\n%%EOF\n"
JS_PDF = b'%PDF-1.4\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert("demo")) >> >>\nendobj\n%%EOF'
CLEAN_HTML = b'<html><body><h1>Hello</h1><a href="https://example.test">x</a></body></html>'


def zip_bytes(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


def titles(result, status):
    return [i["title"] for i in result["assessment"] if i["status"] == status]


def item(result, title):
    return next(i for i in result["assessment"] if i["title"] == title)


class AssessmentTests(unittest.TestCase):
    def test_a_clean_pdf_reports_what_was_checked_with_real_numbers(self):
        result = triage_bytes(CLEAN_PDF, "plain.pdf")
        first = result["assessment"][0]
        self.assertEqual(first["status"], "result")
        self.assertEqual(first["title"], "Risk score 0 out of 100 (Low)")
        clear = titles(result, "clear")
        for expected in (
            "File type matches its name",
            "No JavaScript, automatic actions or launch actions",
            "No embedded files, rich media or form-submission actions",
            "No hidden or obfuscated keyword names",
            "Normal PDF structure",
            "No command or script text in the strings",
        ):
            self.assertIn(expected, clear)
        self.assertIn("/JavaScript: 0, /JS: 0", item(result, "No JavaScript, automatic actions or launch actions")["evidence"])
        self.assertTrue(item(result, "Normal PDF structure")["evidence"][0].startswith("PDF version 1.5; 2 objects"))
        info = titles(result, "info")
        self.assertTrue(any(t.startswith("Whole-file entropy") for t in info))
        self.assertIn("Document features", info)
        self.assertIn("object stream", " ".join(item(result, "Document features")["evidence"]))
        self.assertEqual(titles(result, "concern"), [])

    def test_triggered_checks_become_concerns_and_clear_areas_stay_listed(self):
        result = triage_bytes(JS_PDF, "a.pdf")
        concerns = titles(result, "concern")
        self.assertIn("JavaScript inside the document", concerns)
        self.assertIn("Script set to run automatically", concerns)
        self.assertEqual(item(result, "JavaScript inside the document")["points"], 15)
        clear = titles(result, "clear")
        self.assertNotIn("No JavaScript, automatic actions or launch actions", clear)
        self.assertIn("No embedded files, rich media or form-submission actions", clear)
        self.assertEqual(result["assessment"][0]["title"], "Risk score 30 out of 100 (Guarded)")

    def test_a_clean_html_page_lists_its_real_counts(self):
        result = triage_bytes(CLEAN_HTML, "page.html")
        clear = titles(result, "clear")
        for expected in (
            "No Windows scripting objects or dynamic code functions",
            "No hidden iframes",
            "No suspicious forms or redirects",
            "No script obfuscation patterns",
            "No embedded programs, smuggling pattern or program links",
        ):
            self.assertIn(expected, clear)
        self.assertIn(
            "0 script tags with 0 characters of inline script.",
            item(result, "No Windows scripting objects or dynamic code functions")["evidence"],
        )
        urls = item(result, "Web addresses in the page")["evidence"]
        self.assertIn("1 web address found in the page.", urls)
        self.assertIn("https://example.test", urls)

    def test_a_zip_with_an_unsafe_path_has_one_concern_and_other_areas_clear(self):
        result = triage_bytes(zip_bytes([("docs/readme.txt", b"hello"), ("../evil.txt", b"y")]), "bundle.zip")
        self.assertIn("Entry path leaves the extraction folder", titles(result, "concern"))
        clear = titles(result, "clear")
        self.assertIn("No dangerous contents", clear)
        self.assertIn("No password-protected or nested archives", clear)
        self.assertNotIn("No unsafe paths or compression-bomb patterns", clear)
        self.assertIn("Looks like: Plain ZIP archive.", item(result, "Archive type")["evidence"])

    def test_results_saved_before_this_feature_can_be_assessed_again(self):
        result = triage_bytes(CLEAN_PDF, "plain.pdf")
        old = {k: v for k, v in result.items() if k not in ("assessment", "checks", "observations")}
        self.assertEqual(build_assessment(old), result["assessment"])

    def test_formats_without_deep_checks_say_so(self):
        result = triage_bytes(b"\x1f\x8b\x08\x00" + bytes(40), "data.gz")
        self.assertIn("not inspected", " ".join(item(result, "Coverage notes")["evidence"]))
        self.assertIn("File type matches its name", titles(result, "clear"))

    def test_every_item_has_a_status_a_title_and_evidence(self):
        samples = [
            (CLEAN_PDF, "a.pdf"), (JS_PDF, "a.pdf"), (CLEAN_HTML, "a.html"),
            (b"hello\n" * 20, "a.txt"), (b"PK\x03\x04garbage", "a.zip"),
        ]
        for data, name in samples:
            with self.subTest(name=name):
                result = triage_bytes(data, name)
                self.assertIn("assessment", result)
                for entry in result["assessment"]:
                    self.assertIn(entry["status"], {"result", "concern", "clear", "info"})
                    self.assertTrue(entry["title"])
                    self.assertTrue(entry["evidence"])


if __name__ == "__main__":
    unittest.main()