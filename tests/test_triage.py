"""These tests use made-up bytes. Nothing here is real malware."""
import base64
import io
import unittest
import zipfile
import zlib

from backend.analyzer import archive_analyzer, filetype, pdf_analyzer
from backend.analyzer.triage_engine import triage_bytes


def pe_bytes():
    data = bytearray(128)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (64).to_bytes(4, "little")
    data[64:68] = b"PE\x00\x00"
    return bytes(data)


def zip_bytes(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


def labels(result):
    return [f["label"] for f in result["findings"]]


def factor(result, label):
    return next(f for f in result["risk"]["factors"] if f["label"] == label)


JS_PDF = b'%PDF-1.4\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert("demo")) >> >>\nendobj\n%%EOF'


class TriageTests(unittest.TestCase):
    def test_types_are_detected_from_content_not_name(self):
        samples = {
            "pe": pe_bytes(),
            "mz_invalid": b"MZ" + b"\x00" * 100,
            "pdf": b"%PDF-1.4\n%%EOF",
            "zip": zip_bytes([("a.txt", b"hello")]),
            "html": b"<!DOCTYPE html><html><body>hi</body></html>",
            "gzip": b"\x1f\x8b\x08\x00" + b"\x00" * 20,
            "rar": b"Rar!\x1a\x07\x00" + b"\x00" * 20,
            "text": b"just some plain text\n" * 5,
            "unknown": bytes(range(256)),
        }
        for expected, data in samples.items():
            with self.subTest(expected=expected):
                self.assertEqual(filetype.detect_type(data), expected)
        self.assertEqual(filetype.detect_type(b"\xef\xbb\xbf  \n<html><body>x</body></html>"), "html")

    def test_extension_checks(self):
        self.assertTrue(filetype.extension_matches("pe", "a.exe"))
        self.assertFalse(filetype.extension_matches("pe", "invoice.pdf"))
        self.assertTrue(filetype.extension_matches("zip", "a.docx"))
        self.assertTrue(filetype.extension_matches("html", "page.htm"))
        self.assertIsNone(filetype.extension_matches("pdf", "noextension"))
        self.assertIsNone(filetype.extension_matches("text", "a.xyz"))
        self.assertIsNone(filetype.extension_matches("unknown", "a.bin"))

    def test_an_executable_disguised_as_another_file_type_is_flagged(self):
        result = triage_bytes(pe_bytes(), "invoice.pdf")
        self.assertIn("Windows executable disguised under another extension", labels(result))
        self.assertEqual(result["detected"]["type"], "pe")
        self.assertEqual(result["risk"]["score"], 25)
        self.assertEqual(result["risk"]["category"], "Guarded")
        self.assertEqual(triage_bytes(pe_bytes(), "real.exe")["risk"]["score"], 0)

    def test_a_double_extension_in_the_file_name_is_flagged(self):
        result = triage_bytes(b"hello world\n" * 10, "invoice.pdf.exe")
        self.assertIn("Double file extension", labels(result))
        self.assertEqual(result["risk"]["score"], 10)
        self.assertEqual(result["risk"]["category"], "Low")

    def test_a_plain_pdf_scores_zero(self):
        data = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n"
        result = triage_bytes(data, "plain.pdf")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["risk"]["score"], 0)
        self.assertTrue(result["deep_analysis"])

    def test_pdf_javascript_that_runs_automatically_is_flagged(self):
        result = triage_bytes(JS_PDF, "a.pdf")
        self.assertIn("JavaScript inside the document", labels(result))
        self.assertIn("Script set to run automatically", labels(result))
        self.assertEqual(factor(result, "Active content")["points"], 30)
        self.assertEqual(result["risk"]["score"], 30)

    def test_hex_escaped_pdf_names_are_decoded(self):
        data = b"%PDF-1.4\n1 0 obj\n<< /J#61vaScript /S >>\nendobj\n%%EOF"
        result = triage_bytes(data, "a.pdf")
        self.assertEqual(result["facts"]["counts"]["JavaScript"], 1)
        self.assertIn("Keyword names written with hex escapes", labels(result))
        self.assertEqual(result["risk"]["score"], 27)

    def test_javascript_inside_a_compressed_pdf_stream_is_found(self):
        compressed = zlib.compress(b"<< /S /JavaScript /JS (eval(unescape('x'))) >>")
        data = (
            b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + compressed
            + b"\nendstream\nendobj\n%%EOF"
        )
        result = triage_bytes(data, "a.pdf")
        self.assertEqual(result["facts"]["streams_decompressed"], 1)
        self.assertEqual(result["facts"]["counts"]["JavaScript"], 1)
        self.assertIn("Script functions often used to hide or run code", labels(result))
        self.assertEqual(result["risk"]["score"], 23)

    def test_pdf_decompression_is_limited(self):
        compressed = zlib.compress(b"\x00" * 5_000_000)
        data = b"%PDF-1.4\n1 0 obj\n<< >>\nstream\n" + compressed + b"\nendstream\nendobj\n%%EOF"
        result = triage_bytes(data, "a.pdf")
        self.assertEqual(result["facts"]["streams_decompressed"], 1)
        self.assertLessEqual(result["facts"]["decompressed_bytes"], pdf_analyzer.MAX_STREAM_OUTPUT)

    def test_a_plain_html_page_scores_zero(self):
        data = b'<html><body><h1>Hello</h1><a href="https://example.test">x</a></body></html>'
        result = triage_bytes(data, "page.html")
        self.assertEqual(result["detected"]["type"], "html")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["risk"]["score"], 0)

    def test_hidden_iframe_password_form_and_eval_are_flagged(self):
        data = (
            b'<html><body><iframe src="http://example.test/a" width="0" height="0"></iframe>'
            b'<form action="http://example.test/login"><input type="password" name="p"></form>'
            b'<script>eval(unescape("%61%6c"))</script></body></html>'
        )
        result = triage_bytes(data, "page.html")
        self.assertIn("Hidden iframe", labels(result))
        self.assertIn("Password form that posts to another site", labels(result))
        self.assertIn("Dynamic code functions (eval, unescape, atob and similar)", labels(result))
        self.assertEqual(result["risk"]["score"], 30)

    def test_html_smuggling_pattern_with_an_embedded_executable_is_flagged(self):
        blob = base64.b64encode(b"MZ" + b"\x90" * 400).decode()
        html = (
            f'<html><body><script>var d="{blob}"; var b=new Blob([d]); '
            f"var u=URL.createObjectURL(b);</script></body></html>"
        ).encode()
        result = triage_bytes(html, "page.html")
        self.assertIn("Embedded data decodes to a Windows executable", labels(result))
        self.assertIn("Builds a file in the browser (HTML smuggling pattern)", labels(result))
        self.assertEqual(result["risk"]["score"], 33)

    def test_zip_listing_flags_dangerous_names(self):
        data = zip_bytes([("docs/readme.txt", b"hello"), ("invoice.pdf.exe", b"x"), ("../evil.txt", b"y")])
        result = triage_bytes(data, "bundle.zip")
        self.assertIn("Executable or script files inside the archive", labels(result))
        self.assertIn("Double file extension inside the archive", labels(result))
        self.assertIn("Entry path leaves the extraction folder", labels(result))
        self.assertEqual(result["risk"]["score"], 35)
        self.assertEqual(result["facts"]["entry_count"], 3)

    def test_a_zip_bomb_ratio_is_flagged(self):
        data = zip_bytes([("zeros.bin", bytes(12 * 1024 * 1024))])
        result = triage_bytes(data, "bomb.zip")
        self.assertIn("Extremely compressible entry (decompression bomb pattern)", labels(result))
        self.assertEqual(result["risk"]["score"], 15)

    def test_encrypted_entries_and_macro_projects_are_flagged(self):
        entries = [
            {"name": "word/vbaProject.bin", "file_size": 10, "compress_size": 10, "encrypted": False, "is_dir": False},
            {"name": "secret.txt", "file_size": 10, "compress_size": 10, "encrypted": True, "is_dir": False},
        ]
        result = archive_analyzer.analyze_entries(entries, 2)
        found = [f["label"] for f in result["findings"]]
        self.assertIn("Office macro project inside the archive", found)
        self.assertIn("Password-protected entries", found)
        self.assertEqual(result["facts"]["entry_count"], 2)

    def test_an_unreadable_zip_does_not_crash(self):
        result = triage_bytes(b"PK\x03\x04" + b"garbage" * 10, "broken.zip")
        self.assertEqual(result["detected"]["type"], "zip")
        self.assertFalse(result["deep_analysis"])
        self.assertTrue(result["notes"])
        self.assertEqual(result["risk"]["score"], 0)

    def test_one_group_cannot_dominate_the_score(self):
        data = (
            b"%PDF-1.4\n1 0 obj\n<< /OpenAction << /S /Launch /F (calc.exe) >> /JS (eval(x)) /JavaScript >>\n"
            b"endobj\n%%EOF"
        )
        result = triage_bytes(data, "a.pdf")
        self.assertEqual(factor(result, "Active content")["points"], 30)
        self.assertEqual(factor(result, "Active content")["max"], 30)
        self.assertEqual(result["risk"]["score"], 30)

    def test_every_result_explains_itself_and_states_its_limits(self):
        result = triage_bytes(JS_PDF, "a.pdf")
        self.assertEqual(result["kind"], "triage")
        self.assertTrue(result["limitations"])
        self.assertIn("heuristic", result["risk"]["disclaimer"])
        self.assertTrue(all("max" in f for f in result["risk"]["factors"]))
        self.assertTrue(all(f["evidence"] for f in result["findings"]))

    def test_powershell_text_in_a_plain_file_adds_points(self):
        result = triage_bytes(b"powershell -nop -w hidden -enc AAAA\n", "note.txt")
        self.assertEqual(result["detected"]["type"], "text")
        self.assertIn("PowerShell text", labels(result))
        self.assertEqual(result["risk"]["score"], 8)

    def test_unsupported_formats_are_identified_but_not_analyzed(self):
        result = triage_bytes(b"\x1f\x8b\x08\x00" + bytes(40), "data.gz")
        self.assertEqual(result["detected"]["type"], "gzip")
        self.assertFalse(result["deep_analysis"])
        self.assertIn("not inspected", " ".join(result["notes"]))


if __name__ == "__main__":
    unittest.main()