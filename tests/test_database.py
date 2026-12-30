"""Database tests use made-up result dictionaries in temporary folders. Nothing here touches the real database."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend.database import db


def fake_result(name="a.exe"):
    return {
        "file_name": name,
        "size_bytes": 10,
        "sha256": "a" * 64,
        "md5": "b" * 32,
        "risk": {"score": 4, "category": "Low"},
        "dna": {"id": "MVD1-AAAA"},
        "extra": {"values": [1, 2, 3]},
    }


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "test.db"
        db.init_db(self.path)

    def tearDown(self):
        self.folder.cleanup()

    def test_a_saved_analysis_round_trips(self):
        original = fake_result()
        investigation_id, created_at = db.save_analysis(original, self.path)
        stored = db.get_analysis(investigation_id, self.path)
        self.assertEqual(stored["investigation_id"], investigation_id)
        self.assertEqual(stored["created_at"], created_at)
        self.assertEqual(stored["extra"], original["extra"])
        self.assertEqual(stored["risk"]["score"], 4)

    def test_ids_have_the_expected_format(self):
        investigation_id, _ = db.save_analysis(fake_result(), self.path)
        self.assertRegex(investigation_id, db.ID_PATTERN.pattern)

    def test_history_lists_the_newest_first(self):
        ids = [db.save_analysis(fake_result(f"{n}.exe"), self.path)[0] for n in "abc"]
        listed = [row["investigation_id"] for row in db.list_analyses(db_path=self.path)]
        self.assertEqual(listed, list(reversed(ids)))

    def test_unknown_and_malformed_ids_return_nothing_and_do_no_harm(self):
        self.assertIsNone(db.get_analysis("MV-00000000-AAAAAA", self.path))
        self.assertIsNone(db.get_analysis("'; DROP TABLE analyses;--", self.path))
        self.assertFalse(db.delete_analysis("' OR 1=1 --", self.path))
        investigation_id, _ = db.save_analysis(fake_result(), self.path)  # the table still works
        self.assertIsNotNone(db.get_analysis(investigation_id, self.path))

    def test_delete_removes_the_analysis(self):
        investigation_id, _ = db.save_analysis(fake_result(), self.path)
        self.assertTrue(db.delete_analysis(investigation_id, self.path))
        self.assertIsNone(db.get_analysis(investigation_id, self.path))
        self.assertFalse(db.delete_analysis(investigation_id, self.path))

    def test_history_summaries_do_not_include_the_full_result(self):
        db.save_analysis(fake_result(), self.path)
        row = db.list_analyses(db_path=self.path)[0]
        self.assertNotIn("result_json", row)
        self.assertNotIn("extra", row)
        self.assertEqual(row["risk_category"], "Low")

    def test_the_limit_is_respected(self):
        for n in range(5):
            db.save_analysis(fake_result(f"{n}.exe"), self.path)
        self.assertEqual(len(db.list_analyses(limit=2, db_path=self.path)), 2)

    def test_a_triage_result_is_saved_with_its_kind_and_no_dna(self):
        result = {
            "kind": "triage", "file_name": "doc.pdf", "size_bytes": 5, "sha256": "c" * 64, "md5": "d" * 32,
            "risk": {"score": 30, "category": "Guarded"},
        }
        investigation_id, _ = db.save_analysis(result, self.path)
        row = db.list_analyses(db_path=self.path)[0]
        self.assertEqual(row["kind"], "triage")
        self.assertEqual(row["dna_id"], "N/A")
        self.assertEqual(db.get_analysis(investigation_id, self.path)["kind"], "triage")

    def test_executable_analyses_are_kind_pe(self):
        investigation_id, _ = db.save_analysis(fake_result(), self.path)
        self.assertEqual(db.get_analysis(investigation_id, self.path)["kind"], "pe")
        self.assertEqual(db.list_analyses(db_path=self.path)[0]["kind"], "pe")

    def test_an_old_database_without_a_kind_column_is_upgraded(self):
        old = Path(self.folder.name) / "old.db"
        conn = sqlite3.connect(str(old))
        conn.executescript(
            "CREATE TABLE analyses (investigation_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, "
            "file_name TEXT NOT NULL, size_bytes INTEGER NOT NULL, sha256 TEXT NOT NULL, md5 TEXT NOT NULL, "
            "risk_score INTEGER NOT NULL, risk_category TEXT NOT NULL, dna_id TEXT NOT NULL, "
            "result_json TEXT NOT NULL);"
        )
        conn.execute(
            "INSERT INTO analyses VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("MV-20261101-AAAAAA", "2026-11-01 00:00:00 UTC", "old.exe", 1, "a", "b", 4, "Low", "MVD1-X",
             '{"file_name":"old.exe"}'),
        )
        conn.commit()
        conn.close()

        db.init_db(old)
        rows = db.list_analyses(db_path=old)
        self.assertEqual(rows[0]["kind"], "pe")
        self.assertEqual(rows[0]["file_name"], "old.exe")
        db.save_analysis(fake_result("new.exe"), old)  # the upgraded database still accepts new rows
        self.assertEqual(len(db.list_analyses(db_path=old)), 2)


if __name__ == "__main__":
    unittest.main()