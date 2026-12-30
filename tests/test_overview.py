"""These tests use made-up result dictionaries in temporary folders. Nothing here touches the real database."""
import tempfile
import unittest
from datetime import date
from pathlib import Path

from backend.database import db
from backend.overview import BANDS, DAYS, build_overview


def pe_result(name, score, band, factors=None, matches=None):
    return {
        "file_name": name, "size_bytes": 10, "sha256": "a" * 64, "md5": "b" * 32,
        "risk": {"score": score, "category": band, "factors": factors or []},
        "dna": {"id": "MVD1-X"},
        "yara": {"matches": matches or []},
    }


def triage_result(name, score, band, findings=None, label="PDF document"):
    return {
        "kind": "triage", "file_name": name, "size_bytes": 10, "sha256": "c" * 64, "md5": "d" * 32,
        "risk": {"score": score, "category": band, "factors": []},
        "findings": findings or [], "detected": {"label": label},
    }


class OverviewTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "test.db"
        db.init_db(self.path)

    def tearDown(self):
        self.folder.cleanup()

    def save(self, result):
        return db.save_analysis(result, self.path)

    def test_an_empty_database_gives_zeros_and_no_errors(self):
        overview = build_overview(self.path, today=date(2026, 11, 20))
        self.assertEqual(overview["totals"]["all"], 0)
        self.assertIsNone(overview["totals"]["average_score"])
        self.assertEqual([b["count"] for b in overview["risk_distribution"]], [0] * len(BANDS))
        self.assertEqual(len(overview["activity"]), DAYS)
        self.assertEqual(overview["recent"], [])
        self.assertEqual(overview["indicators"], [])

    def test_totals_are_split_by_kind(self):
        self.save(pe_result("a.exe", 4, "Low"))
        self.save(pe_result("b.exe", 5, "Low"))
        self.save(triage_result("c.pdf", 0, "Low"))
        totals = build_overview(self.path)["totals"]
        self.assertEqual((totals["all"], totals["executables"], totals["triage"]), (3, 2, 1))

    def test_the_risk_distribution_counts_each_band_in_order(self):
        self.save(pe_result("a.exe", 4, "Low"))
        self.save(pe_result("b.exe", 5, "Low"))
        self.save(pe_result("c.exe", 65, "High"))
        distribution = build_overview(self.path)["risk_distribution"]
        self.assertEqual([b["band"] for b in distribution], BANDS)
        self.assertEqual([b["count"] for b in distribution], [2, 0, 0, 1, 0])

    def test_needs_review_counts_scores_of_forty_or_more(self):
        self.save(pe_result("a.exe", 4, "Low"))
        self.save(pe_result("b.exe", 45, "Moderate"))
        self.save(pe_result("c.exe", 65, "High"))
        self.assertEqual(build_overview(self.path)["totals"]["needs_review"], 2)

    def test_the_average_score_is_computed_from_the_saved_scores(self):
        self.save(pe_result("a.exe", 4, "Low"))
        self.save(pe_result("b.exe", 6, "Low"))
        self.assertEqual(build_overview(self.path)["totals"]["average_score"], 5.0)

    def test_indicators_are_counted_across_both_kinds_of_analysis(self):
        capability = {"label": "Capability hints (single APIs)", "points": 3}
        combos = {"label": "Suspicious API combinations", "points": 0}
        self.save(pe_result("a.exe", 4, "Low", factors=[capability, combos]))
        self.save(pe_result("b.exe", 5, "Low", factors=[capability, {"label": "PE header anomalies", "points": 1}]))
        self.save(triage_result("c.txt", 10, "Low", findings=[{"label": "Double file extension"}]))
        indicators = [(i["label"], i["files"]) for i in build_overview(self.path)["indicators"]]
        self.assertEqual(indicators, [
            ("Capability hints (single APIs)", 2),
            ("Double file extension", 1),
            ("PE header anomalies", 1),
        ])

    def test_yara_detections_come_from_executable_analyses_only(self):
        matches = [{"rule": "R1", "severity": "medium"}, {"rule": "R2", "severity": "info"}]
        self.save(pe_result("a.exe", 4, "Low", matches=matches))
        self.save(pe_result("b.exe", 4, "Low"))
        self.save(triage_result("c.pdf", 0, "Low"))
        yara = build_overview(self.path)["yara"]
        self.assertEqual([y["rule"] for y in yara], ["R1", "R2"])
        self.assertEqual(yara[0]["file_name"], "a.exe")
        self.assertEqual(yara[0]["severity"], "medium")

    def test_activity_covers_the_last_days_and_counts_today(self):
        for name in ("a.exe", "b.exe", "c.exe"):
            self.save(pe_result(name, 4, "Low"))
        activity = build_overview(self.path)["activity"]
        self.assertEqual(len(activity), DAYS)
        self.assertEqual([a["date"] for a in activity], sorted(a["date"] for a in activity))
        self.assertEqual(activity[-1]["count"], 3)
        self.assertEqual(sum(a["count"] for a in activity[:-1]), 0)

    def test_file_types_use_the_detected_type_for_triage_results(self):
        self.save(pe_result("a.exe", 4, "Low"))
        self.save(triage_result("c.pdf", 0, "Low", label="PDF document"))
        self.save(triage_result("d.pdf", 0, "Low", label="PDF document"))
        types = {t["label"]: t["count"] for t in build_overview(self.path)["file_types"]}
        self.assertEqual(types, {"PDF document": 2, "Windows executable (PE)": 1})

    def test_system_information_has_counts_and_no_file_paths(self):
        system = build_overview(self.path)["system"]
        for key in ("version", "max_upload_mb", "yara_rule_files", "yara_rules", "database_bytes", "pending_uploads", "ml_state"):
            self.assertIn(key, system)
        self.assertIsInstance(system["yara_rules"], int)
        self.assertFalse(any(isinstance(v, str) and ("\\" in v or "/" in v) for v in system.values()))


if __name__ == "__main__":
    unittest.main()