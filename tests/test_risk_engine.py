import unittest

from backend.intelligence.risk_engine import calculate_risk


def base():
    return dict(
        pe={"number_of_sections": 8, "entry_point_rva": "0x19C0", "file_kind": "EXE (program)"},
        sections=[],
        imports={"combinations": [], "capabilities": [], "api_count": 300},
        strings={"category_counts": {}},
        yara={"matches": []},
        file_entropy=5.0,
    )


class RiskTests(unittest.TestCase):
    def test_clean_file_scores_zero_and_low(self):
        r = calculate_risk(**base())
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["category"], "Low")

    def test_one_high_yara_match_adds_exactly_its_weight(self):
        args = base()
        args["yara"] = {"matches": [{"rule": "R1", "severity": "high"}]}
        r = calculate_risk(**args)
        self.assertEqual(r["score"], 20)
        self.assertEqual(r["category"], "Guarded")

    def test_info_yara_match_adds_nothing(self):
        args = base()
        args["yara"] = {"matches": [{"rule": "Demo", "severity": "info"}]}
        self.assertEqual(calculate_risk(**args)["score"], 0)

    def test_one_group_alone_can_never_reach_high(self):
        args = base()
        args["imports"]["combinations"] = [{"name": f"Pattern {i}", "confidence": "High"} for i in range(10)]
        r = calculate_risk(**args)
        self.assertEqual(r["score"], 30)
        self.assertNotIn(r["category"], ("High", "Critical"))

    def test_many_independent_indicators_raise_the_score(self):
        args = base()
        args["sections"] = [{
            "name": ".x", "entropy": 7.8,
            "flags": [{"text": "Writable + executable"}, {"text": "High entropy"}],
        }]
        args["imports"] = {
            "combinations": [{"name": "A", "confidence": "Medium"}, {"name": "B", "confidence": "Medium"}],
            "capabilities": [],
            "api_count": 5,
        }
        args["yara"] = {"matches": [{"rule": "X", "severity": "high"}, {"rule": "Y", "severity": "medium"}]}
        args["strings"] = {"category_counts": {"PowerShell": 2, "CMD / script host": 1}}
        r = calculate_risk(**args)
        self.assertIn(r["category"], ("High", "Critical"))
        self.assertLessEqual(r["score"], 100)

    def test_factor_points_never_exceed_their_cap(self):
        args = base()
        args["sections"] = [{"name": f".s{i}", "entropy": 7.9, "flags": [{"text": "High entropy"}]} for i in range(6)]
        for f in calculate_risk(**args)["factors"]:
            self.assertLessEqual(f["points"], f["max"])


if __name__ == "__main__":
    unittest.main()