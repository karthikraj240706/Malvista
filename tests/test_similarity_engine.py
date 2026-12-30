import unittest

from backend.analyzer.similarity_engine import FAMILY_WEIGHTS, compare_features, jaccard

HIST = [1, 2, 0, 1, 0, 1, 1, 0, 0]


def feats(apis=(), dlls=(), sections=(), strings=(), structure=("x",), hist=None):
    return {
        "apis": sorted(apis),
        "dlls": sorted(dlls),
        "sections": sorted(sections),
        "strings": sorted(strings),
        "structure": sorted(structure),
        "entropy_histogram": list(hist) if hist is not None else [0] * 9,
    }


def sample(strings=("u1", "u2", "u3")):
    return feats(apis={"a", "b"}, dlls={"d"}, sections={"s"}, strings=strings, structure={"x"}, hist=HIST)


def family(result, key):
    return next(f for f in result["families"] if f["key"] == key)


class SimilarityTests(unittest.TestCase):
    def test_jaccard_is_intersection_over_union(self):
        self.assertEqual(jaccard({"a", "b", "c"}, {"b", "c", "d"}), 50.0)

    def test_empty_sets_have_no_similarity(self):
        self.assertIsNone(jaccard(set(), set()))

    def test_identical_features_score_100_and_same_dna(self):
        result = compare_features(sample(), sample(), "MVD1-AAA", "MVD1-AAA")
        self.assertAlmostEqual(result["overall"], 100.0, delta=0.05)
        self.assertTrue(result["same_dna"])
        self.assertEqual(result["interpretation"], "Very high similarity")

    def test_one_extra_flagged_string_matches_the_expected_score(self):
        result = compare_features(sample(), sample(strings=("u1", "u2", "u3", "u4")), "A", "B")
        self.assertEqual(family(result, "strings")["similarity"], 75.0)
        self.assertAlmostEqual(result["overall"], 97.5, delta=0.05)
        self.assertFalse(result["same_dna"])

    def test_contributions_add_up_to_the_overall_score(self):
        result = compare_features(sample(), sample(strings=("u1", "u2", "u3", "u4")))
        total = sum(f["contribution"] for f in result["families"])
        self.assertAlmostEqual(total, result["overall"], delta=0.1)

    def test_unavailable_family_is_excluded_and_weights_renormalise(self):
        result = compare_features(sample(strings=()), sample(strings=()))
        strings = family(result, "strings")
        self.assertIsNone(strings["similarity"])
        self.assertEqual(strings["contribution"], 0.0)
        self.assertEqual(strings["weight_share"], 0.0)
        self.assertAlmostEqual(sum(f["weight_share"] for f in result["families"]), 100.0, delta=0.1)
        self.assertAlmostEqual(result["overall"], 100.0, delta=0.05)

    def test_unrelated_features_score_low(self):
        a = feats(apis={"a", "b"}, dlls={"d"}, sections={"s"}, structure={"x"}, hist=[1, 0, 0, 0, 0, 0, 0, 0, 0])
        b = feats(apis={"c", "e"}, dlls={"f"}, sections={"t"}, structure={"y"}, hist=[0, 1, 0, 0, 0, 0, 0, 0, 0])
        result = compare_features(a, b)
        self.assertEqual(result["overall"], 0.0)
        self.assertEqual(result["interpretation"], "Low similarity")

    def test_weights_sum_to_one_and_caveat_is_always_present(self):
        self.assertAlmostEqual(sum(FAMILY_WEIGHTS.values()), 1.0)
        result = compare_features(sample(), sample())
        self.assertIn("malware family", result["caveat"])


if __name__ == "__main__":
    unittest.main()