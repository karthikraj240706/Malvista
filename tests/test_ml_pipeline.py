"""These tests use SYNTHETIC random numbers (two Gaussian clusters) in temporary folders.
The data does not represent malware, and nothing here touches the real model folder."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

from backend.ml import predict
from backend.ml.train import load_dataset, train_and_save

FEATURES = 6


def make_synthetic(path, seed=1, copy_rows=0):
    rng = np.random.default_rng(seed)

    def block(count):
        y = np.array([0, 1] * (count // 2))
        X = rng.normal(0, 1, size=(count, FEATURES)) + y[:, None] * 3.0
        return X.astype(np.float32), y

    X_train, y_train = block(400)
    X_test, y_test = block(200)
    if copy_rows:
        X_test[:copy_rows] = X_train[:copy_rows]
        y_test[:copy_rows] = y_train[:copy_rows]
    np.savez(path, X_train=X_train, y_train=y_train, X_test=X_test, y_test=y_test)


def train_in(folder, **kwargs):
    data = Path(folder) / "data.npz"
    make_synthetic(data, **kwargs)
    return train_and_save(
        data, "Synthetic test data", "none (test only)", "synthetic-test", model_dir=folder, n_trees=20
    )


class MlPipelineTests(unittest.TestCase):
    def test_status_without_a_model_is_unavailable(self):
        with tempfile.TemporaryDirectory() as folder:
            status = predict.ml_status(folder)
        self.assertEqual(status["state"], "no_model")
        self.assertFalse(status["ready"])
        self.assertIsNone(status["card"])

    def test_training_writes_a_model_and_a_card_with_computed_metrics(self):
        with tempfile.TemporaryDirectory() as folder:
            card = train_in(folder)
            self.assertTrue((Path(folder) / "model.pkl").exists())
            self.assertTrue((Path(folder) / "model_card.json").exists())
        self.assertEqual(card["dataset"]["license"], "none (test only)")
        self.assertEqual(card["feature_source"], "synthetic-test")
        self.assertGreater(card["models"]["random_forest"]["test"]["roc_auc"], 0.9)
        matrix = card["models"][card["chosen_model"]]["test"]["confusion_matrix"]
        self.assertEqual(sum(matrix.values()), card["samples"]["test"])

    def test_training_rows_that_also_appear_in_the_test_set_are_removed(self):
        with tempfile.TemporaryDirectory() as folder:
            card = train_in(folder, copy_rows=10)
        self.assertEqual(card["samples"]["train_rows_removed_for_overlap_with_test"], 10)

    def test_dataset_with_invalid_labels_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.npz"
            X = np.zeros((10, 3), dtype=np.float32)
            np.savez(path, X_train=X, y_train=np.array([0, 1, 2] * 3 + [0]), X_test=X, y_test=np.array([0, 1] * 5))
            with self.assertRaises(ValueError):
                load_dataset(path)

    def test_test_set_with_a_single_class_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "single.npz"
            X = np.zeros((10, 3), dtype=np.float32)
            np.savez(path, X_train=X, y_train=np.array([0, 1] * 5), X_test=X, y_test=np.zeros(10, dtype=int))
            with self.assertRaises(ValueError):
                load_dataset(path)

    def test_the_model_is_chosen_on_validation_not_on_the_test_set(self):
        with tempfile.TemporaryDirectory() as folder:
            card = train_in(folder)
        best = max(card["models"], key=lambda name: card["models"][name]["validation"]["roc_auc"])
        self.assertEqual(card["chosen_model"], best)
        self.assertIn("validation", card["selection_rule"].lower())

    def test_a_model_without_its_extractor_is_not_ready(self):
        with tempfile.TemporaryDirectory() as folder:
            train_in(folder)
            with patch.dict(predict.EXTRACTORS, {}, clear=True):
                status = predict.ml_status(folder)
        self.assertEqual(status["state"], "no_extractor")
        self.assertFalse(status["ready"])

    def test_analyze_ml_scores_a_vector_when_an_extractor_is_registered(self):
        with tempfile.TemporaryDirectory() as folder:
            train_in(folder)
            with patch.dict(predict.EXTRACTORS, {"synthetic-test": lambda path: [3.0] * FEATURES}, clear=True):
                good = predict.analyze_ml("ignored", model_dir=folder)
            with patch.dict(predict.EXTRACTORS, {"synthetic-test": lambda path: [3.0] * (FEATURES - 1)}, clear=True):
                bad = predict.analyze_ml("ignored", model_dir=folder)
        self.assertTrue(good["available"])
        self.assertGreater(good["probability_malicious"], 0.5)
        self.assertIn("not a calibrated", good["disclaimer"])
        self.assertFalse(bad["available"])

    def test_a_model_without_its_card_is_never_used(self):
        with tempfile.TemporaryDirectory() as folder:
            train_in(folder)
            (Path(folder) / "model_card.json").unlink()
            status = predict.ml_status(folder)
        self.assertEqual(status["state"], "no_card")
        self.assertIsNone(status["card"])


if __name__ == "__main__":
    unittest.main()