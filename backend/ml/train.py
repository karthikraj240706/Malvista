"""Training pipeline for the optional ML classifier.

It trains only on a dataset YOU provide. No dataset is bundled, and no accuracy figure is ever invented:
every number written to the model card is computed here, from a held-out test set.

Dataset format: a NumPy .npz file with X_train, y_train, X_test, y_test (and optionally feature_names).
Labels: 1 = malicious, 0 = benign. The test set must be separate from the training set."""
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from backend.ml.predict import CARD_FILE, ML_DIR, MODEL_FILE, THRESHOLD

MIN_PER_CLASS = 10


def _check_split(name, X, y):
    if X.ndim != 2 or X.shape[0] == 0:
        raise ValueError(f"X_{name} must be a non-empty 2-D array.")
    if y.ndim != 1 or y.shape[0] != X.shape[0]:
        raise ValueError(f"y_{name} must be 1-D and match the number of rows in X_{name}.")
    if not np.isin(y, [0, 1]).all():
        raise ValueError("Labels must be 0 (benign) or 1 (malicious).")
    if not np.isfinite(X).all():
        raise ValueError(f"X_{name} contains missing or infinite values.")
    if set(np.unique(y).tolist()) != {0, 1}:
        raise ValueError(f"y_{name} must contain both classes (0 and 1).")


def load_dataset(path):
    """Load and validate a dataset file. Raises ValueError with a plain explanation if it is unusable."""
    with np.load(path, allow_pickle=False) as data:
        missing = [k for k in ("X_train", "y_train", "X_test", "y_test") if k not in data.files]
        if missing:
            raise ValueError("The dataset file is missing: " + ", ".join(missing))
        X_train = np.asarray(data["X_train"], dtype=np.float32)
        X_test = np.asarray(data["X_test"], dtype=np.float32)
        y_train = np.asarray(data["y_train"])
        y_test = np.asarray(data["y_test"])
        names = [str(n) for n in data["feature_names"]] if "feature_names" in data.files else None

    _check_split("train", X_train, y_train)
    _check_split("test", X_test, y_test)
    if X_train.shape[1] != X_test.shape[1]:
        raise ValueError("The training and test sets have a different number of features.")
    if names is not None and len(names) != X_train.shape[1]:
        raise ValueError("feature_names must have one name per feature.")
    return X_train, y_train.astype(np.int64), X_test, y_test.astype(np.int64), names


def _row_hashes(X):
    return [hashlib.blake2b(row.tobytes(), digest_size=16).digest() for row in X]


def remove_overlap(X_train, y_train, X_test):
    """Drop training rows that also appear in the test set, so the test score cannot be inflated by leakage."""
    test_hashes = set(_row_hashes(X_test))
    keep = np.array([h not in test_hashes for h in _row_hashes(X_train)], dtype=bool)
    return X_train[keep], y_train[keep], int((~keep).sum())


def evaluate(model, X, y):
    probability = model.predict_proba(X)[:, 1]
    predicted = (probability >= THRESHOLD).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    return {
        "samples": int(len(y)),
        "accuracy": float(accuracy_score(y, predicted)),
        "precision": float(precision_score(y, predicted, zero_division=0)),
        "recall": float(recall_score(y, predicted, zero_division=0)),
        "f1": float(f1_score(y, predicted, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, probability)),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def _top_features(forest, names, count=20):
    importances = forest.feature_importances_
    order = np.argsort(importances)[::-1][:count]
    return [
        {
            "feature": names[i] if names else f"feature_{int(i)}",
            "importance": round(float(importances[i]), 6),
        }
        for i in order
    ]


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def train_and_save(data_path, dataset_name, dataset_license, feature_source, model_dir=None, n_trees=300, seed=42):
    """Train both models, choose one using the validation split only, then report on the held-out test set."""
    data_path = Path(data_path)
    folder = Path(model_dir) if model_dir else ML_DIR

    X_train, y_train, X_test, y_test, names = load_dataset(data_path)
    X_train, y_train, removed = remove_overlap(X_train, y_train, X_test)
    if np.bincount(y_train, minlength=2).min() < MIN_PER_CLASS:
        raise ValueError(f"After removing overlap, each class needs at least {MIN_PER_CLASS} training rows.")

    X_fit, X_val, y_fit, y_val = train_test_split(
        X_train, y_train, test_size=0.2, stratify=y_train, random_state=seed
    )

    candidates = {
        "logistic_regression": make_pipeline(
            StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=n_trees, n_jobs=-1, random_state=seed, class_weight="balanced_subsample"
        ),
    }

    results = {}
    for name, model in candidates.items():
        model.fit(X_fit, y_fit)
        results[name] = {"validation": evaluate(model, X_val, y_val)}

    # The model is chosen using the validation split only. The test set is looked at afterwards, for reporting.
    chosen = max(results, key=lambda n: results[n]["validation"]["roc_auc"])
    for name, model in candidates.items():
        results[name]["test"] = evaluate(model, X_test, y_test)

    folder.mkdir(parents=True, exist_ok=True)
    joblib.dump(candidates[chosen], folder / MODEL_FILE)

    card = {
        "schema": 1,
        "trained_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "dataset": {
            "name": dataset_name,
            "license": dataset_license,
            "file_name": data_path.name,
            "file_sha256": _sha256_file(data_path),
            "labels": "1 = malicious, 0 = benign",
        },
        "feature_source": feature_source,
        "n_features": int(X_train.shape[1]),
        "threshold": THRESHOLD,
        "samples": {
            "fit": int(len(y_fit)),
            "validation": int(len(y_val)),
            "test": int(len(y_test)),
            "test_malicious": int(y_test.sum()),
            "test_benign": int((y_test == 0).sum()),
            "train_rows_removed_for_overlap_with_test": removed,
        },
        "chosen_model": chosen,
        "selection_rule": "Highest ROC-AUC on the validation split. The held-out test set was not used to choose.",
        "models": results,
        "feature_importance_model": "random_forest",
        "top_features": _top_features(candidates["random_forest"], names),
        "notes": [
            "Labels: 1 = malicious, 0 = benign. Metrics use a 0.5 decision threshold.",
            "The model was trained on 80% of the training portion and checked on the other 20% (validation).",
            "Precision and recall depend on how common malware is in the test set. These figures describe "
            "this dataset only, not performance on real-world files.",
        ],
    }
    (folder / CARD_FILE).write_text(json.dumps(card, indent=2), encoding="utf-8")
    return card


def main(argv=None):
    parser = argparse.ArgumentParser(description="Train the MALVISTA ML classifier on a dataset you provide.")
    parser.add_argument("--data", required=True, help="Path to the .npz dataset file")
    parser.add_argument("--dataset-name", required=True, help="Name of the dataset, for the model card")
    parser.add_argument("--dataset-license", required=True, help="License of the dataset, for the model card")
    parser.add_argument("--feature-source", required=True, help="Name of the extractor that produced the features")
    parser.add_argument("--trees", type=int, default=300, help="Number of trees in the Random Forest")
    args = parser.parse_args(argv)

    try:
        card = train_and_save(
            args.data, args.dataset_name, args.dataset_license, args.feature_source, n_trees=args.trees
        )
    except (OSError, ValueError) as exc:
        print("Training stopped:", exc)
        return 1

    chosen = card["chosen_model"]
    test = card["models"][chosen]["test"]
    print("Chosen model (by validation ROC-AUC):", chosen)
    print(
        "Held-out test set: precision {precision:.4f}, recall {recall:.4f}, F1 {f1:.4f}, "
        "ROC-AUC {roc_auc:.4f}".format(**test)
    )
    print("Model and model card saved. See the Settings page for the full report.")
    return 0


if __name__ == "__main__":
    sys.exit(main())