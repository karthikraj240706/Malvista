"""Loads the trained ML model if one exists and reports its status.
Nothing here invents results: every number shown comes from the model card written by train.py."""
import json
from pathlib import Path

ML_DIR = Path(__file__).resolve().parent
MODEL_FILE = "model.pkl"
CARD_FILE = "model_card.json"
THRESHOLD = 0.5

DISCLAIMER = (
    "This is a statistical estimate from a model trained on one specific dataset. It is not a calibrated "
    "probability of infection, its accuracy on other kinds of files is unknown, and it is not a verdict."
)

# Feature extractors, keyed by the "feature_source" recorded in a model card. Each one is a function that
# takes a file path and returns a list of numbers. The registry is empty because no dataset has been
# chosen yet: a model can only score uploads if the matching extractor is connected here.
EXTRACTORS = {}

REQUIRED_CARD_KEYS = ("feature_source", "n_features", "chosen_model", "models", "dataset")


def _read_card(card_path):
    try:
        card = json.loads(Path(card_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(card, dict) and all(key in card for key in REQUIRED_CARD_KEYS):
        return card
    return None


def ml_status(model_dir=None):
    """Describe whether the ML classifier can be used, and why not if it cannot."""
    folder = Path(model_dir) if model_dir else ML_DIR

    if not (folder / MODEL_FILE).exists():
        return {
            "state": "no_model",
            "ready": False,
            "message": (
                "No trained model is installed. MALVISTA's machine learning classifier is unavailable until a "
                "model is trained on a real, properly licensed dataset. The risk score on the analysis page "
                "comes from the transparent rule-based engine and does not use machine learning."
            ),
            "card": None,
        }

    card = _read_card(folder / CARD_FILE)
    if card is None:
        return {
            "state": "no_card",
            "ready": False,
            "message": (
                "A model file exists, but its model card (which records the dataset, license and evaluation "
                "results) is missing or unreadable, so the model is not used."
            ),
            "card": None,
        }

    source = card["feature_source"]
    if source not in EXTRACTORS:
        return {
            "state": "no_extractor",
            "ready": False,
            "message": (
                f"A trained model is installed, but the feature extractor it needs ('{source}') is not "
                "connected to MALVISTA, so uploaded files cannot be scored with it."
            ),
            "card": card,
        }

    return {"state": "ready", "ready": True, "message": "A trained model is installed and ready.", "card": card}


def predict_vector(vector, model_dir=None):
    """Score one feature vector. Raises ValueError if it does not match what the model was trained on."""
    import joblib
    import numpy as np

    folder = Path(model_dir) if model_dir else ML_DIR
    card = _read_card(folder / CARD_FILE)
    if card is None:
        raise ValueError("The model card is missing or unreadable.")

    values = np.asarray(vector, dtype=np.float32)
    if values.ndim != 1 or values.shape[0] != card["n_features"] or not np.isfinite(values).all():
        raise ValueError("The feature vector does not match what the model was trained on.")

    model = joblib.load(folder / MODEL_FILE)  # only ever load model files you trained yourself
    probability = float(model.predict_proba(values.reshape(1, -1))[0, 1])
    return {
        "probability_malicious": round(probability, 4),
        "label": "malicious" if probability >= THRESHOLD else "benign",
        "threshold": THRESHOLD,
    }


def analyze_ml(path, model_dir=None):
    """Score a file with the ML model, or explain why that is not possible."""
    status = ml_status(model_dir)
    if not status["ready"]:
        return {"available": False, "state": status["state"], "message": status["message"]}

    card = status["card"]
    try:
        vector = EXTRACTORS[card["feature_source"]](path)
        result = predict_vector(vector, model_dir)
    except Exception:
        return {"available": False, "state": "error", "message": "The model could not score this file."}

    chosen = card["chosen_model"]
    return {
        "available": True,
        **result,
        "disclaimer": DISCLAIMER,
        "model": {
            "name": chosen,
            "dataset": card["dataset"].get("name"),
            "license": card["dataset"].get("license"),
            "test_metrics": card["models"][chosen]["test"],
        },
    }