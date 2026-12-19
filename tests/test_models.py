"""Step 3 tests: check the trained model files (MOD-03).

Loads the four model files exactly as the backend will, and checks that each
model recognises one real 50-flow window of every class from the CICIDS2017 test split.

Run from the project root (with venv active):
    pytest -v
"""
import json
import os
from pathlib import Path

import joblib
import numpy as np
import pytest

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
import tensorflow as tf  # noqa: E402
import xgboost as xgb  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MODELS = ROOT / "models"
CLASSES = ["Normal", "DoS", "DDoS", "Port Scan", "Brute Force", "Malware"]
SAMPLES = json.loads((ROOT / "tests" / "fixtures" / "sample_windows.json").read_text())


def load_xgboost():
    model = xgb.XGBClassifier()
    model.load_model(MODELS / "xgb_model.json")
    return model


@pytest.fixture(scope="module")
def models(model_bundle):
    """The models exactly as the backend loads them (modules/detector.py ModelBundle)."""
    return {
        "meta": json.loads((MODELS / "model_meta.json").read_text()),
        "scaler": model_bundle.normalizer.scaler,
        "rf": model_bundle.rf,
        "xgb": model_bundle.xgb,
        "lstm": model_bundle.lstm,
    }


def test_xgboost_json_loads_on_its_own():
    """xgb_model.json must load without the rest of the project (it failed as a pickle on Windows)."""
    assert load_xgboost().n_classes_ == 6


def test_model_files_exist():
    for name in ["rf_model.pkl", "xgb_model.json", "lstm_model.h5", "scaler.pkl", "model_meta.json"]:
        assert (MODELS / name).is_file(), f"Missing model file: {name}"


def test_metadata(models):
    meta = models["meta"]
    assert meta["classes"] == CLASSES
    assert len(meta["features"]) == 78
    assert meta["features"] == SAMPLES["features"]
    assert meta["sequence_length"] == 50
    assert meta["rf_confidence_threshold"] == 0.7


def test_model_shapes(models):
    assert models["lstm"].input_shape == (None, 50, 78)
    assert models["lstm"].output_shape == (None, 6)
    assert models["rf"].n_features_in_ == 78
    assert models["rf"].n_estimators == 100
    assert models["rf"].max_depth == 20


@pytest.mark.parametrize("sample", SAMPLES["windows"], ids=[w["label"] for w in SAMPLES["windows"]])
def test_models_recognise_real_attack(models, sample):
    window = models["scaler"].transform(np.array(sample["flows"], dtype=np.float32)).astype(np.float32)
    expected = CLASSES.index(sample["label"])
    last_flow = window[-1:]
    assert models["rf"].predict_proba(last_flow)[0].argmax() == expected
    assert models["xgb"].predict_proba(last_flow)[0].argmax() == expected
    assert models["lstm"].predict(window[None], verbose=0)[0].argmax() == expected
