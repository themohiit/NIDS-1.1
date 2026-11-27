from pathlib import Path
import pandas as pd

from app.services.analysis_service import analyze_frame
from app.services.model_service import CICIDSModel


def test_sample_csv_produces_benchmark_report():
    sample = Path(__file__).resolve().parents[2] / "frontend" / "public" / "sample_cicids_mini.csv"
    frame = pd.read_csv(sample)
    model_dir = Path(__file__).resolve().parents[1] / "models"
    report = analyze_frame(frame, CICIDSModel(model_dir), sample.name)
    assert report["analysis_mode"] == "benchmark_labels"
    assert report["summary"]["total_flows"] == 8
    assert report["summary"]["suspicious_flows"] == 6
    assert report["summary"]["flagged_source_ips"] == 3


def test_extracted_random_forest_artifacts_load_and_predict():
    model_dir = Path(__file__).resolve().parents[1] / "models"
    model = CICIDSModel(model_dir)
    assert model.ready, model.load_error

    columns = model.preprocessing["original_features"]
    sample = pd.DataFrame([model.scaler.mean_], columns=columns)
    predictions, confidences = model.predict(sample)

    assert len(predictions) == 1
    assert predictions[0] in set(model.classifier.classes_)
    assert len(confidences) == 1
    assert 0.0 <= confidences[0] <= 1.0


def test_full_feature_frame_uses_ml_predictions():
    model_dir = Path(__file__).resolve().parents[1] / "models"
    model = CICIDSModel(model_dir)
    columns = model.preprocessing["original_features"]
    frame = pd.DataFrame([model.scaler.mean_] * 2, columns=columns)
    frame["Source IP"] = ["192.0.2.10", "192.0.2.11"]
    frame["Destination IP"] = ["198.51.100.10", "198.51.100.11"]
    frame["Label"] = ["BENIGN", "BENIGN"]  # Ground truth is retained only for comparison.

    report = analyze_frame(frame, model, "synthetic-full-schema.csv")
    assert report["analysis_mode"] == "ml_model"
    assert report["model"]["applied"] is True
    assert report["summary"]["total_flows"] == 2
