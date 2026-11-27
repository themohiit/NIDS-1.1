# Paste this as the final cell of the supplied, fully executed notebook.
# IMPORTANT: First add the two nids_* assignments immediately after notebook cell 83.
from pathlib import Path
import joblib

output_dir = Path("/content/drive/MyDrive/NIDS-Log-Analyzer-MVP/backend/models")
output_dir.mkdir(parents=True, exist_ok=True)

bundle = {
    "scaler": scaler,
    "ipca": ipca,
    "classifier": rf2,
    "feature_columns": nids_raw_feature_columns,
    "imputation_values": nids_imputation_values,
    "model_name": "CICIDS2017 Random Forest Model 2",
    "model_version": "notebook-rf2-export-1",
    "training_notebook": "Intrusion-Detection-CIC-IDS2017",
    "preprocessing": "StandardScaler -> IncrementalPCA -> RandomForestClassifier",
    "known_limitations": [
        "The notebook fits StandardScaler and IncrementalPCA before train/test split.",
        "The notebook applies SMOTE before train/test split.",
        "The multiclass model retains only classes selected by the notebook's >1950 row threshold.",
    ],
}

joblib.dump(bundle, output_dir / "cicids2017_bundle.joblib")
print(f"Saved model bundle to: {output_dir / 'cicids2017_bundle.joblib'}")
print(f"Input feature count: {len(nids_raw_feature_columns)}")
print(f"Model classes: {list(rf2.classes_)}")
