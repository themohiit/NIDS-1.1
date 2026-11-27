"""Notebook export instructions.

This script is a reference/template, not a standalone exporter: it must run inside
an executed copy of the supplied notebook because the fitted scaler, IPCA and rf2
objects exist in that notebook's Python kernel.

1) Immediately after notebook cell 83 (where `scaler` and original `features`
   are created), add:

       nids_raw_feature_columns = features.columns.tolist()
       nids_imputation_values = features.median(numeric_only=True).to_dict()

2) Run the notebook through cell 114 so `rf2` has been fitted.
3) Run the code in `notebook_export_cell.py` as the final notebook cell.

The notebook uses StandardScaler -> IncrementalPCA -> RandomForest rf2. Its
preprocessing/PCA and SMOTE occur before the train/test split; this export keeps
that existing model for the user's requested MVP, but it is not a corrected
leakage-safe research evaluation. Retraining with a proper pipeline is a later task.
"""
print(__doc__)
