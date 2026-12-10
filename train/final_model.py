# LEGACY experiment: XGBoost without SMOTE, threshold picked on a hold-out split (0.15).
# The scanner uses train/model_raw.joblib (SMOTE + XGBoost, threshold 0.24) from train_raw.py.
import json
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict
from sklearn.metrics import (precision_score, recall_score, f1_score,
                             fbeta_score, average_precision_score)
from xgboost import XGBClassifier

df = pd.read_excel("data/features_matrix.csv.xlsx")    
df = df[df["flag"].isin(["y", "n"])].copy()
y = (df["flag"] == "y").astype(int).values
X = df.drop(columns=["flag", "reqId"]).astype(float)
groups = pd.util.hash_pandas_object(X, index=False).values

def make_model():
    return XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                         eval_metric="logloss", random_state=42, n_jobs=-1)

# Stage 1: hold out about 20% as a final test set
outer = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=7)
train_idx, test_idx = next(outer.split(X, y, groups))
X_tr, y_tr, g_tr = X.iloc[train_idx], y[train_idx], groups[train_idx]
X_te, y_te = X.iloc[test_idx], y[test_idx]

# Stage 2: pick the threshold using only the training part
inner = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=11)
p_oof = cross_val_predict(make_model(), X_tr, y_tr, cv=inner, groups=g_tr,
                          method="predict_proba")[:, 1]
grid = np.round(np.arange(0.05, 0.91, 0.01), 2)
f2s = [fbeta_score(y_tr, (p_oof >= t).astype(int), beta=2) for t in grid]
best_t = float(grid[int(np.argmax(f2s))])
print("Chosen threshold:", best_t)

# Stage 3: measure once on the untouched test set
model = make_model().fit(X_tr, y_tr)
p_te = model.predict_proba(X_te)[:, 1]
for t in (0.5, best_t):
    pred = (p_te >= t).astype(int)
    print(f"Test @ {t}: precision {precision_score(y_te, pred):.3f}  "
          f"recall {recall_score(y_te, pred):.3f}  F1 {f1_score(y_te, pred):.3f}")
print("Test PR-AUC:", round(average_precision_score(y_te, p_te), 3))

# Final: retrain on everything and save
final = make_model().fit(X, y)
joblib.dump(final, "train/legacy/model_xgb_nosmote.joblib")
with open("train/legacy/model_xgb_nosmote_meta.json", "w") as f:
    json.dump({"threshold": best_t, "features": list(X.columns)}, f, indent=2)
print("Saved legacy model to train/legacy/ (NOT used by the scanner; production model is train/model_raw.joblib, threshold 0.24)")