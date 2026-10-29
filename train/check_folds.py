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

outer = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=7)
grid = np.round(np.arange(0.05, 0.91, 0.01), 2)
rows = []

for k, (tr, te) in enumerate(outer.split(X, y, groups), start=1):
    X_tr, y_tr, g_tr = X.iloc[tr], y[tr], groups[tr]
    inner = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=11)
    p_oof = cross_val_predict(make_model(), X_tr, y_tr, cv=inner, groups=g_tr,
                              method="predict_proba")[:, 1]
    f2s = [fbeta_score(y_tr, (p_oof >= t).astype(int), beta=2) for t in grid]
    t_best = float(grid[int(np.argmax(f2s))])

    model = make_model().fit(X_tr, y_tr)
    p_te = model.predict_proba(X.iloc[te])[:, 1]
    pred = (p_te >= t_best).astype(int)
    rows.append({
        "fold": k, "test_rows": len(te), "test_pos": int(y[te].sum()),
        "threshold": t_best,
        "precision": precision_score(y[te], pred),
        "recall": recall_score(y[te], pred),
        "f1": f1_score(y[te], pred),
        "pr_auc": average_precision_score(y[te], p_te),
    })

res = pd.DataFrame(rows)
print(res.round(3).to_string(index=False))
print()
for c in ["precision", "recall", "f1", "pr_auc"]:
    print(f"{c}: {res[c].mean():.3f} +/- {res[c].std():.3f}")