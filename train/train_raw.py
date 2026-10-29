"""Retrain from the RAW Mitch requests using leave-websites-out cross-validation.
Run from the project root with ``python train/train_raw.py`` or from this folder
with ``python train_raw.py``."""
import json, numpy as np, pandas as pd, joblib
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.metrics import precision_score, recall_score, f1_score, fbeta_score, average_precision_score
from imblearn.pipeline import Pipeline
from imblearn.over_sampling import SMOTE
from xgboost import XGBClassifier
from features import extract, FEATURE_NAMES

PROJECT_ROOT = Path(__file__).resolve().parent.parent
data = json.load(open(PROJECT_ROOT / "data/dataset.json", encoding="utf-8"))
rows = []
for site in data:
    for it in site["data"]:
        r = it["req"]
        rows.append([site["website"], it["flag"]] + extract(r["method"], r["url"], r["params"]))
df = pd.DataFrame(rows, columns=["site", "flag"] + FEATURE_NAMES)
print("All rows:", len(df), "| labels:", df.flag.value_counts().to_dict())
df = df[df.flag.isin(["y", "n"])]            # u and m are undefined in the repo: dropped
y = (df.flag == "y").astype(int).values
X = df[FEATURE_NAMES].astype(float).values
g = df.site.values
print("Used rows:", len(df), "| sensitive:", int(y.sum()), "| websites:", len(set(g)))

models = {
    "RandomForest": RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1),
    "ExtraTrees": ExtraTreesClassifier(n_estimators=300, random_state=42, n_jobs=-1),
    "XGBoost": XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                             eval_metric="logloss", random_state=42, n_jobs=-1),
}
cv = GroupKFold(n_splits=5)      
res, oof = [], {}
for name, clf in models.items():
    for smote in (False, True):
        pipe = Pipeline(([("smote", SMOTE(random_state=42))] if smote else []) + [("clf", clf)])
        p = cross_val_predict(pipe, X, y, cv=cv, groups=g, method="predict_proba")[:, 1]
        label = name + (" + SMOTE" if smote else "")
        oof[label] = p
        pr = (p >= 0.5).astype(int)
        res.append(dict(model=label, precision=round(precision_score(y, pr), 3),
                        recall=round(recall_score(y, pr), 3), f1=round(f1_score(y, pr), 3),
                        pr_auc=round(average_precision_score(y, p), 3)))
print(pd.DataFrame(res).to_string(index=False))

best = max(res, key=lambda r: r["pr_auc"])["model"]
p = oof[best]
grid = np.round(np.arange(0.05, 0.91, 0.01), 2)
thr = float(grid[int(np.argmax([fbeta_score(y, (p >= t).astype(int), beta=2) for t in grid]))])
pr = (p >= thr).astype(int)
print(f"Best by PR-AUC: {best} | F2-optimal threshold {thr}: precision {precision_score(y, pr):.3f} "
      f"recall {recall_score(y, pr):.3f}")

base = best.replace(" + SMOTE", "")
final = Pipeline(([("smote", SMOTE(random_state=42))] if "SMOTE" in best else []) + [("clf", models[base])])
final.fit(X, y)
joblib.dump(final, PROJECT_ROOT / "train/model_raw.joblib")
json.dump({"model": best, "threshold": thr, "features": FEATURE_NAMES},
          open(PROJECT_ROOT / "train/model_raw_meta.json", "w"), indent=2)
print("Saved train/model_raw.joblib and train/model_raw_meta.json")