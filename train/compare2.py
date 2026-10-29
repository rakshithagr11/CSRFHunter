import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict
from sklearn.metrics import precision_score, recall_score, f1_score, average_precision_score
from imblearn.pipeline import Pipeline
from imblearn.over_sampling import SMOTE
from xgboost import XGBClassifier

df = pd.read_excel("data/features_matrix.csv.xlsx")    
df = df[df["flag"].isin(["y", "n"])].copy()
y = (df["flag"] == "y").astype(int).values
X = df.drop(columns=["flag", "reqId"]).astype(float)


groups = pd.util.hash_pandas_object(X, index=False).values
check = pd.DataFrame({"g": groups, "y": y})
conflict = (check.groupby("g")["y"].nunique() > 1).sum()
print("Distinct feature vectors:", len(set(groups)), "of", len(X))
print("Vectors that appear with BOTH labels:", int(conflict))

models = {
    "RandomForest": RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1),
    "ExtraTrees": ExtraTreesClassifier(n_estimators=300, random_state=42, n_jobs=-1),
    "XGBoost": XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                             eval_metric="logloss", random_state=42, n_jobs=-1),
}

rows = []
for name, clf in models.items():
    for use_smote in (False, True):
        steps = ([("smote", SMOTE(random_state=42))] if use_smote else []) + [("clf", clf)]
        pipe = Pipeline(steps)
        scores = {"precision": [], "recall": [], "f1": [], "pr_auc": []}
        for seed in (0, 1, 2):
            cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
            p = cross_val_predict(pipe, X, y, cv=cv, groups=groups,
                                  method="predict_proba")[:, 1]
            pred = (p >= 0.5).astype(int)
            scores["precision"].append(precision_score(y, pred))
            scores["recall"].append(recall_score(y, pred))
            scores["f1"].append(f1_score(y, pred))
            scores["pr_auc"].append(average_precision_score(y, p))
        rows.append({
            "model": name + (" + SMOTE" if use_smote else ""),
            "precision": round(np.mean(scores["precision"]), 3),
            "recall": round(np.mean(scores["recall"]), 3),
            "f1": round(np.mean(scores["f1"]), 3),
            "pr_auc": round(np.mean(scores["pr_auc"]), 3),
            "pr_auc_std": round(np.std(scores["pr_auc"]), 3),
        })

print(pd.DataFrame(rows).to_string(index=False))