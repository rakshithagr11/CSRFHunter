import pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.metrics import precision_score, recall_score, f1_score, average_precision_score
from imblearn.pipeline import Pipeline
from imblearn.over_sampling import SMOTE
from xgboost import XGBClassifier

df = pd.read_excel("data/features_matrix.csv.xlsx")      
df = df[df["flag"].isin(["y", "n"])].copy()
y = (df["flag"] == "y").astype(int)
X = df.drop(columns=["flag", "reqId"]).astype(float)
print("Rows:", len(X), "Sensitive:", int(y.sum()))
print("Duplicate feature rows:", int(X.duplicated().sum()))

models = {
    "RandomForest": RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1),
    "ExtraTrees": ExtraTreesClassifier(n_estimators=300, random_state=42, n_jobs=-1),
    "XGBoost": XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                             eval_metric="logloss", random_state=42, n_jobs=-1),
}

cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
results = []
probs = {}

for name, clf in models.items():
    for use_smote in (False, True):
        steps = ([("smote", SMOTE(random_state=42))] if use_smote else []) + [("clf", clf)]
        pipe = Pipeline(steps)
        p = cross_val_predict(pipe, X, y, cv=cv, method="predict_proba")[:, 1]
        pred = (p >= 0.5).astype(int)
        label = name + (" + SMOTE" if use_smote else "")
        probs[label] = p
        results.append({
            "model": label,
            "precision": round(precision_score(y, pred), 3),
            "recall": round(recall_score(y, pred), 3),
            "f1": round(f1_score(y, pred), 3),
            "pr_auc": round(average_precision_score(y, p), 3),
        })

table = pd.DataFrame(results)
print(table.to_string(index=False))

best = table.sort_values("pr_auc", ascending=False).iloc[0]["model"]
print("\nBest by PR-AUC:", best)
print("Threshold sweep for", best)
for t in [0.2, 0.3, 0.4, 0.5, 0.6]:
    pred = (probs[best] >= t).astype(int)
    print(t, "precision", round(precision_score(y, pred), 3),
          "recall", round(recall_score(y, pred), 3))
