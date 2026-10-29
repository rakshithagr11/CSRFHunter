"""Compare random, duplicate-grouped and leave-websites-out evaluation on the SAME data, with several seeds.
Run from the CSRFHunter folder:   python train/compare_splits.py --seeds 5
Needs data/dataset.json (the Mitch raw requests). Writes reports/split_comparison.csv."""
import argparse, json, os, time
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.model_selection import StratifiedKFold, StratifiedGroupKFold, cross_val_predict
from sklearn.metrics import average_precision_score, precision_score, recall_score, f1_score
try:
    from xgboost import XGBClassifier
except ImportError:
    XGBClassifier = None
from features import extract, FEATURE_NAMES

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="data/dataset.json")
ap.add_argument("--seeds", type=int, default=5)
ap.add_argument("--trees", type=int, default=300)
ap.add_argument("--methods", default="GET,POST",
                help="HTTP methods to keep (Mitch kept GET and POST only: PUT/DELETE/OPTIONS were trivial). Use ALL to keep every row.")
ap.add_argument("--out", default="reports/split_comparison.csv")
a = ap.parse_args()

data = json.load(open(a.data, encoding="utf-8"))
keep = None if a.methods.upper() == "ALL" else {m.strip().upper() for m in a.methods.split(",")}
rows = [(s["website"], it["flag"], extract(it["req"]["method"], it["req"]["url"], it["req"]["params"]))
        for s in data for it in s["data"]
        if it["flag"] in ("y", "n") and (keep is None or it["req"]["method"].upper() in keep)]
sites = np.array([r[0] for r in rows])
y = np.array([int(r[1] == "y") for r in rows])
X = pd.DataFrame([r[2] for r in rows], columns=FEATURE_NAMES).astype(float)
vec_groups = pd.util.hash_pandas_object(X, index=False).values       # identical feature rows share a group
dup_share = 1 - len(set(vec_groups)) / len(X)
print(f"Methods kept: {a.methods}")
print(f"Rows {len(X)} | sensitive {int(y.sum())} | websites {len(set(sites))} | "
      f"rows that duplicate another row's features: {dup_share:.0%}")

if XGBClassifier is None:
    print("WARNING: xgboost is not installed; XGBoost is skipped.")

def models():
    m = {"RandomForest": RandomForestClassifier(a.trees, random_state=42, n_jobs=-1),
         "ExtraTrees": ExtraTreesClassifier(a.trees, random_state=42, n_jobs=-1)}
    if XGBClassifier is not None:
        m["XGBoost"] = XGBClassifier(n_estimators=a.trees, max_depth=6, learning_rate=0.1,
                                     eval_metric="logloss", random_state=42, n_jobs=-1)
    return m

SPLITS = {
    "1 random": lambda seed: (StratifiedKFold(5, shuffle=True, random_state=seed), None),
    "2 identical rows grouped": lambda seed: (StratifiedGroupKFold(5, shuffle=True, random_state=seed), vec_groups),
    "3 leave websites out": lambda seed: (StratifiedGroupKFold(5, shuffle=True, random_state=seed), sites),
}

results, t0 = [], time.time()
for split, make in SPLITS.items():
    for seed in range(a.seeds):
        cv, groups = make(seed)
        for name, clf in models().items():
            p = cross_val_predict(clf, X, y, cv=cv, groups=groups, method="predict_proba")[:, 1]
            pred = (p >= 0.5).astype(int)          # fixed cutoff: nothing is tuned on the test data
            results.append(dict(split=split, seed=seed, model=name,
                                pr_auc=average_precision_score(y, p), precision=precision_score(y, pred, zero_division=0),
                                recall=recall_score(y, pred), f1=f1_score(y, pred)))
    print(f"  finished split '{split}' ({time.time() - t0:.0f}s)")

R = pd.DataFrame(results)
os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
R.to_csv(a.out, index=False)
g = R.groupby(["split", "model"])
summary = g[["pr_auc", "precision", "recall", "f1"]].agg(["mean", "std"])
print(f"\nMean and standard deviation over {a.seeds} seeds (precision/recall/F1 at a fixed cutoff of 0.5)\n")
print(f"{'split':26s} {'model':13s} {'PR-AUC':>15s} {'precision':>15s} {'recall':>15s} {'F1':>15s}")
for (split, model), row in summary.iterrows():
    cells = "".join(f"{row[(m, 'mean')]:8.3f} +/-{row[(m, 'std')]:.3f}" for m in ("pr_auc", "precision", "recall", "f1"))
    print(f"{split:26s} {model:13s} {cells}")

print("\nPaired comparison per seed (PR-AUC difference), same folds for both models:")
for split in SPLITS:
    piv = R[R.split == split].pivot(index="seed", columns="model", values="pr_auc")
    for hi, lo in (("XGBoost", "RandomForest"), ("XGBoost", "ExtraTrees"), ("RandomForest", "ExtraTrees")):
        if hi in piv and lo in piv:
            d = piv[hi] - piv[lo]
            print(f"  {split:26s} {hi} - {lo}: mean {d.mean():+.3f}, {int((d > 0).sum())} of {len(d)} seeds higher")
print(f"\nSaved {a.out}")