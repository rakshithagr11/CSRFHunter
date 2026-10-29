import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold, StratifiedKFold, cross_val_predict
from sklearn.metrics import precision_score, recall_score, f1_score

FILE = "data/features_matrix.csv.xlsx"
LABEL = "flag"
POSITIVE = "y"        
GROUP = None        
# --------------------------------

df = pd.read_excel(FILE)
known_labels = {POSITIVE, "n"}
unrecognized = set(df[LABEL].dropna().unique()) - known_labels
if unrecognized:
    print(f"Excluding {int((~df[LABEL].isin(known_labels)).sum())} rows with labels outside {sorted(known_labels)}")
df = df[df[LABEL].isin(known_labels)].copy()
y = (df[LABEL] == POSITIVE).astype(int)
drop = [LABEL] + (["reqId"] if "reqId" in df.columns else []) + ([GROUP] if GROUP else [])
X = df.drop(columns=drop)


text_cols = [c for c in X.columns if X[c].dtype == "object"]
small = [c for c in text_cols if X[c].nunique() <= 20]
big = [c for c in text_cols if X[c].nunique() > 20]
if big:
    print("Dropping large text columns (need feature engineering later):", big)
X = pd.get_dummies(X.drop(columns=big), columns=small)
X = X.fillna(0)

model = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)

if GROUP:
    cv = GroupKFold(n_splits=5)
    pred = cross_val_predict(model, X, y, cv=cv, groups=df[GROUP])
else:
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    pred = cross_val_predict(model, X, y, cv=cv)

print("Rows:", len(df), " Sensitive:", int(y.sum()))
print("Precision:", round(precision_score(y, pred), 3))
print("Recall:   ", round(recall_score(y, pred), 3))
print("F1:       ", round(f1_score(y, pred), 3))