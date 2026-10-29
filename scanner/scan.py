import json
from urllib.parse import urlsplit, parse_qs
import joblib
import numpy as np
from features import extract, FEATURE_NAMES

MODEL = "train/model_raw.joblib"
META = "train/model_raw_meta.json"
CAPTURE = "data/captured_alice.jsonl"
OUT = "data/classified_alice.json"

model = joblib.load(MODEL)
meta = json.load(open(META))
threshold = meta["threshold"]
assert meta["features"] == FEATURE_NAMES, "Feature order mismatch!"

results = []
for line in open(CAPTURE, encoding="utf-8"):
    r = json.loads(line)
    parts = urlsplit(r["url"])
    # Mitch convention: scheme + hostname (no port) + path, no query string
    clean_url = f"{parts.scheme}://{parts.hostname}{parts.path}"
    params = parse_qs(parts.query, keep_blank_values=True)
    if r["method"] == "POST" and r.get("post_data"):
        params.update(parse_qs(r["post_data"], keep_blank_values=True))
    feats = extract(r["method"], clean_url, params)
    prob = float(model.predict_proba(np.array([feats], dtype=float))[0][1])
    results.append({"method": r["method"], "url": r["url"], "clean_url": clean_url,
                    "params": params, "probability": round(prob, 3),
                    "sensitive": prob >= threshold})

print(f"Threshold: {threshold}\n")
print(f"{'prob':>6}  {'flag':9} {'method':6} url")
for x in results:
    print(f"{x['probability']:6.3f}  {'SENSITIVE' if x['sensitive'] else '-':9} {x['method']:6} {x['url']}")

json.dump(results, open(OUT, "w"), indent=1)
print("\nSaved", OUT)