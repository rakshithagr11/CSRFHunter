"""Print EVERY unique request in a capture with its classifier score and parameter NAMES (never values).
    python scanner/list_requests.py --capture data/bwapp_capture2.json"""
import argparse, json, joblib
from urllib.parse import urlsplit
from pipeline import load_items, classify

ap = argparse.ArgumentParser()
ap.add_argument("--capture", required=True)
ap.add_argument("--model", default="train/model_raw.joblib")
ap.add_argument("--meta", default="train/model_raw_meta.json")
a = ap.parse_args()
meta = json.load(open(a.meta))
items, _ = load_items(a.capture)
classify(items, joblib.load(a.model), meta["threshold"])
print(f"threshold {meta['threshold']}  |  {len(items)} unique requests\n")
print(f"{'#':>2} {'prob':>6} {'flag':>4}  {'method':6} {'page':32} parameter names")
for i, it in enumerate(items, 1):
    page = urlsplit(it["url"]).path.rsplit("/", 1)[-1]
    names = ", ".join(sorted(it["params"])) or "(none)"
    print(f"{i:2d} {it['probability']:6.3f} {'YES' if it['flagged'] else '-':>4}  {it['method']:6} {page:32} {names}")