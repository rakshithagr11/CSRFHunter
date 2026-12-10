"""Print EVERY unique request in a capture with parameter NAMES (never values, except the harmless
'action' value, which is needed to tell a bWAPP transfer from a plain page view).
Scores each request with the classifier when the trained model exists; otherwise lists without scores.
    python scanner/list_requests.py --capture data/bwapp_capture2.json
    python scanner/list_requests.py --capture data/bwapp_capture2.json --no-score"""
import argparse, json
from pathlib import Path
from urllib.parse import urlsplit
import joblib
from pipeline import load_items, classify

ROOT = Path(__file__).resolve().parent.parent

ap = argparse.ArgumentParser()
ap.add_argument("--capture", required=True)
ap.add_argument("--model", default=str(ROOT / "train/model_raw.joblib"))
ap.add_argument("--meta", default=str(ROOT / "train/model_raw_meta.json"))
ap.add_argument("--no-score", action="store_true", help="list requests without loading the model")
a = ap.parse_args()

if not Path(a.capture).exists():
    raise SystemExit(f"Capture file not found: {a.capture}")
items, _ = load_items(a.capture)

scored = False
if not a.no_score:
    if Path(a.model).exists() and Path(a.meta).exists():
        with open(a.meta, encoding="utf-8") as f:
            meta = json.load(f)
        classify(items, joblib.load(a.model), meta["threshold"])
        scored = True
        print(f"threshold {meta['threshold']}  |  {len(items)} unique requests\n")
    else:
        print("Model not found; listing without scores (train it, or pass --no-score to hide this note).")
        print(f"{len(items)} unique requests\n")
else:
    print(f"{len(items)} unique requests (no scoring)\n")

print(f"{'#':>2} {'prob':>6} {'flag':>4}  {'method':6} {'page':32} parameter names")
for i, it in enumerate(items, 1):
    page = urlsplit(it["url"]).path.rsplit("/", 1)[-1]
    names = ", ".join(sorted(it["params"])) or "(none)"
    if "action" in it["params"]:
        names += f"   [action={','.join(it['params']['action'])}]"
    prob = f"{it['probability']:6.3f}" if scored else f"{'n/a':>6}"
    flag = ("YES" if it["flagged"] else "-") if scored else "?"
    print(f"{i:2d} {prob} {flag:>4}  {it['method']:6} {page:32} {names}")