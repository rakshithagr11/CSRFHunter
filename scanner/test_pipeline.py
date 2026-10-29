"""Tests the pipeline end to end on the built-in test app (no DVWA needed)."""
import json, os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "testbed"))
from urllib.parse import urlencode
from audit import Target
from testbed_app import Testbed, NEW_PW
import pipeline

MODES = {"none": 5201, "referer": 5202, "token": 5203, "token_ignored": 5204}
beds = {m: Testbed(m, "POST", p) for m, p in MODES.items()}
by_port = {tb.url.rsplit(":", 1)[1]: (m, tb) for m, tb in beds.items()}

requests_log = []
for m, tb in beds.items():
    base = tb.url
    requests_log.append({"method": "GET", "url": base + "/form", "headers": {}, "post_data": None})
    body = {"new_pw": NEW_PW}
    if m.startswith("token"):
        body["user_token"] = "abc123"
    requests_log.append({"method": "POST", "url": base + "/change",
                         "headers": {"referer": base + "/form"}, "post_data": urlencode(body)})
    requests_log.append({"method": "POST", "url": base + "/change",     # duplicate, must be merged
                         "headers": {"referer": base + "/form"}, "post_data": urlencode(body)})
cap = {"requests": requests_log, "set_cookie": [{"url": "x", "header": "sid=abc123; Path=/"}]}
tmp = tempfile.mkdtemp()
cap_path = os.path.join(tmp, "cap.json")
json.dump(cap, open(cap_path, "w"))

def resolver(it):
    if it["path"] != "/change":
        return None
    mode, tb = by_port[it["origin"].rsplit(":", 1)[1]]
    token_param = next((k for k in it["params"] if "token" in k.lower()), None)
    return tb, Target(name=mode, method="POST", url=it["url_noquery"], params={"new_pw": NEW_PW},
                      same_origin=it["origin"], same_referer=it["referer"], token_param=token_param)

rep = pipeline.run(cap_path, "train/model_raw.joblib", "train/model_raw_meta.json", resolver,
                   os.path.join(tmp, "out"), threshold=0.24)
print("unique requests:", rep["unique_requests"], "(expected 8: 4 apps x [form GET + change POST])")
print("session cookie:", rep["session_cookie"])
for f in rep["findings"]:
    print(f"  {f['probability']:.3f} {f['verdict']:22s} {f['url']}  params={f['params']}")
EXPECT = {"none": "NO_SERVER_PROTECTION", "referer": "HEADER_CHECK_ONLY",
          "token": "TOKEN_PROTECTED", "token_ignored": "WEAK_TOKEN"}
got = {f["url"].rsplit(":", 1)[1].split("/")[0]: f["verdict"] for f in rep["findings"]}
ok = len(rep["findings"]) == 4
for m, port in MODES.items():
    ok &= got.get(str(port)) == EXPECT[m]
    print(f"  mode {m:14s} expected {EXPECT[m]:22s} got {got.get(str(port))}")
html = open(os.path.join(tmp, "out", "report.html"), encoding="utf-8").read()
ok &= "abc123" not in html and "TOKEN_PROTECTED" in html
ok &= "SameSite=not set" in html and "SameSite=None" not in html
print("html written, token value hidden:", "abc123" not in html)
print("unset SameSite rendered accurately:", "SameSite=not set" in html and "SameSite=None" not in html)
print("\nPIPELINE TEST", "PASSED" if ok else "FAILED")
for tb in beds.values():
    tb.stop()