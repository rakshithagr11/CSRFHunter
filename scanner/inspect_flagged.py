import json

classified = json.load(open("data/classified_alice.json"))
captured = [json.loads(l) for l in open("data/captured_alice.jsonl", encoding="utf-8")]

for c, raw in zip(classified, captured):
    if not c["sensitive"]:
        continue
    print("=" * 70)
    print(c["method"], c["url"], " prob:", c["probability"])
    print("parameters:")
    for k, v in c["params"].items():
        text = ",".join(v)
        print(f"   {k} = {text[:40]}{'...' if len(text) > 40 else ''}")
    h = raw["headers"]
    for name in ("origin", "referer", "content-type", "cookie"):
        val = h.get(name, "(none)")
        if name == "cookie":
            # show cookie NAMES only, not the secret values
            val = "; ".join(p.split("=")[0].strip() for p in val.split(";")) if val != "(none)" else val
        print(f"{name}: {val}")