"""Create a blank, hand-label-only CSV for full-session captures."""
import argparse
import csv
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DVWA = ROOT / "data" / "sessions" / "dvwa_session_full.json"
DEFAULT_BWAPP = ROOT / "data" / "sessions" / "bwapp_session_full.json"
DEFAULT_OUTPUT = ROOT / "data" / "sessions" / "session_labels.csv"
FIELDNAMES = [
    "app",
    "request_id",
    "method",
    "url",
    "resource_type",
    "is_state_changing",
    "csrf_vulnerable",
    "evidence",
]


def read_capture(path, expected_app):
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("app") != expected_app:
        raise ValueError(f"{path} identifies app {data.get('app')!r}, expected {expected_app!r}.")
    requests = data.get("requests")
    if not isinstance(requests, list) or not requests:
        raise ValueError(f"{path} contains no request records.")
    rows = []
    seen = set()
    for request in requests:
        request_id = request.get("request_id")
        if not request_id or request_id in seen:
            raise ValueError(f"{path} has a missing or duplicate request_id.")
        seen.add(request_id)
        rows.append(
            {
                "app": expected_app,
                "request_id": request_id,
                "method": request["method"],
                "url": request["url"],
                "resource_type": request.get("type", ""),
                "is_state_changing": "",
                "csrf_vulnerable": "",
                "evidence": "",
            }
        )
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dvwa", type=Path, default=DEFAULT_DVWA)
    parser.add_argument("--bwapp", type=Path, default=DEFAULT_BWAPP)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing label CSV; this discards any hand-entered labels.",
    )
    args = parser.parse_args()

    if args.out.exists() and not args.force:
        parser.error(f"{args.out} already exists; choose another path or pass --force.")
    rows = read_capture(args.dvwa, "dvwa") + read_capture(args.bwapp, "bwapp")
    ids = [(row["app"], row["request_id"]) for row in rows]
    if len(ids) != len(set(ids)):
        parser.error("Request IDs must be unique within each app capture.")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Created {len(rows)} blank labels at {args.out}")
    print("Fill both label columns and evidence manually; no scanner results are used.")


if __name__ == "__main__":
    main()
