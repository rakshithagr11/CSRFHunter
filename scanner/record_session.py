"""Capture a local DVWA or bWAPP browsing session for offline evaluation."""
import argparse
from collections import defaultdict, deque
import json
import itertools
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from playwright.sync_api import Error as PlaywrightError, sync_playwright


APP_URLS = {
    "dvwa": "http://localhost:8080",
    "bwapp": "http://localhost:8081",
}
SENSITIVE_FIELD = re.compile(
    r"(?:password|passwd|pass|pwd|pw|secret|credential|csrf|token|session|cookie|auth)",
    re.IGNORECASE,
)
PRIVATE_HEADERS = {"authorization", "cookie", "proxy-authorization"}


def redact_pairs(pairs):
    return [
        (name, "x" * len(value) if SENSITIVE_FIELD.search(name) else value)
        for name, value in pairs
    ]


def redact_url(url):
    parts = urlsplit(url)
    query = urlencode(redact_pairs(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def redact_post_data(post_data, content_type):
    if not post_data:
        return post_data
    if "application/x-www-form-urlencoded" in content_type.lower():
        return urlencode(redact_pairs(parse_qsl(post_data, keep_blank_values=True)))
    if "application/json" in content_type.lower():
        try:
            data = json.loads(post_data)
        except json.JSONDecodeError:
            return f"<redacted-body length={len(post_data)}>"
        return json.dumps(redact_json_fields(data), separators=(",", ":"))
    if "multipart/form-data" in content_type.lower():
        return f"<redacted-multipart-body length={len(post_data)}>"
    return f"<redacted-body length={len(post_data)}>"


def redact_json_fields(value):
    if isinstance(value, dict):
        return {
            key: (
                "x" * len(str(item))
                if SENSITIVE_FIELD.search(key)
                else redact_json_fields(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_json_fields(item) for item in value]
    return value


def allowed_local_url(url, port):
    parts = urlsplit(url)
    return parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1") and parts.port == port


def safe_request_headers(request):
    try:
        headers = request.all_headers()
    except PlaywrightError:
        headers = request.headers
    return {
        name.lower(): (
            "x" * len(value)
            if SENSITIVE_FIELD.search(name)
            else redact_url(value) if name.lower() == "referer" else value
        )
        for name, value in headers.items()
        if name.lower() not in PRIVATE_HEADERS
    }


def hidden_fields(request):
    try:
        frame = request.frame
        if frame.is_detached():
            return [], "request frame is detached"
        names = frame.locator('input[type="hidden"][name]').evaluate_all(
            "(inputs) => inputs.map((input) => input.name)"
        )
        return names, None
    except PlaywrightError as error:
        return [], str(error)


def capture(app, output_path, force=False):
    output_path = Path(output_path)
    if output_path.exists() and not force:
        raise FileExistsError(f"{output_path} already exists; pass --force to replace it.")
    base_url = APP_URLS[app]
    port = urlsplit(base_url).port
    start_time = datetime.now(timezone.utc).isoformat()
    records = []
    records_by_request = defaultdict(deque)
    started_at = defaultdict(deque)
    request_ids = itertools.count(1)

    def request_key(request):
        return request.method, request.url, request.post_data

    def on_request(request):
        if not allowed_local_url(request.url, port):
            return
        request_id = f"{app}-{next(request_ids):06d}"
        headers = safe_request_headers(request)
        fields, fields_error = hidden_fields(request)
        body = redact_post_data(request.post_data, headers.get("content-type", ""))
        record = {
            "request_id": request_id,
            "method": request.method,
            "url": redact_url(request.url),
            "type": request.resource_type,
            "headers": headers,
            "post_data": body,
            "hidden_fields": fields,
        }
        if fields_error:
            record["hidden_fields_error"] = fields_error
        records.append(record)
        key = request_key(request)
        records_by_request[key].append(record)
        started_at[key].append(time.perf_counter())
        print(f"  recorded #{len(records):4d}: {request.method:5s} {record['url'][:110]}")

    def on_response(response):
        key = request_key(response.request)
        if not records_by_request[key]:
            return
        record = records_by_request[key].popleft()
        record["response_status"] = response.status
        record["response_content_type"] = response.headers.get("content-type")
        content_length = response.headers.get("content-length")
        record["response_length"] = (
            int(content_length) if content_length and content_length.isdigit() else None
        )
        began = started_at[key].popleft() if started_at[key] else None
        if began is not None:
            record["duration_ms"] = round((time.perf_counter() - began) * 1000, 2)

    def on_failed_request(request):
        key = request_key(request)
        if records_by_request[key]:
            record = records_by_request[key].popleft()
            record["request_failed"] = request.failure or "request failed"
            if started_at[key]:
                started_at[key].popleft()

    def constrain_route(route):
        if allowed_local_url(route.request.url, port):
            route.continue_()
        else:
            print(f"  blocked non-target origin: {urlsplit(route.request.url).netloc}")
            route.abort()

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=False)
        context = browser.new_context()
        context.route("**/*", constrain_route)
        context.on("request", on_request)
        context.on("response", on_response)
        context.on("requestfailed", on_failed_request)
        try:
            page = context.new_page()
            page.goto(base_url + "/login.php")
            print(
                f"\nRecording all requests to {base_url}, including assets. "
                "Cookie and authorization headers are not saved; password-, "
                "token-, and session-like values are masked while preserving length."
            )
            print("Log in and browse normally in the Chromium window.")
            input(
                "When finished, close the Chromium window, return to this terminal, "
                "and press Enter to save... "
            )
        finally:
            browser.close()

    output_path.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "schema_version": 1,
        "app": app,
        "origin": base_url,
        "started_at": start_time,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "request_count": len(records),
        "requests": records,
        "privacy_note": (
            "Cookie/authorization headers are omitted. Password-like values are "
            "length-preserving masks. Request bodies may still contain CSRF tokens "
            "or other session-specific data; keep this capture local."
        ),
    }
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {len(records)} local requests to {output_path}")
    print("Keep the capture local; it can contain session-specific CSRF tokens.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", choices=sorted(APP_URLS), required=True)
    parser.add_argument("--out", required=True, help="Output JSON capture path")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing capture file.",
    )
    args = parser.parse_args()
    capture(args.app, args.out, force=args.force)


if __name__ == "__main__":
    main()
