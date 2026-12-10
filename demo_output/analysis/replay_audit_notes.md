# Replay Audit Notes

Updated after the replay audit changes in `scanner/audit.py` and the app adapters:

- **Success test — yes:** A replay is reported as successful only when the adapter verifies that the target state changed. HTTP status remains in the evidence log, but a 200 response by itself is not sufficient. Without an adapter state oracle, a cross-account replay is `INCONCLUSIVE`.
- **State check — yes:** Normal trials call the adapter's state oracle after each request. The cross-account path also verifies state after replay: password adapters check login with the intended changed password; the bWAPP transfer adapter re-fetches the balance in the replay session and compares it with its pre-replay balance.
- **Reset — yes:** Every normal trial resets before and after sending. The cross-account replay resets before and after its request as well.
- **Logging — yes:** Each executed test appends a JSON object to `logs/replay_<timestamp>.jsonl`, including the sanitized request, HTTP status, response byte length, state-change result, and verdict. Passwords, tokens, cookies, and other credential-like values are redacted. Tests that cannot send because Bob's state file is missing are also logged as inconclusive.
