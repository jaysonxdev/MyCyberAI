# Strict offline test guard

Every Python test run on the Windows development PC (and in any cloud run) must use
`tools/offline_guard/run_offline_strict.py`. It replaces the earlier guard, which had a hole.

## Why the earlier guard was replaced

The first guard patched `socket.socket.connect`, `connect_ex` and `socket.getaddrinfo`.
On Windows, asyncio's `ProactorEventLoop` opens connections through the I/O completion port and
does not call `socket.connect`; a numeric address such as `127.0.0.1` also skips `getaddrinfo`.
An `httpx.AsyncClient` request to `127.0.0.1:11434` therefore passed straight through the old guard
and reached the real local Ollama server once (17:08:49 IST, 2026-11-11). That request is disclosed
in `LIVE_QWEN_PLAN.md`. Do not use the old guard for any test or documented test command.

## What the strict guard blocks

- `socket.connect` / `connect_ex` / `getaddrinfo` to port 11434, to any non-loopback host, and
  to every port in `STRICT_EXTRA_BLOCK_PORTS` (comma-separated).
- `asyncio` `BaseEventLoop.create_connection` and `sock_connect`, and Windows
  `ProactorEventLoop.sock_connect` (this is the path `httpx.AsyncClient` takes).
- It clears every `MYCYBERAI_*` variable, forces SSH, lab, live-teacher and research flags to `0`,
  records every blocked attempt, and prints `SUMMARY ... blocked_network_attempts=N`.

## Commands

From the repository root, with a provisioned test environment:

    python tools\offline_guard\run_offline_strict.py test_chat_routing test_kali_desktop

For the regression test of the guard itself (uses the guard's own saved originals as tripwires;
it never reaches port 11434):

    set PYTHONPATH=tools\offline_guard
    python tools\offline_guard\run_offline_strict.py test_strict_guard

Expected: `run=12 failures=0`, and `blocked_network_attempts=15` (the deliberate probes).
`test_strict_guard` is not part of the CLOUD_TEST_POLICY allowlist (it needs the strict runner).
It also asserts that no documented script or Markdown file invokes the old guard.

Never run `ollama list` or any other command that contacts the server as part of a test.
Real model requests need separate, explicit approval from the owner.