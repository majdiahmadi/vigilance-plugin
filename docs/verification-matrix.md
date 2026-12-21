# Verification matrix

The [end-to-end audit](end-to-end-audit.md) records the later deployment, test and host results.

December 20, 2026 UTC. Build version 0.1.0. Locally tested with Python 3.12.10, Node.js 26.13.1, Claude Code CLI 2.1.353, Antigravity CLI 1.6.1 and Antigravity App 2.42.0.

| Requirement | Result | Evidence |
| --- | --- | --- |
| FR-01, FR-03, FR-06, FR-13–16 | PASS, fixture and API integration | Invitation races, session revocation, max four endpoints, two users, stale case writes, independent return/approve/resolve and backup/reopen |
| FR-02, FR-07, FR-08, FR-21 | PASS for fixtures and connection. Live detection NOT RUN | Fixed Wazuh queries and replay. The real backend reached the 4.14.11 indexer with certificate validation. The reader was denied security administration. No enrolled agent or live qualifying detection was available. |
| FR-04 | PARTIAL | Claude Code 2.1.353 validated the Mod manifest, hooks and MCP configuration. Stdio tested. Native Desktop Code session and actual host investigation were unavailable. |
| FR-05, FR-09, FR-10, FR-17 | PASS for one native fixture walkthrough | Antigravity CLI strict validation and local install. App side panel opened from Plugins. Real companion credential and synthetic Core showed four tanks, labeled High and Critical cases and case detail. The interactive check stopped before confirming the new fixture alert appeared automatically. Narrow sizing, long-running refresh, accessibility audit and full host-agent investigation still require acceptance. |
| FR-11, FR-12 | PASS for MCP contract and draft API. Host AI turn NOT RUN | Bounded stdio tools, cross-scope rejection, draft association and citations verified in fixtures. |
| FR-18, FR-19, FR-22 | PARTIAL | Loopback project startup, separate fixture/live volumes, API recovery in a restored local DB. Live Core team TLS endpoint, remote restart recovery and automated evidence retention remain open. |
| FR-20 | Candidate artifacts ready locally | Wheel build, plugin archives, checksums and local dependency audits. GitHub CI and direct GitHub installation not run. |
| NFR-03 | PASS for loopback fixture sample | 125 HTTP requests, 5 parallel clients, 4 endpoints and 100 active cases. Windows loopback p50 52.73 ms and p95 64.10 ms. |
| NFR-04, NFR-05 | PARTIAL | Shared state and default polling exercised separately. External indexing freshness and cross-host render latency not measured. |
| NFR-07 | Snapshot | Backend Docker memory was about 42 MiB for fixture Core and 43 MiB for live Core. Host adapter CPU/RSS unmeasured. |

## Reproduce evidence

```sh
uv run --project core --locked pytest -q core/tests
uv run --project client --locked pytest -q client/tests
uv run --project core --locked ruff check core client
uv run --project core --locked ruff format --check core client
uv run --project core --locked mypy --config-file core/pyproject.toml core/src/vigilance
npm --prefix plugins run build
npm --prefix plugins test
npm audit --prefix plugins --audit-level=low
uv run --project core --locked python core/tests/benchmark.py
```

To capture native Antigravity evidence, join a fixture workspace, open a new local conversation and choose Vigilance from the side panel Plugins menu. Capture the fixture label and four tanks. Open the Critical case and its evidence disclosure. Use a clean project sidebar and remove private account or project details before sharing an image. Capture a Claude Desktop Code pane only after a real local session verifies it. Host AI, full cross-host review, live H-12 detection, and native Claude remain release gates.
