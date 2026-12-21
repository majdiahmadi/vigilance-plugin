# Architecture and decisions

A single FastAPI process owns the SQLite DB and monitor. Each host gets a bundled Node stdio MCP adapter. A thin Python client relays typed operations and uses an OS credential store. The MCP session is delegated from a separately stored human session. Human case review, team settings and setup stay in the trusted terminal.

The initial Wazuh 4.14.11 policy uses rules 5712, 5719, 5720 and 5763 with the SSH decoder and group. Levels 10–12 map to High and 13–15 to Critical. The inspected stock rules are level 10. Synthetic rule 100001 exercises Critical in fixture mode. The initial lookback is one hour with a two-minute overlap and four pages of 100 records per cycle. Search-after persists over the bounded window in timestamp, index and Wazuh event ID order. Live deployment needs to confirm those fields. Default grouping is 15 minutes with exact endpoint, source and account. Missing identity fields keep records separate.

Evidence keeps stable source and citation references, original levels, timestamps, rule fields, minimized ATT&CK metadata and optional address/account. Related authentication context requires an exact source and account match. Raw streams are excluded. The pinned Wazuh SSH policy reads `data.srcuser` for invalid-account rules and otherwise uses `data.dstuser`. It records the source field and preserves unknowns. An administrator exports authorized enrolled agent IDs from Wazuh into the protected inventory file.

SQLite transactions serialize changes. Drafts carry validated case-scoped citations. Submissions and review decisions persist. New evidence can make a submission stale. Case versions prevent overwrites, and resolved cases remain historical.
