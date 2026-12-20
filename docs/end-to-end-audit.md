# Vigilance end-to-end audit

Audit date December 20, 2026 UTC. Scope is the owner-held Full Handoff V2 and the approved two-VM lab. Results distinguish live service evidence, synthetic test evidence and release acceptance. No SSH login attempts were generated for detection testing and no synthetic documents were inserted into the Wazuh indexer.

Locally verified 22 Core tests, 15 companion tests and 3 MCP/package tests. A separate authenticated harness verified the two-role workflow and persistence after restart. Ruff, mypy and the package audit also passed.

## Requested checks

| Check | Status | Evidence and remaining blockers |
| --- | --- | --- |
| 1. Wazuh deployment and health | PASS | Official Wazuh 4.14.11 manager, indexer and dashboard were running. The indexer returned HTTP 200 and green for one node. The dashboard returned HTTP 200. Manager Filebeat verified TLS and reached the indexer. Only the built-in manager agent was listed. |
| 2. Core deployment and persistence | PASS | Both Compose services retained their own persistent volumes during authorized upgrades and returned healthy. Protected database snapshots passed integrity checks. Both reached schema 2. The fixture database retained four endpoints, three cases and three evidence records. The live database retained its empty inventory and case state. A separate fixture server restart preserved collaboration records. |
| 3. Real read-only Wazuh integration | PASS | The deployed Core made a real certificate-validated bounded search. The dedicated search role was present and the security administration API returned 403. The developer workstation could not connect to the restricted indexer listener. Reading a positive event from an enrolled endpoint remains NOT TESTED. |
| 4. Filtering, severity and deduplication | PASS | Vendor logtest on synthetic input emitted SSH rule 5712 at level 10 with the invalid account in `srcuser`. Automated fixtures covered positive and rejected rules, bounded query shape, group escalation, repeated source documents and restart deduplication. Critical evidence was synthetic. |
| 5. Native plugin installation and host compatibility | NOT TESTED | Claude Code CLI 2.1.353 installed and enabled the package from an isolated local marketplace. Antigravity CLI 1.6.1 installed it and Antigravity App 2.42.0 rendered the native pane. The Claude Desktop Code pane and direct GitHub installation remain untested. |
| 6. Aquarium and secure onboarding | NOT TESTED | Antigravity displayed the fixture label, four tanks and case detail. One newly committed fixture case appeared automatically after about 1.3 seconds. The old case view cleared on a verified viewer switch. The disposable HTTP harness exchanged distinct invitations and used the Windows credential store for delegated sessions. The actual masked human prompt, Claude Desktop pane and organization HTTPS onboarding remain untested. |
| 7. MCP investigation and evidence | PASS | Both installed stdio adapters returned authenticated, scoped case data and the versioned playbook. The analyst saved a valid draft using real fixture citation IDs. The reviewer could read that draft and the MCP server rejected a nonexistent approval tool. Evidence displays source account and field, the latest Wazuh level separately from peak case priority, and missing data honestly. An actual host-model turn and live positive evidence remain NOT TESTED. |
| 8. Collaboration and review | PASS | Two authenticated users used one real HTTP Core. An analyst submitted, an independent reviewer returned the draft, the analyst resubmitted, and the reviewer approved and resolved it. The analyst observed a reviewer comment. Restart preserved two submitted revisions, three review decisions and the comment. An interactive two-host human walkthrough remains NOT TESTED. |
| 9. Security, resources and automated checks | FAIL | Security and resource checks passed within the lab scope. The release-wide security gate remains unmet because Core has no deployed team-facing TLS endpoint. Both containers ran as UID 10001 with read-only roots. Invitation and credential files were restricted. Core snapshots were about 43 MiB RAM per service. The Antigravity Node adapter snapshot was 60.1 MiB working set. Dashboard benchmark p50 was 48.19 ms and p95 was 58.75 ms over 125 requests, five clients, four tanks and 100 active cases. |
| 10. Git history, release tags and install documentation | FAIL | The draft PR and three implementation commits were verified. The original main commit remained unchanged. Local and remote tag checks and the GitHub release list were empty. Local packages and checksums exist. Neither a stable tag nor direct GitHub install has been verified. |

## Functional requirements

| Requirement | Status | Evidence or blocker |
| --- | --- | --- |
| FR-01 | PASS | Shared Core deployment, workspace bootstrap and separate lab fixture mode. |
| FR-02 | PASS | Real TLS indexer search and effective role. Positive live detection is tracked under FR-07. |
| FR-03 | PASS | Invitation expiry, concurrent redemption, revocation, recovery and distinct delegated sessions verified. |
| FR-04 | NOT TESTED | CLI installation and MCP adapter passed. Claude Desktop Code pane remains unverified. |
| FR-05 | PASS | Antigravity native App side pane and authenticated fixture content observed. |
| FR-06 | PASS | Authorized inventory file, endpoint changes and transactional four-endpoint limit verified with fixtures. No real enrolled endpoint was available. Automatic manager discovery is outside the implemented file-based inventory flow. |
| FR-07 | NOT TESTED | Live search permission passed. No enrolled endpoint or qualifying indexed event was available. |
| FR-08 | PASS | Synthetic levels, grouping, escalation, deduplication and source provenance regressions passed. |
| FR-09 | NOT TESTED | Four tanks, severity labels, list and refresh verified natively on Antigravity. The required Claude native view remains unverified. |
| FR-10 | PASS | Antigravity fixture selection showed actual case detail and distinct original Wazuh and case levels. |
| FR-11 | NOT TESTED | Authenticated tools and cited draft writes passed. No host AI turn was run. |
| FR-12 | PASS | Typed draft validation, case ownership and citation scope regressions passed. |
| FR-13 | PASS | Comment, draft and versioned submission verified over real HTTP. |
| FR-14 | PASS | Independent reviewer returned, approved and resolved through the human path. Approval was unavailable to MCP. |
| FR-15 | PASS | Two identities saw the same state through both adapters and HTTP. Core restart preserved collaboration records. |
| FR-16 | PASS | Authenticated negative tests verified role restrictions, expiry, recovery, scoped MCP and revocation. OS accounts with unrestricted vault access remain a documented trust boundary. |
| FR-17 | PASS | Antigravity reported fixture mode and caught stale state. The corrected pane cleared case details when the viewer changed. |
| FR-18 | PASS | Session recovery and revoke tests passed. Protected backup, copied snapshot, migration, Core restart and retention preview were exercised. Retention deletes were tested only in disposable storage. |
| FR-19 | PASS | Fixture suite and offline vendor logtest exercised. |
| FR-20 | FAIL | Local candidate is installable. No GitHub release, stable tag or direct remote installation verification exists. |
| FR-21 | PASS | Fixture evidence verified target and source separation, decoder field provenance, source record IDs, case and detection levels and visible uncertainty. |
| FR-22 | FAIL | The two-VM lab runs with TLS for Indexer, restricted connectivity, health checks and persistent volumes. The required analyst-facing team TLS endpoint is absent. |

## Non-functional requirements

| Requirement | Status | Evidence or blocker |
| --- | --- | --- |
| NFR-01 | NOT TESTED | Local installs passed. Full Claude Desktop and team onboarding unverified. |
| NFR-02 | NOT TESTED | App and CLI versions recorded. Claude Desktop compatibility remains unverified. |
| NFR-03 | PASS | 58.75 ms fixture dashboard p95 versus the 500 ms threshold. |
| NFR-04 | NOT TESTED | About 1.3 seconds from fixture DB commit to native render. Index-to-render timing remains unverified. |
| NFR-05 | PASS | Cross-user reads, comment and state changes observed through HTTP. No cross-host interactive latency claim. |
| NFR-06 | PASS | Deterministic fixture and detection-policy regressions passed. |
| NFR-07 | PASS | Core remained below 512 MiB in observed lab snapshots. Adapter working set is a snapshot rather than a sustained-load benchmark. |
| NFR-08 | NOT TESTED | Labeled accessible controls and motion toggle present in Antigravity. No full keyboard, contrast or Claude Desktop accessibility audit. |
| NFR-09 | PASS | Scoped tests, read-only link, role denial and synthetic event boundary verified. Team Core TLS deployment is separately tracked under FR-22. |
| NFR-10 | PASS | Lockfiles, lint, type check, migrations, tests, package build and checksums verified. |

## Fixes and reproduction

- Added the Wazuh 4.14.11 invalid-account `srcuser` mapping and field provenance. The index query enforces detection severity. Both UIs distinguish the latest alert's level from peak case severity.
- Wrapped MCP revision lists in a protocol-conformant object. Added a two-identity authenticated fixture test using both adapters and actual Windows vault entries.
- Reset stale case navigation when the workspace or viewer changes. Reassigned returned cases when their previous owner has been revoked.
- Added backup-backed, explicitly invoked retention for aged resolved cases. The lab ran preview only. Fixed the live Compose project and port defaults so documented live startup keeps fixture data separate.

Run Core and client pytest suites and `npm --prefix plugins test` as described in the [verification matrix](verification-matrix.md). To repeat the Windows authenticated fixture test, build the plugins, install the companion wheel on PATH, and run from the repository root:

```powershell
$env:PYTHONPATH=(Resolve-Path client/src).Path + ';' + (Resolve-Path client/.venv/Lib/site-packages).Path
uv run --project core --locked python scripts/audit_fixture.py
```

The fixture harness starts only local ephemeral Core instances and removes its temporary vault entries. Refer to [lab status](LAB_STATUS.md) for topology and [installation](installation.md) for host commands.
