# Lab status

See the [end-to-end audit](end-to-end-audit.md) for the subsequent deployment upgrade, remote recovery and verification results.

Read-only preflight and approved isolated deployments ran on December 20, 2026 UTC. This file omits private endpoint addresses and credentials.

| Check | Wazuh guest | Core guest |
| --- | --- | --- |
| SSH access | Pass, stored host key | Pass, stored host key |
| OS | Ubuntu Server 26.04.1 LTS, x86-64 | Ubuntu Server 26.04.1 LTS, x86-64 |
| Preflight | 4 vCPU, 7423 MiB RAM, 67 GiB free | 2 vCPU, 1642 MiB RAM, 23 GiB free |
| Docker | Engine 29.10.2, Compose plugin v5.8.1 | Same |
| Workload | Official Wazuh 4.14.11 single-node Compose, release commit 5eb6bcd01bd1b231f391d20634a3e34b443090e2 | Shared Core fixture image and persistent SQLite volume |
| Health | Green indexer, dashboard HTTP 200, certificate verification enabled | Healthy Compose container, fixture readiness reported |
| Network | Indexer and dashboard bound to guest loopback. Manager ports remain internal to Docker. | Core bound to guest loopback |
| Resource snapshot | Indexer 1.441 GiB, manager 527.2 MiB, dashboard 225.8 MiB. System disk showed 48 GiB free after deployment. | See verification matrix |
| Restricted connection | Indexer HTTPS allowed from the approved Core guest only. Workstation connection timed out. Dashboard remains loopback-only. | Live Core passed a certificate-validated search with no selected agents. The dedicated account was denied security administration. |
| Enrolled endpoint evidence | No separately enrolled agent was observed. No live alert evaluation. | Four synthetic fixture endpoints. Separate live inventory empty. |
| Remote recovery | No recovery exercise on Wazuh | Local SQLite backup/reopen exercised. Remote recovery pending. |

The initial Wazuh startup was blocked by container read permissions on bind-mounted configuration. Container-owned mode-0640 configuration corrected it. For the restricted connection, the indexer certificate was reissued with a matching IP SAN and a CA trust certificate with explicit signing usage. The Docker-aware firewall is deployed as a service ordered before Docker. Core keeps fixture and live databases in distinct Compose projects and loopback listeners. Docker reported about 42 MiB and 43 MiB memory respectively, with 22 GiB guest disk free. No Proxmox changes were made.
