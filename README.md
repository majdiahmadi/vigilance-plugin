# Vigilance

Vigilance brings Wazuh SSH brute-force alerts into Claude Code and Antigravity. Selected endpoints have aquatic displays. High and Critical fish represent grouped cases with evidence, drafts and independent human decisions.

```mermaid
flowchart LR
    W[Wazuh Indexer] -->|Scoped TLS reads| C[Vigilance Core]
    C --> D[(Shared SQLite)]
    C <-->|HTTPS| T[Terminal companion and scoped MCP]
    T <--> A[Claude Code Mod]
    T <--> G[Antigravity side pane]
```

**Admin** · Follow [Core deployment](docs/admin-setup.md) to initialize a workspace and configure an existing Wazuh stack. Fixture mode supports first-run testing.

**Analyst** · Follow [plugin installation](docs/installation.md), then join with your individual invitation using the terminal companion and your operating-system credential store.

The [verification matrix](docs/verification-matrix.md) records which gates were exercised. [LAB_STATUS](docs/LAB_STATUS.md) documents the two guests. [Security](docs/security.md) covers privileges and data handling.
