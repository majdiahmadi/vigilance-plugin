# Security model

Core enforces membership and action permissions on every request. Human-scope sessions are required for team settings, claiming, comments, submissions, review and resolution. A delegated MCP session can read scoped data, request bounded evidence and save a draft. A revoked human session also revokes its delegated access. The agent process receives no indexer credentials.

The client's OS account is the human trust boundary. An agent with unrestricted OS access can have the user's OS permissions. Use a separate account or approved host sandbox where required.

Indexer TLS verifies the provided CA and approved destination. The connector rejects redirects, uses fixed query templates and omits raw log bodies. The program treats alert and draft text as untrusted. Host model use can send authorized data to the host provider. Review records a recommendation and executes no Wazuh action.

SQLite data and backups need protected host access. SQLite supplies neither encryption at rest nor an immutable audit trail against the server administrator. Current builds preserve normalized evidence and audit history. Automated retention and purge remain an acceptance gap.
