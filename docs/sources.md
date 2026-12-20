# Implementation references

Reviewed December 20, 2026 UTC.

- [Wazuh SSH rules on v4.14.11](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) defines the SSH correlations and their native levels.
- [Wazuh Docker release](https://github.com/wazuh/wazuh-docker/releases/tag/v4.14.11) supplies the official lab Compose files. The separate Wazuh clone is a lab dependency. No legacy Vigilance source was reused.
- [Docker Engine on Ubuntu](https://docs.docker.com/engine/install/ubuntu/) documents the signed package repository.
- [Claude Code Mod interface](https://code.claude.com/docs/en/plugins/mods/interface) and [Mod APIs](https://code.claude.com/docs/en/plugins/mods/api) document native panes, timers and controls. Package checks used Claude Code 2.1.353.
- [Antigravity MCP Apps](https://antigravity.google/docs/mcp-apps/) documents the side pane, capability negotiation and bundled UI resource. [Antigravity plugins](https://antigravity.google/docs/plugins/) documents package validation and installation. Package checks used Antigravity CLI 1.6.1.
- [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview) describes host-mediated tools and sandboxed views. This build uses the official MCP SDK and Apps extension.
- Fish art is original pixel artwork drawn for Vigilance with AI assistance. Source is in the plugin tree.
