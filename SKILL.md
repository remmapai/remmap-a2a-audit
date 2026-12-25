---
name: remmap-a2a-audit
description: Audit Agent-to-Agent (A2A) Agent Cards (/.well-known/agent-card.json) and multi-agent manifests for transport, SSRF, OAuth/auth, JWS integrity, prompt injection, and secret leaks.
---

# remmap-a2a-audit

Zero-dependency Python 3.10+ security auditor for Agent-to-Agent (A2A) Agent Cards and multi-agent configuration manifests.

## When to use

- Before publishing or consuming an A2A Agent Card (`/.well-known/agent-card.json` or `/.well-known/agent.json`).
- In CI/CD pipelines to gate A2A manifests with SARIF 2.1.0 output and baseline tracking.
- Inside AI agents via the offline stdio MCP server (`remmap-a2a-audit mcp-server`).

## Commands

```bash
# Offline audit of a file or directory
remmap-a2a-audit audit ./agent-card.json --fail-on warning

# SSRF-safe live audit of a remote A2A origin or card URL
remmap-a2a-audit audit https://agent.example.com --live --format json

# SARIF 2.1.0 output for GitHub Code Scanning
remmap-a2a-audit audit ./agents --format sarif --output a2a.sarif

# List all 23 rules (A2A000-A2A022)
remmap-a2a-audit list-rules

# Start offline read-only stdio MCP server
remmap-a2a-audit mcp-server
```
