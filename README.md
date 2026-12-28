> **Archived — Consolidated into Flagship [remmapai/remmap](https://github.com/remmapai/remmap) (`v0.12.0+`)**
>
> Full rule parity (A2A001-A2A022) now ships directly inside flagship **RemMap** under the modular `ai-security` module via `remmap a2a` (plus unified `remmap scan` and MCP server tools).
>
> Install flagship RemMap instead:
> ```bash
> pip install remmap
> remmap a2a .
> ```

---

# remmap-a2a-audit

Zero-dependency Python 3.10+ security auditor for **Agent-to-Agent (A2A) Agent Cards** (`/.well-known/agent-card.json` / `/.well-known/agent.json`) and multi-agent configuration manifests.

Ships as a **CLI**, **Python library**, **SARIF 2.1.0 emitter**, **GitHub Action**, **SKILL.md**, and **offline stdio MCP server**.

## What it checks (23 rules: `A2A000`–`A2A022`)

- **Transport & SSRF (`A2A001`, `A2A002`, `A2A019`, `A2A020`, `A2A021`):** cleartext HTTP endpoints, loopback/RFC 1918/CGNAT/link-local/cloud metadata URLs, raw IP literals, cross-origin mismatches, and live redirect/HSTS/Content-Type checks.
- **Authentication & OAuth 2.1 (`A2A003`–`A2A006`):** missing `securitySchemes` or empty `security`, anonymous/Basic/query-string API keys, cleartext OAuth/OIDC URLs, deprecated `implicit`/`password` flows, disabled PKCE, and overbroad wildcard/admin scopes.
- **Cryptographic Integrity (`A2A007`, `A2A008`):** missing or malformed JWS `signatures`, `alg: none`, symmetric `HS*` MACs on public cards, and weak hash algorithms.
- **Capabilities & Contracts (`A2A009`, `A2A010`, `A2A015`–`A2A018`, `A2A022`):** unauthenticated pushNotifications without webhook signing/JWKS, unauthenticated streaming/history, missing required A2A metadata, dangerous/wildcard MIME types, and duplicate skill IDs.
- **Prompt Injection, Hidden Unicode, Secrets & PII (`A2A011`–`A2A014`):** covert instruction overrides in card/skill descriptions, zero-width and BiDi override characters, hardcoded API keys/JWTs/PEM keys, and embedded URL credentials or PII.

## Install

```bash
# PyPI
pip install remmap-a2a-audit

# Homebrew (macOS / Linux)
brew install remmapai/tap/remmap-a2a-audit

# Scoop (Windows)
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-a2a-audit
```

Or run directly from source (zero external dependencies, Python 3.10+):

```bash
PYTHONPATH=src python3 -m remmap_a2a_audit audit examples/agent-card-hardened.json
```

## CLI Usage

```bash
# Offline audit (default)
remmap-a2a-audit audit examples/agent-card-hardened.json --fail-on warning

# SSRF-safe live fetch (blocks private, loopback, link-local, CGNAT, and metadata IPs on every redirect hop)
remmap-a2a-audit audit https://agent.example.com --live --format json

# SARIF 2.1.0 for GitHub Code Scanning
remmap-a2a-audit audit ./cards --format sarif --output a2a.sarif

# Baseline existing findings for gradual CI adoption
remmap-a2a-audit audit ./cards --write-baseline .a2a-baseline.json --fail-on none
remmap-a2a-audit audit ./cards --baseline .a2a-baseline.json --fail-on error

# List all built-in rules
remmap-a2a-audit list-rules

# Offline read-only stdio MCP server
remmap-a2a-audit mcp-server
```

## GitHub Action

```yaml
name: A2A Agent Card audit

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: remmapai/remmap-a2a-audit@v0.1.0
        with:
          path: ./agent-cards
          fail-on: error
          sarif-file: a2a.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: a2a.sarif
```

## License

MIT — see [LICENSE](LICENSE). [RemMap](https://remmap.com/tools)

- Maintainer: RemMap (`contact@remmap.com`)
- Tools: https://remmap.com/tools
