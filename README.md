# GitHub Actions Supply-Chain Security & Runner Cost Auditor (`flyinghippo/actions-cicd-security-cost-mcp`)

[![Glama MCP Server](https://glama.ai/mcp/servers/xiaomo945/actions-cicd-security-cost-mcp/badges/score.svg)](https://glama.ai/mcp/servers/xiaomo945/actions-cicd-security-cost-mcp)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-xiaomo945-actions-cicd-security-cost-mcp-d22a2a70/badge.svg)](https://www.tensorblock.co/mcp/servers/github-xiaomo945-actions-cicd-security-cost-mcp-d22a2a70)

> 🔍 **Glama MCP Listing & Inspector**: Browse tool schemas, inspect quality checks, or test live via [Glama MCP Inspector](https://glama.ai/mcp/inspector) on [https://glama.ai/mcp/servers/xiaomo945/actions-cicd-security-cost-mcp](https://glama.ai/mcp/servers/xiaomo945/actions-cicd-security-cost-mcp).

Zero-Playwright **Apify Pay-Per-Event (PPE)** Actor & **Model Context Protocol (MCP)** server (`mcpReady: true`) for Claude Code, Cursor, and DevSecOps engineers. Parses `.github/workflows/*.yml` locally with `js-yaml` (zero repo credentials needed) to catch unpinned mutable Action tags, `pull_request_target` script injections, `write-all` token scopes, and `10x` macOS runner minute burn.

- **Free Browser & Developer Hub**: [Compliance & Security Hub](https://tryouraitools.com/kit/)
- **Offline Pro Kits (One-Time License)**: [**Buy `BP1` All-Access B2B Suite (`$149` Creem)**](https://www.creem.io/product/prod_4IW32tBICwiOF5P6j1QdEG) · [Claude Code & Multi-Agent Token Cost Guardrail Kit ($49 Gumroad)](https://9062378722276.gumroad.com/l/claude-code-token-cost-guardrail-kit) · [Enterprise Agentic Ops & MCP Security Kit ($99 Gumroad)](https://9062378722276.gumroad.com/l/enterprise-agentic-ops-mcp-security-kit)

## Quick Install in Claude Code / Claude Desktop / Cursor (`mcp.json`)

```json
{
  "mcpServers": {
    "actions-cicd-security-cost-mcp": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://mcp.apify.com/?actors=flyinghippo/actions-cicd-security-cost-mcp"]
    }
  }
}
```

Or run locally via stdio without cloud dependencies:

```bash
node src/main.mjs --mcp-stdio
```

## Pay-Per-Event Pricing & MCP Tools

| Tool / PPE Event | Price (USD) | Deterministic Function |
|---|---|---|
| `actor-start` | `$0.0005` | Actor startup / MCP initialization |
| `supply-chain-pinning-audit` | `$0.004` | Flags mutable `@v4`/`@main` tags vs 40-char commit SHA pins on third-party `uses:` steps |
| `security-injection-scan` | `$0.005` | Detects `pull_request_target` fork checkouts, `write-all` permissions, and `${{ github.event... }}` shell injections |
| `runner-cost-projection` | `$0.003` | Estimates monthly Ubuntu (`$0.008/min`), Windows (`$0.016/min`), and macOS (`$0.08/min`) spend + concurrency savings |

## Team Guardrails & Offline Kits

Upgrade team prompt-cache & DevSecOps security via our $49 Guardrail Kit / $99 Enterprise MCP Security Kit at:
- https://tryouraitools.com/kit/

## Local Verification

```bash
npm test
```
