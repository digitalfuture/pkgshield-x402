# PkgShield — Pre-Install Supply-Chain Security API for Coding Agents (`x402` + Remote MCP)

[![PkgShield — Serverdex Report Card](https://serverdex.io/server/io-github-digitalfuture-pkgshield-x402/report-badge.svg)](https://serverdex.io/server/io-github-digitalfuture-pkgshield-x402?utm_source=report-badge)

<!-- QUICK_PAY_START -->
## Quick Payment Options (Card or Crypto)

- **💳 Card / Apple Pay (No crypto wallet required):** Buy a prepaid credit pack (**$5 / $10 / $20**, never expires) via [**Polar.sh Checkout**](https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6) and pass `X-API-Key: DF_LIVE_-...` across **all 9 DigitalFuture REST API & Remote MCP services**.
- **⚡ Dual-Rail `x402` USDC (Pay-Per-Call, Zero API Key):**
  - **Base Mainnet (`eip155:8453`):** `0x09E9519dC2b8492E5A272945e15d70199B8aF6B4`
  - **Solana Mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`):** `5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy`
- **Apify Store (`$0.01`/audit):** https://apify.com/digitalfuture/pkgshield-supply-chain
- **Agensi Skill (`$5` / Bundle `$15`):** https://www.agensi.io/skills/npm-and-pypi-supply-chain-security-guard
- **🚀 30-Second Quickstart (Claude Code, Cursor, LangGraph, OpenAI Agents):** https://github.com/digitalfuture/mcp-x402-quickstart
<!-- QUICK_PAY_END -->

[![PkgShield MCP on mcprush](https://mcprush.com/badge/pkgshield-npm-pypi-supply-chain-security-api-mcp/score.svg)](https://mcprush.com/to/pkgshield-npm-pypi-supply-chain-security-api-mcp?ref=badge)

Live endpoint: **https://pkgshield.pulauberapi.workers.dev**  
Remote MCP (Streamable HTTP): **https://pkgshield.pulauberapi.workers.dev/mcp**  
Official MCP Registry: `io.github.digitalfuture/pkgshield-x402`

PkgShield lets coding agents (Cursor, Claude Code, Codex, Devin, Windsurf) audit **npm** and **PyPI** packages **before** running `npm install` or `pip install`:
- **Live Google OSV CVEs & `MAL-*` Malware Advisories** (`api.osv.dev`)
- **Deterministic Typosquatting, Combosquatting & Homoglyph Detection** (catches slopsquatting like `reqeusts`, `requests-official`, `fast-api`)
- **Live npm/PyPI Registry Metadata** (detects non-existent/hallucinated packages, dangerous `preinstall`/`postinstall` shell hooks, brand-new `<14d` packages, deprecated/yanked releases, missing licenses)

## Pricing (Base Mainnet USDC — `eip155:8453`)
Pay per call via **x402 v1/v2** OR **Self-Serve Prepaid Base USDC API Keys** (send `>= $0.10 USDC` on Base → `POST /v1/keys/claim` or MCP tool `claim_usdc_api_key` → pass `X-API-Key: ps_live_...`):

| Endpoint | MCP Tool | Price (USDC) | Purpose |
| :--- | :--- | :---: | :--- |
| `POST /v1/pkg/audit` | `audit_package` | `$0.002` | Deep single-package OSV + registry + typosquat + install-hook audit |
| `POST /v1/pkg/batch` | `audit_dependencies_batch` | `$0.003` | Batch audit up to 25 npm/PyPI packages via OSV `querybatch` |
| `POST /v1/pkg/typosquat` | `check_typosquatting` | `$0.001` | Instant deterministic typosquatting & homoglyph check |
| `POST /demo/audit` | `pkgshield_info` / `claim_usdc_api_key` | Free | Live preview & self-serve USDC API key claiming |

## Discovery
- `/.well-known/x402.json`
- `/.well-known/agent.json`
- `/llms.txt`
- `/health`
