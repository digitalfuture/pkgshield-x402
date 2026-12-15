# PkgShield — Pre-Install Supply-Chain Security API for Coding Agents (`x402` + Remote MCP)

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
