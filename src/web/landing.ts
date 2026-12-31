import type { Env } from "../types.js";
import type { X402RouteSpec } from "../x402/middleware.js";

export function buildAgentCard(baseUrl: string, env: Env) {
  return {
    name: "PkgShield",
    description:
      "Pre-install supply-chain security auditor for npm & PyPI packages: Google OSV CVEs & MAL-* malware advisories, typosquatting/slopsquatting detection, npm install-hook analysis & license checks for coding AI agents.",
    url: baseUrl,
    version: env.APP_VERSION || "0.1.0",
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["application/json"],
    defaultOutputModes: ["application/json"],
    endpoints: {
      mcp: `${baseUrl}/mcp`,
      x402: `${baseUrl}/.well-known/x402.json`,
      claimApiKey: `${baseUrl}/v1/keys/claim`,
      keyBalance: `${baseUrl}/v1/keys/balance`,
      health: `${baseUrl}/health`,
    },
    skills: [
      {
        id: "pkg-audit",
        name: "Single npm/PyPI Package Deep Supply-Chain Audit",
        description: "Checks Google OSV CVEs & malware (MAL-*), live registry metadata, install hooks, typosquatting & license ($0.002 USDC).",
        tags: ["security", "npm", "pypi", "osv", "cve", "supply-chain", "x402"],
      },
      {
        id: "pkg-batch",
        name: "Batch Dependencies Audit (up to 25 packages)",
        description: "Audits a full package.json / requirements.txt slice in one call via OSV querybatch + typosquatting engine ($0.003 USDC).",
        tags: ["dependencies", "sbom", "cve", "coding-agents", "x402"],
      },
      {
        id: "pkg-typosquat",
        name: "Deterministic Typosquatting & Slopsquatting Detector",
        description: "Instant check for edit-distance spoofing, combosquatting, separator tricks & homoglyphs ($0.001 USDC).",
        tags: ["typosquatting", "slopsquatting", "malware", "x402"],
      },
    ],
  };
}

export function buildX402DiscoveryJson(baseUrl: string, specs: X402RouteSpec[], env: Env) {
  return {
    x402Version: 2,
    service: "PkgShield",
    description: "Pre-install supply-chain CVE, malware (OSV), typosquatting & license auditor for npm/PyPI",
    network: env.X402_NETWORK || "eip155:8453",
    asset: env.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    payTo: env.PAY_TO_ADDRESS || "",
    facilitator: env.X402_FACILITATOR_URL || "https://facilitator.payai.network",
    mcpEndpoint: `${baseUrl}/mcp`,
    resources: specs.map((s) => ({
      url: `${baseUrl}${s.path}`,
      method: s.method,
      priceUsd: `$${(s.priceMicroUsdc / 1_000_000).toFixed(4)}`,
      priceMicroUsdc: String(s.priceMicroUsdc),
      description: s.description,
      inputSchema: s.inputSchema,
      outputExample: s.outputExample,
    })),
  };
}

export function buildLlmsTxt(baseUrl: string, env: Env = {}): string {
  return `# PkgShield — Pre-Install Supply-Chain Security API for Coding Agents (npm & PyPI)

> Audit npm and PyPI packages BEFORE running npm install / pip install: Google OSV CVEs & MAL-* malware advisories, typosquatting/slopsquatting detection, install-script hooks, package age, and license checks. Pay-per-call via x402 v1/v2 (Base USDC) or self-serve prepaid Base USDC API keys.

## Discovery
- x402 Manifest: ${baseUrl}/.well-known/x402.json
- A2A Agent Card: ${baseUrl}/.well-known/agent.json
- Remote MCP (Streamable HTTP): ${baseUrl}/mcp
- Health & Metrics: ${baseUrl}/health

## Paid Endpoints (x402 v1/v2 or X-API-Key / Base USDC)
- POST ${baseUrl}/v1/pkg/audit — $0.002 USDC — Deep supply-chain audit of 1 npm or PyPI package (OSV CVEs/MAL-* + registry metadata + install hooks + typosquatting + license).
- POST ${baseUrl}/v1/pkg/batch — $0.003 USDC — Batch audit up to 25 dependencies via Google OSV querybatch + typosquatting engine.
- POST ${baseUrl}/v1/pkg/typosquat — $0.001 USDC — Ultra-fast deterministic typosquatting, combosquatting & homoglyph check.

## Self-Serve Base USDC Prepaid API Keys (No x402 Wallet Required)
- Send >= $0.10 USDC on Base Mainnet to ${env.PAY_TO_ADDRESS || "PAY_TO_ADDRESS"}
- POST ${baseUrl}/v1/keys/claim with {"txHash":"0x..."} (or MCP tool claim_usdc_api_key) to receive an instant ps_live_... key
- Pass X-API-Key: ps_live_... (or Authorization: Bearer ps_live_...) on any paid REST or MCP request
- GET ${baseUrl}/v1/keys/balance to check remaining micro-USDC balance

## Free Demo
- POST ${baseUrl}/demo/audit — Free preview auditing 1 package (e.g. {"ecosystem":"pypi","name":"reqeusts"}).
`;
}

export function renderLandingHtml(baseUrl: string, env: Env): string {
  const payTo = env.PAY_TO_ADDRESS || "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>PkgShield — npm & PyPI Supply-Chain Security API for Coding Agents</title>
  <style>
    :root { --bg:#090d14; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; --green:#34d399; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.55; }
    .wrap { max-width:940px; margin:0 auto; padding:42px 20px 64px; }
    h1 { font-size:2.1rem; margin:0 0 10px; letter-spacing:-0.02em; }
    .sub { color:var(--muted); max-width:740px; margin:0 0 26px; font-size:1.03rem; }
    .badges { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:28px; }
    .badge { font-size:12px; padding:4px 10px; border-radius:999px; background:#0f172a; border:1px solid var(--border); color:var(--accent); }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:14px; margin-bottom:28px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; }
    .card h3 { margin:0 0 6px; font-size:1rem; }
    .price { color:var(--green); font-weight:600; font-size:0.9rem; margin-bottom:8px; }
    .muted { color:var(--muted); font-size:0.9rem; }
    .demo { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:24px; }
    .row { display:flex; gap:10px; flex-wrap:wrap; margin-top:10px; }
    input, select { background:#0b1220; border:1px solid var(--border); color:var(--text); padding:10px 12px; border-radius:8px; font-size:0.95rem; }
    button { background:var(--accent); color:#041018; border:0; padding:10px 16px; border-radius:8px; font-weight:600; cursor:pointer; }
    pre { background:#060a10; border:1px solid var(--border); border-radius:8px; padding:14px; overflow:auto; max-height:360px; font-size:12.5px; color:#cbd5e1; }
    a { color:var(--accent); text-decoration:none; }
    code { color:#93c5fd; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>PkgShield</h1>
    <p class="sub">Pre-install <strong>supply-chain security auditor</strong> for coding AI agents (Cursor, Claude Code, Codex, Devin). Catches <strong>Google OSV CVEs &amp; MAL-* malware</strong>, <strong>typosquatting / slopsquatting</strong>, dangerous <code>postinstall</code> hooks, and missing licenses on <strong>npm &amp; PyPI</strong> before running install.</p>

    <div style="margin: 20px 0; padding: 18px 20px; border: 1px solid #334155; border-radius: 12px; background: rgba(15, 23, 42, 0.85); color: #e2e8f0;">
      <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:14px;">
        <div style="max-width:560px;">
          <div style="font-size:16px; font-weight:700; color:#f8fafc; margin-bottom:4px;">Buy Prepaid API Credits by Card ($5 / $10 / $20)</div>
          <div style="font-size:13px; color:#94a3b8; line-height:1.45;">No crypto wallet needed. Pay with Visa, Mastercard, or Apple Pay via Polar.sh and get an instant <code style="color:#7dd3fc;">X-API-Key: DF_LIVE_-...</code> key valid across all 8 DigitalFuture API &amp; Remote MCP services (1,000–20,000 calls, never expires).</div>
        </div>
        <a href="https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6" target="_blank" rel="noopener" style="display:inline-block; padding:10px 18px; border-radius:8px; background:#38bdf8; color:#0f172a; font-weight:700; font-size:14px; text-decoration:none; white-space:nowrap;">Buy Credits by Card →</a>
      </div>
    </div>
    <div class="badges">
      <span class="badge">x402 v1/v2 • Base USDC</span>
      <span class="badge">Self-Serve USDC API Keys</span>
      <span class="badge">Remote MCP: /mcp</span>
      <span class="badge">Live Google OSV + npm + PyPI</span>
    </div>

    <div class="grid">
      <div class="card">
        <h3>POST /v1/pkg/audit</h3>
        <div class="price">$0.002 USDC / call</div>
        <div class="muted">Deep single-package audit: Google OSV CVEs &amp; MAL-* malware, typosquatting, npm lifecycle scripts, package age &amp; license.</div>
      </div>
      <div class="card">
        <h3>POST /v1/pkg/batch</h3>
        <div class="price">$0.003 USDC / call</div>
        <div class="muted">Batch audit up to 25 npm/PyPI dependencies at once via OSV querybatch + typosquatting engine.</div>
      </div>
      <div class="card">
        <h3>POST /v1/pkg/typosquat</h3>
        <div class="price">$0.001 USDC / call</div>
        <div class="muted">Ultra-fast deterministic edit-distance, combosquatting, separator &amp; homoglyph spoofing detector.</div>
      </div>
    </div>

    <div class="demo">
      <h3 style="margin:0 0 6px;">Free Live Demo — Audit Any npm or PyPI Package</h3>
      <div class="muted">Try <code>reqeusts</code> (PyPI typosquat) or <code>lodash</code> (npm). Calls <code>POST /demo/audit</code> live against Google OSV + registry.</div>
      <div class="row">
        <select id="eco"><option value="pypi">PyPI</option><option value="npm">npm</option></select>
        <input id="pkg" value="reqeusts" placeholder="Package name" />
        <button id="btn">Audit Package</button>
      </div>
      <pre id="out">Click "Audit Package" to run a live supply-chain check...</pre>
    </div>

    <div class="card" style="margin-bottom:20px;">
      <h3>No x402 Wallet? Self-Serve Base USDC API Keys (Cursor / Claude Code / REST)</h3>
      <pre># 1. Send &gt;= $0.10 USDC on Base Mainnet to: ${payTo}
# 2. Claim instant API key (on-chain verified in ~2s, zero KYC):
curl -X POST ${baseUrl}/v1/keys/claim -H "Content-Type: application/json" -d '{"txHash":"0xYOUR_BASE_TX_HASH"}'
# 3. Pass X-API-Key: ps_live_... on any /v1/* or /mcp call ($0.001-$0.003 deducted per call)</pre>
    </div>

    <div class="card">
      <h3>Machine Discovery &amp; Links</h3>
      <p class="muted" style="margin:6px 0;">
        <a href="${baseUrl}/.well-known/x402.json">/.well-known/x402.json</a> •
        <a href="${baseUrl}/.well-known/agent.json">/.well-known/agent.json</a> •
        <a href="${baseUrl}/llms.txt">/llms.txt</a> •
        <a href="${baseUrl}/health">/health</a> •
        <a href="https://github.com/digitalfuture/pkgshield-x402">GitHub</a> •
        <a href="https://glama.ai/mcp/connectors/io.github.digitalfuture/pkgshield-x402">Glama MCP Connector</a> •
        <a href="https://serverdex.io/server/io-github-digitalfuture-pkgshield-x402?utm_source=badge">Serverdex</a>
      </p>
      <p style="margin:10px 0 0;"><a href="https://glama.ai/mcp/connectors/io.github.digitalfuture/pkgshield-x402"><img src="https://glama.ai/mcp/connectors/io.github.digitalfuture/pkgshield-x402/badges/score.svg" alt="PkgShield MCP connector on Glama" loading="lazy" /></a></p>
      <p class="muted" style="margin:6px 0 0;">Settlement address (Base Mainnet USDC): <code>${payTo}</code></p>
    </div>
  </div>
  <script>
    const btn = document.getElementById('btn');
    const out = document.getElementById('out');
    btn.addEventListener('click', async () => {
      const ecosystem = document.getElementById('eco').value;
      const name = document.getElementById('pkg').value.trim();
      out.textContent = 'Auditing ' + ecosystem + ':' + name + '...';
      try {
        const r = await fetch('/demo/audit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ecosystem, name })
        });
        out.textContent = JSON.stringify(await r.json(), null, 2);
      } catch (e) {
        out.textContent = 'Error: ' + e.message;
      }
    });
  </script>
</body>
</html>`;
}
