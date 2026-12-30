import { auditDependenciesBatch, auditSinglePackage } from "../auditors/osv-registry.js";
import { checkTyposquatting } from "../auditors/typosquat.js";
import { claimUsdcApiKey } from "../keys/usdc-keys.js";
import { POLAR_CHECKOUT_URL } from "../keys/polar-keys.js";
import type { ShieldStore } from "../storage/d1.js";
import type { BatchAuditItem, Ecosystem, Env } from "../types.js";
import {
  enforceX402Payment,
  sanitizeVerifyReason,
  type X402RouteSpec,
} from "../x402/middleware.js";

const PROTOCOL_VERSION = "2025-03-26";

const TOOL_ALIASES: Record<string, string> = {
  pkgshield_info: "get_pkgshield_info",
};

export const MCP_TOOLS = [
  {
    name: "get_pkgshield_info",
    title: "Get PkgShield Info & Pricing",
    description:
      "Free discovery tool returning PkgShield supply-chain security capabilities, live pricing in Base & Solana USDC (x402 or prepaid API keys), Polar.sh card credits, and storefront links. Returns JSON with service, version, payment, and pricing; never fails on valid JSON-RPC calls.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { title: "Get PkgShield Info & Pricing", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "claim_usdc_api_key",
    title: "Claim Prepaid Base USDC API Key",
    description:
      "Free tool to claim or top up a self-serve prepaid API key from a Base Mainnet USDC transfer (>= $0.10 USDC) so Cursor/Claude Code/Codex can call paid package audit tools without an x402 wallet. Returns JSON with ok, apiKey (ps_live_...), and balanceMicroUsdc; returns isError=true if txHash is invalid, already claimed, or below $0.10 USDC.",
    inputSchema: {
      type: "object",
      required: ["txHash"],
      properties: {
        txHash: {
          type: "string",
          description: "Base Mainnet 0x transaction hash (66-char hex) of a confirmed USDC transfer (>= $0.10) to PkgShield PAY_TO_ADDRESS.",
        },
        apiKey: {
          type: "string",
          description: "Optional existing ps_live_... API key to top up instead of issuing a new key.",
        },
      },
    },
    annotations: { title: "Claim Prepaid Base USDC API Key", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "audit_package",
    title: "Audit npm/PyPI Package Security",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Deep supply-chain audit of an npm or PyPI package before installing: live Google OSV CVEs & MAL-* malware check, typosquatting, npm install hooks, age, and license. Returns JSON with verdict, riskScore (0-100), vulnerabilities, installScripts, typosquatMatches, and license; returns HTTP 402 if unpaid or isError=true on invalid input.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        ecosystem: {
          type: "string",
          enum: ["npm", "pypi"],
          description: "Package registry ecosystem to audit: 'npm' or 'pypi' (default 'npm').",
        },
        name: {
          type: "string",
          description: "Exact package name to audit (e.g. 'axios', 'requests', 'reqeusts').",
        },
        version: {
          type: "string",
          description: "Optional specific version string to check in OSV (e.g. '1.7.0').",
        },
      },
    },
    annotations: { title: "Audit npm/PyPI Package Security", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "audit_dependencies_batch",
    title: "Batch Audit Dependencies (Up to 25)",
    description:
      "Paid ($0.003 USDC via x402 or X-API-Key). Batch supply-chain CVE, malware (OSV), and typosquatting audit for up to 25 npm/PyPI dependencies at once. Returns JSON with totalChecked, overallVerdict, highRiskCount, and results[]; returns HTTP 402 if unpaid or isError=true if packages is empty/invalid.",
    inputSchema: {
      type: "object",
      required: ["packages"],
      properties: {
        packages: {
          type: "array",
          maxItems: 25,
          description: "Array of up to 25 npm/PyPI package descriptors to audit in a single batch call.",
          items: {
            type: "object",
            required: ["name"],
            properties: {
              ecosystem: {
                type: "string",
                enum: ["npm", "pypi"],
                description: "Package registry: 'npm' or 'pypi' (default 'npm').",
              },
              name: {
                type: "string",
                description: "Package name string (e.g. 'lodash', 'requests').",
              },
              version: {
                type: "string",
                description: "Optional package version string (e.g. '4.17.21').",
              },
            },
          },
        },
      },
    },
    annotations: { title: "Batch Audit Dependencies (Up to 25)", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "check_typosquatting",
    title: "Check Package Typosquatting",
    description:
      "Paid ($0.001 USDC via x402 or X-API-Key). Fast deterministic typosquatting, combosquatting & homoglyph spoofing check against top npm/PyPI targets before installing. Returns JSON with verdict, riskScore, and typosquatMatches[]; returns HTTP 402 if unpaid or isError=true on unsupported ecosystem.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        ecosystem: {
          type: "string",
          enum: ["npm", "pypi"],
          description: "Package registry ecosystem to check against: 'npm' or 'pypi' (default 'npm').",
        },
        name: {
          type: "string",
          description: "Package name to verify for typosquatting (e.g. 'axois', 'reqeusts').",
        },
      },
    },
    annotations: { title: "Check Package Typosquatting", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

function jsonRpcResult(id: unknown, result: unknown, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), {
    status: 200,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

function jsonRpcError(id: unknown, code: number, message: string, status = 200): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

export async function handleMcpRequest(
  request: Request,
  env: Env,
  store: ShieldStore,
  specs: Record<string, X402RouteSpec>,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  let body: { jsonrpc?: string; id?: unknown; method?: string; params?: Record<string, unknown> };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return jsonRpcError(null, -32700, "Parse error: invalid JSON", 400);
  }

  const id = body.id ?? null;
  const method = body.method || "";

  if (method === "initialize") {
    await store.recordMetric("/mcp#initialize", "free");
    return jsonRpcResult(id, {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: env.APP_NAME || "PkgShield", version: env.APP_VERSION || "0.1.1" },
    });
  }

  if (method === "notifications/initialized" || method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    await store.recordMetric("/mcp#tools/list", "free");
    return jsonRpcResult(id, { tools: MCP_TOOLS });
  }

  if (method === "tools/call") {
    const params = body.params || {};
    const rawToolName = String(params.name || "");
    const toolName = TOOL_ALIASES[rawToolName] ?? rawToolName;
    const args = (params.arguments || {}) as Record<string, unknown>;

    if (toolName === "get_pkgshield_info") {
      await store.recordMetric("/mcp#get_pkgshield_info", "free");
      const info = {
        service: "PkgShield",
        version: env.APP_VERSION || "0.1.1",
        brandPortal: "https://digitalfuture.cloud.run",
        description: "Pre-install supply-chain CVE, malware (OSV), typosquatting & license auditor for npm & PyPI",
        payment: {
          protocol: "x402 v1/v2 or prepaid Base USDC API key",
          network: env.X402_NETWORK || "eip155:8453",
          asset: "USDC (Base Mainnet)",
          payTo: env.PAY_TO_ADDRESS || "",
          cardPaymentUrl: POLAR_CHECKOUT_URL,
                storefronts: {
                  "agensiSkill": {
                    "name": "npm and PyPI Supply-Chain Security Guard",
                    "priceUsd": 5,
                    "url": "https://www.agensi.io/skills/npm-and-pypi-supply-chain-security-guard"
                  },
                  "agensiBundle": {
                    "name": "Complete AI Agent Security & SEC Data Bundle",
                    "priceUsd": 15,
                    "savingsPct": 29,
                    "url": "https://www.agensi.io/bundles/complete-ai-agent-security-sec-data-bundle"
                  },
                  "agensiCompleteSuite": {
                    "name": "Complete DigitalFuture AI Agent Suite (7 Pro Skills)",
                    "priceUsd": 24,
                    "savingsPct": 44,
                    "url": "https://www.agensi.io/bundles/complete-digitalfuture-ai-agent-suite-7-pro-skills"
                  },
                  "apifyActor": {
                    "name": "PkgShield npm/PyPI CVE, Malware & Typosquat Auditor",
                    "pricePerEventUsd": 0.01,
                    "url": "https://apify.com/digitalfuture/pkgshield-supply-chain"
                  },
                  "creatorStorefront": "https://www.agensi.io/creators/digitalfuture"
                },
                paymentMethods: [
                  "x402 v2 / v1 (Base USDC eip155:8453 & Solana USDC solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) via PAYMENT-SIGNATURE / X-PAYMENT or MCP params._meta['x402/payment']",
                  "Prepaid Base USDC API Key (X-API-Key: ps_live_... via claim_usdc_api_key)",
                  `Card / Apple Pay Prepaid Key (X-API-Key: DF_LIVE_-... via ${POLAR_CHECKOUT_URL} — works across all 9 DigitalFuture services)`,
                ],
                prepaidApiKeys: {
            minDepositUsd: 0.1,
            claimTool: "claim_usdc_api_key",
            claimEndpoint: "POST /v1/keys/claim",
            header: "X-API-Key: ps_live_...",
          },
        },
        pricing: {
          audit_package: "$0.002 USDC (POST /v1/pkg/audit)",
          audit_dependencies_batch: "$0.003 USDC (POST /v1/pkg/batch)",
          check_typosquatting: "$0.001 USDC (POST /v1/pkg/typosquat)",
        },
      };
      return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(info, null, 2) }] });
    }

    if (toolName === "claim_usdc_api_key") {
      const claim = await claimUsdcApiKey(
        {
          txHash: typeof args.txHash === "string" ? args.txHash : undefined,
          apiKey: typeof args.apiKey === "string" ? args.apiKey : undefined,
        },
        env,
        store,
        fetchFn
      );
      await store.recordMetric("/mcp#claim_usdc_api_key", claim.ok ? "free" : "error");
      return jsonRpcResult(id, {
        isError: !claim.ok,
        content: [{ type: "text", text: JSON.stringify(claim, null, 2) }],
      });
    }

    const specMap: Record<string, X402RouteSpec> = {
      audit_package: specs["/v1/pkg/audit"],
      audit_dependencies_batch: specs["/v1/pkg/batch"],
      check_typosquatting: specs["/v1/pkg/typosquat"],
    };
    const spec = specMap[toolName];
    if (!spec) return jsonRpcError(id, -32601, `Unknown tool: ${toolName}`);

    const rpcMeta =
      params._meta && typeof params._meta === "object"
        ? (params._meta as Record<string, unknown>)
        : undefined;
    const pay = await enforceX402Payment(request, spec, env, fetchFn, { store, rpcMeta });
    if (!pay.allowed && pay.response402) {
      if (pay.verifyRejected) {
        const reason = sanitizeVerifyReason(pay.verifyReason);
        await store.recordMetric(`/mcp#${toolName}:verify_rejected:${reason}`, "error");
      } else {
        await store.recordMetric(`/mcp#${toolName}`, "challenge_402");
      }
      return pay.response402;
    }

    try {
      let data: unknown;
      if (toolName === "audit_package") {
        data = await auditSinglePackage(
          {
            ecosystem: typeof args.ecosystem === "string" ? args.ecosystem : "npm",
            name: typeof args.name === "string" ? args.name : "",
            version: typeof args.version === "string" ? args.version : undefined,
          },
          fetchFn
        );
      } else if (toolName === "audit_dependencies_batch") {
        data = await auditDependenciesBatch((args.packages || []) as BatchAuditItem[], fetchFn);
      } else {
        const ecoRaw = String(args.ecosystem || "npm").toLowerCase().trim();
        if (ecoRaw !== "npm" && ecoRaw !== "pypi") throw new Error("ecosystem must be 'npm' or 'pypi'");
        data = checkTyposquatting(ecoRaw as Ecosystem, String(args.name || ""));
      }

      const extraHeaders: Record<string, string> = {};
      if (pay.paid && pay.settle) {
        const settled = await pay.settle();
        if (settled.paymentResponseHeader) extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
        if (settled.remainingBalanceMicroUsdc !== undefined) {
          extraHeaders["X-PkgShield-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
        }
        const metricRoute = pay.paymentMethod === "api_key" ? `/mcp#${toolName}:key` : `/mcp#${toolName}`;
        await store.recordMetric(metricRoute, "paid", settled.ok ? spec.priceMicroUsdc : 0);
      } else {
        await store.recordMetric(`/mcp#${toolName}`, "free");
      }

      return jsonRpcResult(
        id,
        { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] },
        extraHeaders
      );
    } catch (err) {
      await store.recordMetric(`/mcp#${toolName}`, "error");
      const msg = err instanceof Error ? err.message : "Tool execution failed";
      return jsonRpcResult(id, {
        isError: true,
        content: [{ type: "text", text: JSON.stringify({ error: msg }) }],
      });
    }
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
