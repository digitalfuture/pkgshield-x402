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

export const MCP_TOOLS = [
  {
    name: "pkgshield_info",
    title: "PkgShield Info & Pricing",
    description:
      "Free discovery tool returning PkgShield supply-chain security capabilities, Base USDC x402 / prepaid API key pricing, and supported npm/PyPI checks.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { title: "PkgShield Info & Pricing", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "claim_usdc_api_key",
    title: "Claim Prepaid Base USDC API Key",
    description:
      "Free tool to claim or top up a self-serve prepaid API key from a Base Mainnet USDC transfer (>= $0.10 USDC). Lets Cursor/Claude Code/Codex call paid package audit tools without an x402 wallet.",
    inputSchema: {
      type: "object",
      required: ["txHash"],
      properties: {
        txHash: { type: "string", description: "Base Mainnet USDC transfer txHash (0x...)" },
        apiKey: { type: "string", description: "Optional existing ps_live_... API key to top up" },
      },
    },
    annotations: { title: "Claim Prepaid Base USDC API Key", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "audit_package",
    title: "Audit npm/PyPI Package Security",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Deep supply-chain audit of an npm or PyPI package before installing: live Google OSV CVEs & MAL-* malware check, typosquatting, npm install hooks, age, and license.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        ecosystem: { type: "string", enum: ["npm", "pypi"], description: "Package registry (default: npm)" },
        name: { type: "string", description: "Package name (e.g. 'axios', 'requests', 'reqeusts')" },
        version: { type: "string", description: "Optional specific version to audit (e.g. '1.7.0')" },
      },
    },
    annotations: { title: "Audit npm/PyPI Package Security", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "audit_dependencies_batch",
    title: "Batch Audit Dependencies (Up to 25)",
    description:
      "Paid ($0.003 USDC via x402 or X-API-Key). Batch supply-chain CVE, malware (OSV) & typosquatting audit for up to 25 npm/PyPI dependencies at once.",
    inputSchema: {
      type: "object",
      required: ["packages"],
      properties: {
        packages: {
          type: "array",
          maxItems: 25,
          items: {
            type: "object",
            required: ["name"],
            properties: {
              ecosystem: { type: "string", enum: ["npm", "pypi"] },
              name: { type: "string" },
              version: { type: "string" },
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
      "Paid ($0.001 USDC via x402 or X-API-Key). Ultra-fast deterministic typosquatting, combosquatting & homoglyph spoofing check against top npm/PyPI targets before installing.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        ecosystem: { type: "string", enum: ["npm", "pypi"] },
        name: { type: "string", description: "Package name to verify" },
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
      serverInfo: { name: env.APP_NAME || "PkgShield", version: env.APP_VERSION || "0.1.0" },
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
    const toolName = String(params.name || "");
    const args = (params.arguments || {}) as Record<string, unknown>;

    if (toolName === "pkgshield_info") {
      await store.recordMetric("/mcp#pkgshield_info", "free");
      const info = {
        service: "PkgShield",
        version: env.APP_VERSION || "0.1.0",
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
                  "creatorStorefront": "https://www.agensi.io/creators/digitalfuture"
                },
                paymentMethods: [
                  "x402 v2 / v1 (Base USDC eip155:8453 & Solana USDC solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) via PAYMENT-SIGNATURE / X-PAYMENT or MCP params._meta['x402/payment']",
                  "Prepaid Base USDC API Key (X-API-Key: ps_live_... via claim_usdc_api_key)",
                  `Card / Apple Pay Prepaid Key (X-API-Key: DF_LIVE_-... via ${POLAR_CHECKOUT_URL} — works across all 8 DigitalFuture services)`,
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
