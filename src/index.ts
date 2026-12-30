import { auditDependenciesBatch, auditSinglePackage } from "./auditors/osv-registry.js";
import { checkTyposquatting } from "./auditors/typosquat.js";
import { claimUsdcApiKey, extractApiKey, lookupApiKeyBalance } from "./keys/usdc-keys.js";
import { D1PolarBillingStore, isPolarApiKey, resolvePolarApiKey } from "./keys/polar-keys.js";
import { handleMcpRequest } from "./mcp/handler.js";
import { getStore } from "./storage/d1.js";
import type { BatchAuditItem, Ecosystem, Env } from "./types.js";
import {
  buildAgentCard,
  buildLlmsTxt,
  buildX402DiscoveryJson,
  renderLandingHtml,
} from "./web/landing.js";
import {
  enforceX402Payment,
  sanitizeVerifyReason,
  type X402RouteSpec,
} from "./x402/middleware.js";

export const PAID_ROUTES: Record<string, X402RouteSpec> = {
  "/v1/pkg/audit": {
    path: "/v1/pkg/audit",
    method: "POST",
    priceMicroUsdc: 2000,
    description:
      "Deep supply-chain audit of 1 npm or PyPI package: live Google OSV CVEs & MAL-* malware, typosquatting, npm install hooks, age & license.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        ecosystem: { type: "string", enum: ["npm", "pypi"], default: "npm" },
        name: { type: "string", example: "axios" },
        version: { type: "string", example: "1.7.7" },
      },
    },
    outputExample: {
      ecosystem: "npm",
      packageName: "axios",
      verdict: "safe",
      riskScore: 0,
      vulnerabilities: [],
      typosquatMatches: [],
    },
  },
  "/v1/pkg/batch": {
    path: "/v1/pkg/batch",
    method: "POST",
    priceMicroUsdc: 3000,
    description:
      "Batch supply-chain CVE, malware (Google OSV querybatch) & typosquatting audit for up to 25 npm/PyPI dependencies.",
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
    outputExample: {
      totalChecked: 2,
      overallVerdict: "safe",
      safeCount: 2,
      maliciousCount: 0,
    },
  },
  "/v1/pkg/typosquat": {
    path: "/v1/pkg/typosquat",
    method: "POST",
    priceMicroUsdc: 1000,
    description:
      "Ultra-fast deterministic typosquatting, combosquatting & homoglyph spoofing check against top npm/PyPI packages.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        ecosystem: { type: "string", enum: ["npm", "pypi"], default: "npm" },
        name: { type: "string", example: "reqeusts" },
      },
    },
    outputExample: {
      ecosystem: "pypi",
      packageName: "reqeusts",
      verdict: "high_risk",
      riskScore: 80,
      matches: [{ target: "requests", distance: 1, reason: "edit_distance_1" }],
    },
  },
};

function corsHeaders(): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, Authorization, X-API-Key",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PkgShield-Balance-MicroUsdc",
  };
}

function jsonRes(data: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(), ...extra },
  });
}

function withCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(corsHeaders())) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

export async function handleRequest(
  request: Request,
  env: Env,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }

  const url = new URL(request.url);
  const baseUrl = `${url.protocol}//${url.host}`;
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const store = getStore(env.DB);

  if (request.method === "GET" && path === "/") {
    return new Response(renderLandingHtml(baseUrl, env), {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8", ...corsHeaders() },
    });
  }

  if (request.method === "GET" && path === "/.well-known/agent.json") {
    return jsonRes(buildAgentCard(baseUrl, env));
  }

  if (request.method === "GET" && path === "/favicon.ico") {
    const bytes = Uint8Array.from(atob("AAABAAEAEBAAAAEAIACKAAAAFgAAAIlQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAAFFJREFUeNpjUNZ1+k8JZgAR3PziZGHaG2Cx9wcYk2UATDM+Q3AagK4ZlyFYDcCmAZchGAagK3z04gMY4zKE+gZQ7AWqBCJVopEqCYm+eYESDAA40KQwEmzfKgAAAABJRU5ErkJggg=="), (c) => c.charCodeAt(0));
    return withCors(new Response(bytes, { status: 200, headers: { "Content-Type": "image/x-icon", "Cache-Control": "public, max-age=86400" } }));
  }

  if (request.method === "GET" && path === "/.well-known/x402.json") {
    return jsonRes(buildX402DiscoveryJson(baseUrl, Object.values(PAID_ROUTES), env));
  }

  if (request.method === "GET" && path === "/.well-known/paidbybots-claim.txt") {
    return withCors(
      new Response("paidbybots-claim: 8da65c863e6ae7d846c59501ca81c0fe1ea7809b429cfa60891bb754e6b8fb5f\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/.well-known/x402") {
    return jsonRes({
      version: 1,
      resources: Object.values(PAID_ROUTES).map((r) => `${baseUrl}${r.path}`),
    });
  }

  if (request.method === "GET" && path === "/openapi.json") {
    const paths: Record<string, Record<string, unknown>> = {};
    for (const r of Object.values(PAID_ROUTES)) {
      paths[r.path] = {
        [r.method.toLowerCase()]: {
          operationId: r.path.replace(/^\/+|\/+$/g, "").replace(/[^a-zA-Z0-9]+/g, "_"),
          summary: r.description.slice(0, 100),
          description: r.description,
          requestBody: {
            required: true,
            content: { "application/json": { schema: r.inputSchema } },
          },
          responses: {
            "200": {
              description: "Successful execution",
              content: { "application/json": { schema: { type: "object" }, example: r.outputExample } },
            },
            "402": { description: "Payment Required (x402 v2 Base Mainnet USDC)" },
          },
          "x-payment-info": {
            protocols: [{ x402: {} }],
            price: { mode: "fixed", currency: "USD", amount: (r.priceMicroUsdc / 1_000_000).toFixed(3) },
          },
        },
      };
    }
    return jsonRes({
      openapi: "3.1.0",
      info: {
        title: env.APP_NAME || "PkgShield",
        version: env.APP_VERSION || "0.1.0",
        description: "npm/PyPI supply-chain CVE, Google OSV malware, typosquatting & license auditor.",
        contact: { name: "DigitalFuture", email: "contact@pulauberapi.workers.dev", url: "https://github.com/digitalfuture" },
      },
      servers: [{ url: baseUrl }],
      paths,
    });
  }

  if (request.method === "GET" && path === "/llms.txt") {
    return new Response(buildLlmsTxt(baseUrl, env), {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", ...corsHeaders() },
    });
  }

  if (request.method === "GET" && path === "/health") {
    const metrics = await store.getMetricsSummary();
    return jsonRes({
      ok: true,
      service: env.APP_NAME || "PkgShield",
      version: env.APP_VERSION || "0.1.0",
      x402Enabled: env.X402_ENABLED !== "false",
      network: env.X402_NETWORK || "eip155:8453",
      metrics,
      timestamp: new Date().toISOString(),
    });
  }

  if (request.method === "POST" && path === "/v1/keys/claim") {
    let body: { txHash?: string; apiKey?: string };
    try {
      body = (await request.json()) as { txHash?: string; apiKey?: string };
    } catch {
      return jsonRes({ error: "Invalid JSON body" }, 400);
    }
    const claim = await claimUsdcApiKey(body, env, store, fetchFn);
    await store.recordMetric("/v1/keys/claim", claim.ok ? "free" : "error");
    return jsonRes(claim, claim.status);
  }

  if (request.method === "GET" && path === "/v1/keys/balance") {
    const apiKey = extractApiKey(request);
    if (!apiKey) {
      return jsonRes({ error: "Provide X-API-Key: ps_live_... or DF_LIVE_-... or Authorization: Bearer ps_live_..." }, 401);
    }
    let rec = null;
    if (isPolarApiKey(apiKey)) {
      const billingStore = env.BILLING_DB ? new D1PolarBillingStore(env.BILLING_DB) : store;
      const resolved = await resolvePolarApiKey(apiKey, billingStore, fetchFn);
      if (!resolved.ok || !resolved.record) {
        return jsonRes({ error: "API key not found or inactive.", reason: resolved.reason || "api_key_invalid" }, 404);
      }
      rec = resolved.record;
    } else {
      rec = await lookupApiKeyBalance(apiKey, store);
    }
    if (!rec) return jsonRes({ error: "API key not found" }, 404);
    await store.recordMetric("/v1/keys/balance", "free");
    return jsonRes({
      keyPrefix: rec.keyPrefix,
      balanceMicroUsdc: rec.balanceMicroUsdc,
      balanceUsd: Number((rec.balanceMicroUsdc / 1e6).toFixed(6)),
      totalDepositedMicroUsdc: rec.totalDepositedMicroUsdc,
      totalDepositedUsd: Number((rec.totalDepositedMicroUsdc / 1e6).toFixed(6)),
      totalSpentMicroUsdc: rec.totalSpentMicroUsdc,
      totalSpentUsd: Number((rec.totalSpentMicroUsdc / 1e6).toFixed(6)),
      callsCount: rec.callsCount,
      createdAt: rec.createdAt,
      lastUsedAt: rec.lastUsedAt,
    });
  }

  if (request.method === "POST" && path === "/mcp") {
    return withCors(await handleMcpRequest(request, env, store, PAID_ROUTES, fetchFn));
  }

  if (request.method === "POST" && path === "/demo/audit") {
    let body: { ecosystem?: string; name?: string; version?: string };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonRes({ error: "Invalid JSON body" }, 400);
    }
    try {
      const full = await auditSinglePackage(
        {
          ecosystem: body.ecosystem || "pypi",
          name: body.name || "reqeusts",
          version: body.version,
        },
        fetchFn
      );
      await store.recordMetric("/demo/audit", "free");
      return jsonRes({
        demo: true,
        note: "Free preview limited to top 3 advisories. Use POST /v1/pkg/audit ($0.002 USDC) or /v1/pkg/batch ($0.003 USDC for up to 25 packages).",
        ...full,
        vulnerabilities: full.vulnerabilities.slice(0, 3),
        findings: full.findings.slice(0, 5),
      });
    } catch (err) {
      await store.recordMetric("/demo/audit", "error");
      return jsonRes({ error: err instanceof Error ? err.message : "Audit failed" }, 400);
    }
  }

  const paidSpec = PAID_ROUTES[path];
  if (paidSpec && request.method === paidSpec.method) {
    const pay = await enforceX402Payment(request, paidSpec, env, fetchFn, { store });
    if (!pay.allowed && pay.response402) {
      if (pay.verifyRejected) {
        const reason = sanitizeVerifyReason(pay.verifyReason);
        await store.recordMetric(`${path}:verify_rejected:${reason}`, "error");
      } else {
        await store.recordMetric(path, "challenge_402");
      }
      return withCors(pay.response402);
    }

    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return jsonRes({ error: "Invalid JSON body (not charged)" }, 400);
    }

    try {
      let result: unknown;
      if (path === "/v1/pkg/audit") {
        result = await auditSinglePackage(
          {
            ecosystem: typeof body.ecosystem === "string" ? body.ecosystem : "npm",
            name: typeof body.name === "string" ? body.name : "",
            version: typeof body.version === "string" ? body.version : undefined,
          },
          fetchFn
        );
      } else if (path === "/v1/pkg/batch") {
        result = await auditDependenciesBatch((body.packages || []) as BatchAuditItem[], fetchFn);
      } else {
        const ecoRaw = String(body.ecosystem || "npm").toLowerCase().trim();
        if (ecoRaw !== "npm" && ecoRaw !== "pypi") throw new Error("ecosystem must be 'npm' or 'pypi'");
        result = checkTyposquatting(ecoRaw as Ecosystem, String(body.name || ""));
      }

      const extra: Record<string, string> = {};
      if (pay.paid && pay.settle) {
        const settled = await pay.settle();
        if (settled.paymentResponseHeader) extra["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
        if (settled.remainingBalanceMicroUsdc !== undefined) {
          extra["X-PkgShield-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
        }
        const metricRoute = pay.paymentMethod === "api_key" ? `${path}:key` : path;
        await store.recordMetric(metricRoute, "paid", settled.ok ? paidSpec.priceMicroUsdc : 0);
      } else {
        await store.recordMetric(path, "free");
      }

      return jsonRes(result, 200, extra);
    } catch (err) {
      await store.recordMetric(path, "error");
      return jsonRes({ error: err instanceof Error ? err.message : "Audit error (not charged)" }, 400);
    }
  }

  return jsonRes({ error: "Not found", discovery: `${baseUrl}/.well-known/x402.json` }, 404);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
};
