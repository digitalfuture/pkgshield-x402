import { Actor } from "apify";
import { auditSinglePackage, auditDependenciesBatch, checkTyposquatting } from "./engine.mjs";

await Actor.init();

try {
  const input = (await Actor.getInput()) || {};
  const action = String(input.action || "audit");
  const ecosystem = input.ecosystem === "pypi" ? "pypi" : "npm";

  let result;
  if (action === "audit") {
    const name = String(input.name || "").trim();
    if (!name) throw new Error("For action='audit', provide 'name' (e.g. 'lodash').");
    result = await auditSinglePackage({
      ecosystem,
      name,
      version: typeof input.version === "string" && input.version.trim() ? input.version.trim() : undefined,
    });
  } else if (action === "typosquat") {
    const name = String(input.name || "").trim();
    if (!name) throw new Error("For action='typosquat', provide 'name' (e.g. 'lodahs').");
    result = checkTyposquatting(ecosystem, name);
  } else if (action === "batch") {
    const packages = Array.isArray(input.packages) ? input.packages : [];
    if (packages.length === 0) {
      throw new Error("For action='batch', provide a non-empty 'packages' array.");
    }
    result = await auditDependenciesBatch({ ecosystem, packages });
  } else {
    throw new Error(`Unsupported action '${action}'. Use: audit, typosquat, batch.`);
  }

  try {
    await Actor.charge({ eventName: "package-audit", count: 1 });
  } catch {
    // Non-fatal during free/unmonetized test runs
  }

  const output = {
    action,
    ecosystem,
    ...result,
    liveApi: {
      note: "Need sub-50ms edge latency or direct Remote MCP? Use the live PkgShield API (Polar.sh card keys DF_LIVE_ or Base/Solana USDC x402).",
      baseUrl: "https://pkgshield.pulauberapi.workers.dev",
      mcpEndpoint: "https://pkgshield.pulauberapi.workers.dev/mcp",
      cardCheckout: "https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6",
      paymentOptions: [
        "Card / Apple Pay ($5/$10/$20 prepaid X-API-Key: DF_LIVE_-... across all 8 DigitalFuture APIs)",
        "x402 v1/v2 pay-per-call ($0.001-$0.003 USDC on Base or Solana Mainnet)",
      ],
      ecosystem: {
        agentGuard: "https://agentguard.pulauberapi.workers.dev",
        filingFeed: "https://filingfeed.pulauberapi.workers.dev",
        scrubFix: "https://scrubfix.pulauberapi.workers.dev",
        finMath: "https://finmath.pulauberapi.workers.dev",
        agentLint: "https://agentlint.pulauberapi.workers.dev",
      },
    },
  };

  await Actor.pushData(output);
  await Actor.setValue("OUTPUT", output);
  console.log(`PkgShield completed action=${action} ecosystem=${ecosystem}`);
} finally {
  await Actor.exit();
}
