import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const sharedEnvPath = path.resolve(rootDir, "..", "agentguard", ".env.local");

function loadEnvFile(filePath) {
  const env = {};
  if (!fs.existsSync(filePath)) return env;
  for (const line of fs.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const eq = t.indexOf("=");
    if (eq === -1) continue;
    env[t.slice(0, eq).trim()] = t.slice(eq + 1).trim();
  }
  return env;
}

const fileEnv = loadEnvFile(sharedEnvPath);
const token = process.env.APIFY_TOKEN || fileEnv.APIFY_TOKEN;
if (!token) throw new Error("Missing APIFY_TOKEN");
const API = "https://api.apify.com/v2";

function apifyRaw(urlPath, method = "GET", body) {
  const args = ["-sS", "-X", method, "-H", `Authorization: Bearer ${token}`, "-H", "Content-Type: application/json", "-w", "\n%{http_code}", `${API}${urlPath}`];
  let inputBuf;
  if (body !== undefined) {
    args.push("--data-binary", "@-");
    inputBuf = Buffer.from(JSON.stringify(body), "utf8");
  }
  const raw = execFileSync("curl.exe", args, { input: inputBuf, maxBuffer: 20 * 1024 * 1024 }).toString("utf8");
  const lastNl = raw.lastIndexOf("\n");
  const text = lastNl >= 0 ? raw.slice(0, lastNl) : raw;
  const status = lastNl >= 0 ? Number(raw.slice(lastNl + 1).trim()) : 0;
  const json = JSON.parse(text);
  if (status < 200 || status >= 300) throw new Error(`Apify API error (${status}) ${urlPath}: ${JSON.stringify(json)}`);
  return json;
}
const apifyJson = (urlPath, method = "GET", body) => {
  const j = apifyRaw(urlPath, method, body);
  return j.data !== undefined ? j.data : j;
};

async function main() {
  const me = apifyJson("/users/me");
  const actorDir = path.join(rootDir, "apify-actor");
  const engineCode = fs.readFileSync(path.join(actorDir, "engine.mjs"), "utf8");
  const mainCode = fs.readFileSync(path.join(actorDir, "main.mjs"), "utf8");
  const inputSchema = fs.readFileSync(path.join(actorDir, "input_schema.json"), "utf8");
  const actorName = "pkgshield-supply-chain";

  const outputSchema = JSON.stringify({
    actorOutputSchemaVersion: 1,
    title: "PkgShield Supply-Chain Security Output",
    properties: {
      report: { type: "string", title: "PkgShield JSON Report", template: "{{links.apiDefaultKeyValueStoreUrl}}/records/OUTPUT" },
      dataset: { type: "string", title: "Structured Output Dataset", template: "{{links.apiDefaultDatasetUrl}}/items" },
    },
  }, null, 2);

  const datasetSchema = JSON.stringify({
    actorSpecification: 1,
    fields: {
      type: "object",
      properties: {
        action: { title: "Action", description: "Audit mode executed.", type: "string", enum: ["audit", "typosquat", "batch"], example: "audit" },
        ecosystem: { title: "Ecosystem", description: "Package registry.", type: "string", enum: ["npm", "pypi"], example: "npm" },
        verdict: { title: "Security Verdict", description: "Supply-chain risk classification.", type: ["string", "null"], example: "safe" },
        riskScore: { title: "Risk Score", description: "0-100 risk score.", type: ["number", "null"], example: 0 },
        liveApi: { title: "Live Edge API", description: "Direct edge URL, Remote MCP, Polar card checkout & x402 USDC details.", type: "object", example: { baseUrl: "https://pkgshield.pulauberapi.workers.dev" } },
      },
    },
    views: {
      overview: {
        title: "PkgShield Overview",
        transformation: { fields: ["action", "ecosystem", "verdict", "riskScore"] },
        display: { component: "table", properties: { action: { label: "Action" }, ecosystem: { label: "Ecosystem" }, verdict: { label: "Verdict" }, riskScore: { label: "Risk Score" } } },
      },
    },
  }, null, 2);

  const actorJson = JSON.stringify({
    actorSpecification: 1,
    name: actorName,
    title: "PkgShield: npm/PyPI CVE, Malware & Typosquat Auditor",
    description: "Pre-install supply-chain security auditor for coding AI agents (Cursor, Claude Code, Codex, Devin). Checks npm and PyPI packages against Google OSV malware advisories (MAL-*), CVEs, typosquatting, and license compatibility.",
    version: "0.1",
    input: "./input_schema.json",
    output: "./output_schema.json",
    storages: { dataset: "./dataset_schema.json" },
    dockerfile: "./Dockerfile",
  }, null, 2);

  const actorReadme = `# PkgShield — npm/PyPI Supply-Chain CVE, Malware & Typosquat Auditor\n\nAudit npm and PyPI packages **before** installing: Google OSV malware (\`MAL-*\`), CVEs, typosquatting/combosquatting, and license checks.\n\n## Live Edge API & Remote MCP\n- **API:** https://pkgshield.pulauberapi.workers.dev\n- **MCP:** \`https://pkgshield.pulauberapi.workers.dev/mcp\`\n- **Card Credits (\$5/\$10/\$20, Polar.sh):** https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6\n- **Crypto:** Base & Solana Mainnet USDC via x402 v1/v2\n`;

  const sourceFiles = [
    { name: ".actor/actor.json", format: "TEXT", content: actorJson },
    { name: ".actor/input_schema.json", format: "TEXT", content: inputSchema },
    { name: ".actor/output_schema.json", format: "TEXT", content: outputSchema },
    { name: ".actor/dataset_schema.json", format: "TEXT", content: datasetSchema },
    { name: "input_schema.json", format: "TEXT", content: inputSchema },
    { name: "Dockerfile", format: "TEXT", content: ["FROM apify/actor-node:20", "COPY package.json ./", "RUN npm install --omit=dev --no-audit --no-fund", "COPY . ./", 'CMD ["node", "main.mjs"]'].join("\n") },
    { name: "package.json", format: "TEXT", content: JSON.stringify({ name: actorName, version: "0.1.0", type: "module", dependencies: { apify: "^3.2.0" }, scripts: { start: "node main.mjs" } }, null, 2) },
    { name: "README.md", format: "TEXT", content: actorReadme },
    { name: "engine.mjs", format: "TEXT", content: engineCode },
    { name: "main.mjs", format: "TEXT", content: mainCode },
  ];

  const existing = (apifyJson("/acts?my=true&limit=50").items || []).find((a) => a.name === actorName);
  const actorBody = {
    name: actorName,
    title: "PkgShield: npm/PyPI CVE, Malware & Typosquat Auditor",
    description: "Audit npm and PyPI packages for CVEs, Google OSV malware (MAL-*), typosquatting, and license risks before AI coding agents run npm/pip install.",
    isPublic: false,
    categories: ["AI", "DEVELOPER_TOOLS", "AUTOMATION"],
    seoTitle: "npm & PyPI Supply-Chain CVE, Malware & Typosquatting Auditor",
    seoDescription: "Check npm and PyPI packages against Google OSV malware advisories, CVEs, and typosquatting spoofing attacks before installing.",
    defaultRunOptions: { build: "latest", timeoutSecs: 60, memoryMbytes: 256 },
    versions: [{ versionNumber: "0.1", sourceType: "SOURCE_FILES", sourceFiles, buildTag: "latest" }],
  };

  const actor = existing ? apifyJson(`/acts/${existing.id}`, "PUT", actorBody) : apifyJson("/acts", "POST", actorBody);
  console.log(`APIFY_ACTOR_ID=${actor.id}`);
  console.log(`APIFY_STORE_URL=https://apify.com/${me.username}/${actor.name}`);

  const build = apifyJson(`/acts/${actor.id}/builds?version=0.1&tag=latest&waitForFinish=120`, "POST");
  console.log(`APIFY_BUILD_STATUS=${build.status} (id=${build.id})`);
  if (build.status !== "SUCCEEDED") throw new Error(`Build failed: ${build.status}`);

  const run = apifyJson(`/acts/${actor.id}/runs?waitForFinish=60`, "POST", { action: "typosquat", ecosystem: "npm", name: "lodahs" });
  console.log(`APIFY_RUN_STATUS=${run.status} (id=${run.id})`);
  if (run.status !== "SUCCEEDED") throw new Error(`Smoke run failed: ${run.status}`);

  const published = apifyJson(`/acts/${actor.id}`, "PUT", { isPublic: true });
  console.log(`APIFY_PUBLISHED=${published.isPublic}`);

  const priced = apifyJson(`/acts/${actor.id}`, "PUT", {
    pricingInfos: [{
      pricingModel: "PAY_PER_EVENT",
      reasonForChange: "Enable Pay-per-Event pricing ($0.01/audit)",
      pricingPerEvent: {
        actorChargeEvents: {
          "package-audit": {
            eventTitle: "Package security audit",
            eventDescription: "Per npm/PyPI package CVE, OSV malware, or typosquatting check",
            eventPriceUsd: 0.01,
            isPrimaryEvent: true,
          },
        },
      },
    }],
  });
  const lastPricing = priced.pricingInfos?.[priced.pricingInfos.length - 1];
  console.log(`APIFY_PRICING_MODEL=${lastPricing?.pricingModel} PRICE_USD=${lastPricing?.pricingPerEvent?.actorChargeEvents?.["package-audit"]?.eventPriceUsd}`);
}

main().catch((err) => { console.error(err); process.exit(1); });
