// pkgshield/src/auditors/typosquat.ts
var POPULAR_NPM = [
  "react",
  "react-dom",
  "next",
  "vue",
  "svelte",
  "angular",
  "express",
  "fastify",
  "koa",
  "hono",
  "lodash",
  "axios",
  "node-fetch",
  "got",
  "undici",
  "typescript",
  "esbuild",
  "vite",
  "webpack",
  "rollup",
  "babel",
  "eslint",
  "prettier",
  "jest",
  "vitest",
  "mocha",
  "chai",
  "playwright",
  "puppeteer",
  "cheerio",
  "zod",
  "joi",
  "yup",
  "dotenv",
  "chalk",
  "commander",
  "yargs",
  "inquirer",
  "uuid",
  "nanoid",
  "dayjs",
  "moment",
  "date-fns",
  "rxjs",
  "graphql",
  "apollo-server",
  "prisma",
  "drizzle-orm",
  "mongoose",
  "sequelize",
  "pg",
  "mysql2",
  "redis",
  "ioredis",
  "socket.io",
  "ws",
  "jsonwebtoken",
  "bcrypt",
  "bcryptjs",
  "crypto-js",
  "ethers",
  "viem",
  "web3",
  "wagmi",
  "solana",
  "openai",
  "langchain",
  "tailwindcss",
  "postcss",
  "autoprefixer",
  "sharp",
  "multer",
  "cors",
  "helmet",
  "winston",
  "pino",
  "debug",
  "glob",
  "minimatch",
  "semver",
  "cross-env",
  "rimraf",
  "fs-extra",
  "chokidar",
  "nodemon",
  "ts-node",
  "tsx",
  "nodemon",
  "pm2",
  "stripe",
  "aws-sdk",
  "firebase",
  "supabase",
  "sentry",
  "stripe",
  "tar",
  "jszip",
  "yaml",
  "js-yaml",
  "marked"
];
var POPULAR_PYPI = [
  "requests",
  "urllib3",
  "httpx",
  "aiohttp",
  "numpy",
  "pandas",
  "scipy",
  "scikit-learn",
  "matplotlib",
  "seaborn",
  "plotly",
  "torch",
  "torchvision",
  "tensorflow",
  "keras",
  "transformers",
  "diffusers",
  "accelerate",
  "datasets",
  "huggingface-hub",
  "openai",
  "anthropic",
  "langchain",
  "llama-index",
  "tiktoken",
  "chromadb",
  "pinecone",
  "fastapi",
  "uvicorn",
  "starlette",
  "flask",
  "django",
  "tornado",
  "pydantic",
  "sqlalchemy",
  "alembic",
  "psycopg2",
  "pymongo",
  "redis",
  "celery",
  "boto3",
  "botocore",
  "google-cloud-storage",
  "azure-storage-blob",
  "cryptography",
  "pyjwt",
  "passlib",
  "paramiko",
  "pytest",
  "mypy",
  "ruff",
  "black",
  "flake8",
  "isort",
  "poetry",
  "setuptools",
  "wheel",
  "pip",
  "pillow",
  "opencv-python",
  "beautifulsoup4",
  "lxml",
  "scrapy",
  "selenium",
  "playwright",
  "pyyaml",
  "python-dotenv",
  "click",
  "typer",
  "rich",
  "colorama",
  "tqdm",
  "loguru",
  "jinja2",
  "markupsafe",
  "werkzeug",
  "certifi",
  "charset-normalizer",
  "idna",
  "packaging",
  "typing-extensions",
  "attrs",
  "stripe",
  "web3",
  "eth-account",
  "ccxt",
  "yfinance",
  "ta-lib",
  "polars",
  "duckdb",
  "pyarrow"
];
var COMBOSQUAT_AFFIXES = [
  "official",
  "sdk",
  "api",
  "cli",
  "js",
  "ts",
  "py",
  "python",
  "node",
  "npm",
  "dev",
  "pro",
  "plus",
  "v2",
  "v3",
  "beta",
  "next",
  "utils",
  "helper",
  "helpers",
  "core",
  "client",
  "lib",
  "tool",
  "tools",
  "pkg",
  "package",
  "extra",
  "extras",
  "secure",
  "safe",
  "fast"
];
function normalizeName(name, ecosystem) {
  const lower = name.trim().toLowerCase();
  if (ecosystem === "pypi") {
    return lower.replace(/[-_.]+/g, "-");
  }
  return lower;
}
function stripScope(name) {
  if (name.startsWith("@") && name.includes("/")) {
    return name.slice(name.indexOf("/") + 1);
  }
  return name;
}
function levenshtein(a, b) {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  const prev = new Array(b.length + 1);
  const curr = new Array(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        curr[j] = Math.min(curr[j], prev[j - 1] + 1);
      }
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
  }
  return prev[b.length];
}
function checkTyposquatting(ecosystem, rawName) {
  const packageName = rawName.trim();
  const normalized = normalizeName(packageName, ecosystem);
  const unscoped = stripScope(normalized);
  const popularList = ecosystem === "npm" ? POPULAR_NPM : POPULAR_PYPI;
  const popularSet = new Set(popularList.map((p) => normalizeName(p, ecosystem)));
  const findings = [];
  const matches = [];
  if (!packageName) {
    throw new Error("Field 'name' is required");
  }
  if (/[^\x20-\x7e]/.test(packageName)) {
    findings.push({
      id: "PKG-TYPO-001",
      category: "typosquatting",
      severity: "critical",
      message: "Package name contains non-ASCII / homoglyph characters (high-confidence spoofing attempt).",
      evidence: packageName
    });
  }
  const isKnownPopular = popularSet.has(normalized) || popularSet.has(unscoped);
  if (!isKnownPopular) {
    const flatInput = unscoped.replace(/[-_.]/g, "");
    for (const target of popularSet) {
      const flatTarget = target.replace(/[-_.]/g, "");
      if (flatInput === flatTarget && unscoped !== target) {
        matches.push({ target, distance: 1, reason: "separator_confusion" });
        continue;
      }
      for (const affix of COMBOSQUAT_AFFIXES) {
        if (unscoped === `${target}-${affix}` || unscoped === `${affix}-${target}` || unscoped === `${target}_${affix}` || unscoped === `${affix}_${target}` || unscoped === `${target}${affix}` || unscoped === `${affix}${target}`) {
          matches.push({ target, distance: 1, reason: `combosquat_${affix}` });
          break;
        }
      }
      if (Math.abs(unscoped.length - target.length) <= 2) {
        const dist = levenshtein(unscoped, target);
        if (dist === 1 || dist === 2 && target.length >= 6) {
          matches.push({ target, distance: dist, reason: dist === 1 ? "edit_distance_1" : "edit_distance_2" });
        }
      }
    }
  }
  const deduped = /* @__PURE__ */ new Map();
  for (const m of matches) {
    const prev = deduped.get(m.target);
    if (!prev || m.distance < prev.distance) deduped.set(m.target, m);
  }
  const topMatches = Array.from(deduped.values()).sort((a, b) => a.distance - b.distance).slice(0, 5);
  let riskScore = findings.length > 0 ? 90 : 0;
  for (const m of topMatches) {
    if (m.distance === 1 && (m.reason === "edit_distance_1" || m.reason === "separator_confusion")) {
      riskScore = Math.max(riskScore, 80);
      findings.push({
        id: "PKG-TYPO-002",
        category: "typosquatting",
        severity: "high",
        message: `Name '${packageName}' is 1 edit away from popular ${ecosystem} package '${m.target}' (${m.reason}).`,
        evidence: m.target
      });
    } else if (m.reason.startsWith("combosquat_")) {
      riskScore = Math.max(riskScore, 65);
      findings.push({
        id: "PKG-TYPO-003",
        category: "typosquatting",
        severity: "high",
        message: `Possible combosquatting of popular ${ecosystem} package '${m.target}' (${m.reason}).`,
        evidence: m.target
      });
    } else {
      riskScore = Math.max(riskScore, 45);
      findings.push({
        id: "PKG-TYPO-004",
        category: "typosquatting",
        severity: "medium",
        message: `Name '${packageName}' closely resembles popular ${ecosystem} package '${m.target}' (edit distance ${m.distance}).`,
        evidence: m.target
      });
    }
  }
  const verdict = riskScore >= 85 ? "malicious" : riskScore >= 60 ? "high_risk" : riskScore >= 30 ? "caution" : "safe";
  return {
    ecosystem,
    packageName,
    verdict,
    riskScore,
    isKnownPopular,
    matches: topMatches,
    findings,
    checkedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}

// pkgshield/src/auditors/osv-registry.ts
var OSV_API = "https://api.osv.dev/v1";
var DANGEROUS_SCRIPT_RE = /\b(curl|wget|bash|sh\s+-c|powershell|pwsh|Invoke-WebRequest|eval\(|base64|chmod\s+\+x|nc\s+|python\s+-c|node\s+-e)\b/i;
function osvEcosystem(eco) {
  return eco === "npm" ? "npm" : "PyPI";
}
async function fetchJsonWithTimeout(url, init, fetchFn, timeoutMs = 7500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, { ...init, signal: controller.signal });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    return { status: res.status, data };
  } finally {
    clearTimeout(timer);
  }
}
function classifyOsvSeverity(vuln, isMalware) {
  if (isMalware) return "critical";
  const dbSpec = vuln.database_specific;
  const rawSev = String(dbSpec?.severity || "").toUpperCase();
  if (rawSev === "CRITICAL") return "critical";
  if (rawSev === "HIGH") return "high";
  if (rawSev === "MODERATE" || rawSev === "MEDIUM") return "medium";
  if (rawSev === "LOW") return "low";
  return "high";
}
function parseOsvVulns(rawVulns) {
  if (!Array.isArray(rawVulns)) return [];
  const out = [];
  for (const item of rawVulns.slice(0, 20)) {
    const v = item;
    const id = String(v.id || "");
    if (!id) continue;
    const isMalware = id.startsWith("MAL-");
    const aliases = Array.isArray(v.aliases) ? v.aliases.map(String) : [];
    const summary = String(v.summary || v.details || "Security advisory").slice(0, 220);
    const fixedVersions = [];
    if (Array.isArray(v.affected)) {
      for (const aff of v.affected) {
        if (!Array.isArray(aff.ranges)) continue;
        for (const r of aff.ranges) {
          if (!Array.isArray(r.events)) continue;
          for (const ev of r.events) {
            if (typeof ev.fixed === "string" && !fixedVersions.includes(ev.fixed)) {
              fixedVersions.push(ev.fixed);
            }
          }
        }
      }
    }
    const refs = Array.isArray(v.references) ? v.references : [];
    const referenceUrl = refs.find((r) => r.url)?.url || `https://osv.dev/vulnerability/${id}`;
    out.push({
      id,
      aliases,
      summary,
      isMalware,
      severity: classifyOsvSeverity(v, isMalware),
      fixedVersions: fixedVersions.slice(0, 5),
      referenceUrl
    });
  }
  return out;
}
async function fetchNpmMetadata(name, requestedVersion, fetchFn) {
  const encoded = encodeURIComponent(name).replace(/%40/g, "@");
  const { status, data } = await fetchJsonWithTimeout(
    `https://registry.npmjs.org/${encoded}`,
    { headers: { Accept: "application/json", "User-Agent": "PkgShield/0.1 (digitalfuture)" } },
    fetchFn
  );
  if (status === 404 || !data || typeof data !== "object") {
    return {
      exists: false,
      version: requestedVersion || null,
      license: null,
      deprecated: false,
      publishedAt: null,
      ageDays: null,
      maintainerCount: null,
      installScripts: [],
      repositoryUrl: null,
      findings: [
        {
          id: "PKG-REG-404",
          category: "registry",
          severity: "high",
          message: `Package '${name}' does not exist on npm registry (possible hallucinated / slopsquatting name).`
        }
      ]
    };
  }
  const doc = data;
  const distTags = doc["dist-tags"] || {};
  const targetVersion = requestedVersion || distTags.latest || null;
  const versions = doc.versions || {};
  const verObj = targetVersion && versions[targetVersion] || {};
  const timeMap = doc.time || {};
  const createdStr = timeMap.created || (targetVersion ? timeMap[targetVersion] : null) || null;
  const ageDays = createdStr ? Math.max(0, Math.floor((Date.now() - Date.parse(createdStr)) / 864e5)) : null;
  const rawLicense = verObj.license ?? doc.license ?? null;
  const license = typeof rawLicense === "string" ? rawLicense : rawLicense && typeof rawLicense === "object" && "type" in rawLicense ? String(rawLicense.type || "") : null;
  const deprecated = Boolean(verObj.deprecated);
  const maintainers = Array.isArray(doc.maintainers) ? doc.maintainers.length : null;
  const repoRaw = verObj.repository ?? doc.repository;
  const repositoryUrl = typeof repoRaw === "string" ? repoRaw : repoRaw && typeof repoRaw === "object" && "url" in repoRaw ? String(repoRaw.url || "") : null;
  const scripts = verObj.scripts || {};
  const installScripts = [];
  const findings = [];
  for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
    if (typeof scripts[hook] === "string" && scripts[hook].trim()) {
      const cmd = scripts[hook].trim();
      installScripts.push(`${hook}: ${cmd.slice(0, 140)}`);
      if (DANGEROUS_SCRIPT_RE.test(cmd)) {
        findings.push({
          id: "PKG-SCR-001",
          category: "install_script",
          severity: "critical",
          message: `npm '${hook}' hook executes shell/network download or dynamic eval command.`,
          evidence: cmd.slice(0, 140)
        });
      } else if (hook === "preinstall" || hook === "postinstall") {
        findings.push({
          id: "PKG-SCR-002",
          category: "install_script",
          severity: "medium",
          message: `Package defines automatic '${hook}' lifecycle script executed on npm install.`,
          evidence: cmd.slice(0, 140)
        });
      }
    }
  }
  if (deprecated) {
    findings.push({
      id: "PKG-MNT-001",
      category: "maintenance",
      severity: "medium",
      message: `Version ${targetVersion} is marked deprecated on npm.`,
      evidence: String(verObj.deprecated).slice(0, 140)
    });
  }
  if (ageDays !== null && ageDays < 14) {
    findings.push({
      id: "PKG-MNT-002",
      category: "maintenance",
      severity: "medium",
      message: `Very young package (${ageDays} days old) \u2014 higher supply-chain risk.`
    });
  }
  if (!license) {
    findings.push({
      id: "PKG-LIC-001",
      category: "license",
      severity: "low",
      message: "No SPDX license declared in npm metadata."
    });
  }
  return {
    exists: true,
    version: targetVersion,
    license,
    deprecated,
    publishedAt: createdStr,
    ageDays,
    maintainerCount: maintainers,
    installScripts,
    repositoryUrl,
    findings
  };
}
async function fetchPypiMetadata(name, requestedVersion, fetchFn) {
  const url = requestedVersion ? `https://pypi.org/pypi/${encodeURIComponent(name)}/${encodeURIComponent(requestedVersion)}/json` : `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
  const { status, data } = await fetchJsonWithTimeout(
    url,
    { headers: { Accept: "application/json", "User-Agent": "PkgShield/0.1 (digitalfuture)" } },
    fetchFn
  );
  if (status === 404 || !data || typeof data !== "object") {
    return {
      exists: false,
      version: requestedVersion || null,
      license: null,
      deprecated: false,
      publishedAt: null,
      ageDays: null,
      maintainerCount: null,
      installScripts: [],
      repositoryUrl: null,
      findings: [
        {
          id: "PKG-REG-404",
          category: "registry",
          severity: "high",
          message: `Package '${name}' does not exist on PyPI (possible hallucinated / slopsquatting name).`
        }
      ]
    };
  }
  const doc = data;
  const info = doc.info || {};
  const version = String(info.version || requestedVersion || "");
  const license = typeof info.license === "string" && info.license.trim() ? info.license.trim().slice(0, 80) : null;
  const yanked = Boolean(info.yanked);
  const projectUrls = info.project_urls || {};
  const repositoryUrl = projectUrls.Source || projectUrls.Repository || projectUrls.Homepage || typeof info.home_page === "string" && info.home_page || null;
  let earliestIso = null;
  const urlsArr = Array.isArray(doc.urls) ? doc.urls : [];
  if (urlsArr[0]?.upload_time_iso_8601) {
    earliestIso = urlsArr[0].upload_time_iso_8601;
  }
  const ageDays = earliestIso ? Math.max(0, Math.floor((Date.now() - Date.parse(earliestIso)) / 864e5)) : null;
  const findings = [];
  if (yanked) {
    findings.push({
      id: "PKG-MNT-003",
      category: "maintenance",
      severity: "high",
      message: `PyPI release ${version} has been yanked.`,
      evidence: String(info.yanked_reason || "").slice(0, 140)
    });
  }
  if (!repositoryUrl) {
    findings.push({
      id: "PKG-MNT-004",
      category: "maintenance",
      severity: "low",
      message: "No source repository URL linked on PyPI metadata."
    });
  }
  if (!license) {
    findings.push({
      id: "PKG-LIC-001",
      category: "license",
      severity: "low",
      message: "No license string declared in PyPI metadata."
    });
  }
  return {
    exists: true,
    version: version || null,
    license,
    deprecated: yanked,
    publishedAt: earliestIso,
    ageDays,
    maintainerCount: null,
    installScripts: [],
    repositoryUrl,
    findings
  };
}
function computeScoreAndVerdict(vulnerabilities, findings, typosquatRisk) {
  let score = typosquatRisk;
  for (const v of vulnerabilities) {
    if (v.isMalware) score = 100;
    else if (v.severity === "critical") score = Math.max(score, 85);
    else if (v.severity === "high") score = Math.max(score, 65);
    else if (v.severity === "medium") score = Math.max(score, 40);
    else score = Math.max(score, 20);
  }
  for (const f of findings) {
    if (f.severity === "critical") score = Math.max(score, 90);
    else if (f.severity === "high") score = Math.max(score, 65);
    else if (f.severity === "medium") score = Math.max(score, 35);
    else score = Math.max(score, 10);
  }
  score = Math.min(100, score);
  const verdict = score >= 85 ? "malicious" : score >= 60 ? "high_risk" : score >= 30 ? "caution" : "safe";
  return { riskScore: score, verdict };
}
async function auditSinglePackage(input, fetchFn = fetch) {
  const ecoRaw = String(input.ecosystem || "npm").toLowerCase().trim();
  if (ecoRaw !== "npm" && ecoRaw !== "pypi") {
    throw new Error("Field 'ecosystem' must be 'npm' or 'pypi'");
  }
  const ecosystem = ecoRaw;
  const packageName = String(input.name || "").trim();
  if (!packageName || packageName.length > 140) {
    throw new Error("Field 'name' must be a non-empty package name (<= 140 chars)");
  }
  const requestedVersion = input.version ? String(input.version).trim() : void 0;
  const typo = checkTyposquatting(ecosystem, packageName);
  const osvBody = {
    package: { name: packageName, ecosystem: osvEcosystem(ecosystem) }
  };
  if (requestedVersion) osvBody.version = requestedVersion;
  const [meta, osvRes] = await Promise.all([
    ecosystem === "npm" ? fetchNpmMetadata(packageName, requestedVersion, fetchFn) : fetchPypiMetadata(packageName, requestedVersion, fetchFn),
    fetchJsonWithTimeout(
      `${OSV_API}/query`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(osvBody)
      },
      fetchFn
    )
  ]);
  const osvObj = osvRes.data || {};
  const vulnerabilities = parseOsvVulns(osvObj.vulns);
  const findings = [...typo.findings, ...meta.findings];
  for (const v of vulnerabilities) {
    findings.push({
      id: v.id,
      category: v.isMalware ? "malware" : "vulnerability",
      severity: v.severity,
      message: v.summary,
      evidence: v.fixedVersions.length > 0 ? `Fixed in: ${v.fixedVersions.join(", ")}` : void 0
    });
  }
  let extraRisk = typo.riskScore;
  if (meta.ageDays !== null && meta.ageDays < 14 && typo.matches.length > 0) {
    extraRisk = Math.max(extraRisk, 90);
    findings.push({
      id: "PKG-COMP-001",
      category: "malware",
      severity: "critical",
      message: "Brand-new package (<14 days old) closely mimics a popular package (high slopsquatting/malware risk)."
    });
  }
  const { riskScore, verdict } = computeScoreAndVerdict(vulnerabilities, findings, extraRisk);
  return {
    ecosystem,
    packageName,
    version: meta.version,
    exists: meta.exists,
    verdict,
    riskScore,
    license: meta.license,
    deprecated: meta.deprecated,
    publishedAt: meta.publishedAt,
    ageDays: meta.ageDays,
    maintainerCount: meta.maintainerCount,
    installScripts: meta.installScripts,
    repositoryUrl: meta.repositoryUrl,
    vulnerabilities,
    typosquatMatches: typo.matches,
    findings,
    auditedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}
async function auditDependenciesBatch(items, fetchFn = fetch) {
  if (!Array.isArray(items) || items.length === 0) {
    throw new Error("Field 'packages' must be a non-empty array");
  }
  if (items.length > 25) {
    throw new Error("Batch audit supports up to 25 packages per request");
  }
  const normalized = items.map((it) => {
    const eco = String(it.ecosystem || "npm").toLowerCase().trim();
    if (eco !== "npm" && eco !== "pypi") {
      throw new Error(`Invalid ecosystem '${it.ecosystem}' (expected 'npm' or 'pypi')`);
    }
    const name = String(it.name || "").trim();
    if (!name) throw new Error("Each package item must include a non-empty 'name'");
    return {
      ecosystem: eco,
      name,
      version: it.version ? String(it.version).trim() : void 0
    };
  });
  const queries = normalized.map((p) => {
    const q = { package: { name: p.name, ecosystem: osvEcosystem(p.ecosystem) } };
    if (p.version) q.version = p.version;
    return q;
  });
  const osvBatchRes = await fetchJsonWithTimeout(
    `${OSV_API}/querybatch`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries })
    },
    fetchFn,
    8500
  );
  const resultsArr = Array.isArray(osvBatchRes.data?.results) ? osvBatchRes.data.results : [];
  let maliciousCount = 0;
  let highRiskCount = 0;
  let cautionCount = 0;
  let safeCount = 0;
  const packages = normalized.map((pkg, idx) => {
    const typo = checkTyposquatting(pkg.ecosystem, pkg.name);
    const vulns = parseOsvVulns(resultsArr[idx]?.vulns);
    const findings = [...typo.findings];
    for (const v of vulns) {
      findings.push({
        id: v.id,
        category: v.isMalware ? "malware" : "vulnerability",
        severity: v.severity,
        message: v.summary
      });
    }
    const { riskScore, verdict } = computeScoreAndVerdict(vulns, findings, typo.riskScore);
    if (verdict === "malicious") maliciousCount += 1;
    else if (verdict === "high_risk") highRiskCount += 1;
    else if (verdict === "caution") cautionCount += 1;
    else safeCount += 1;
    return {
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      version: pkg.version ?? null,
      verdict,
      riskScore,
      vulnerabilityCount: vulns.length,
      malwareCount: vulns.filter((v) => v.isMalware).length,
      typosquatTarget: typo.matches[0]?.target ?? null,
      topAdvisories: vulns.slice(0, 5),
      findings
    };
  });
  const overallVerdict = maliciousCount > 0 ? "malicious" : highRiskCount > 0 ? "high_risk" : cautionCount > 0 ? "caution" : "safe";
  return {
    totalChecked: packages.length,
    maliciousCount,
    highRiskCount,
    cautionCount,
    safeCount,
    overallVerdict,
    packages,
    auditedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}
export {
  auditDependenciesBatch,
  auditSinglePackage,
  checkTyposquatting
};
