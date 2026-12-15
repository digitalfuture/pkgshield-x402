import type { Ecosystem, PkgFinding, TyposquatMatch, TyposquatResult, Verdict } from "../types.js";

const POPULAR_NPM: readonly string[] = [
  "react", "react-dom", "next", "vue", "svelte", "angular", "express", "fastify", "koa", "hono",
  "lodash", "axios", "node-fetch", "got", "undici", "typescript", "esbuild", "vite", "webpack",
  "rollup", "babel", "eslint", "prettier", "jest", "vitest", "mocha", "chai", "playwright",
  "puppeteer", "cheerio", "zod", "joi", "yup", "dotenv", "chalk", "commander", "yargs", "inquirer",
  "uuid", "nanoid", "dayjs", "moment", "date-fns", "rxjs", "graphql", "apollo-server", "prisma",
  "drizzle-orm", "mongoose", "sequelize", "pg", "mysql2", "redis", "ioredis", "socket.io", "ws",
  "jsonwebtoken", "bcrypt", "bcryptjs", "crypto-js", "ethers", "viem", "web3", "wagmi", "solana",
  "openai", "langchain", "tailwindcss", "postcss", "autoprefixer", "sharp", "multer", "cors",
  "helmet", "winston", "pino", "debug", "glob", "minimatch", "semver", "cross-env", "rimraf",
  "fs-extra", "chokidar", "nodemon", "ts-node", "tsx", "nodemon", "pm2", "stripe", "aws-sdk",
  "firebase", "supabase", "sentry", "stripe", "tar", "jszip", "yaml", "js-yaml", "marked",
];

const POPULAR_PYPI: readonly string[] = [
  "requests", "urllib3", "httpx", "aiohttp", "numpy", "pandas", "scipy", "scikit-learn", "matplotlib",
  "seaborn", "plotly", "torch", "torchvision", "tensorflow", "keras", "transformers", "diffusers",
  "accelerate", "datasets", "huggingface-hub", "openai", "anthropic", "langchain", "llama-index",
  "tiktoken", "chromadb", "pinecone", "fastapi", "uvicorn", "starlette", "flask", "django", "tornado",
  "pydantic", "sqlalchemy", "alembic", "psycopg2", "pymongo", "redis", "celery", "boto3", "botocore",
  "google-cloud-storage", "azure-storage-blob", "cryptography", "pyjwt", "passlib", "paramiko",
  "pytest", "mypy", "ruff", "black", "flake8", "isort", "poetry", "setuptools", "wheel", "pip",
  "pillow", "opencv-python", "beautifulsoup4", "lxml", "scrapy", "selenium", "playwright", "pyyaml",
  "python-dotenv", "click", "typer", "rich", "colorama", "tqdm", "loguru", "jinja2", "markupsafe",
  "werkzeug", "certifi", "charset-normalizer", "idna", "packaging", "typing-extensions", "attrs",
  "stripe", "web3", "eth-account", "ccxt", "yfinance", "ta-lib", "polars", "duckdb", "pyarrow",
];

const COMBOSQUAT_AFFIXES = [
  "official", "sdk", "api", "cli", "js", "ts", "py", "python", "node", "npm", "dev", "pro",
  "plus", "v2", "v3", "beta", "next", "utils", "helper", "helpers", "core", "client", "lib",
  "tool", "tools", "pkg", "package", "extra", "extras", "secure", "safe", "fast",
];

function normalizeName(name: string, ecosystem: Ecosystem): string {
  const lower = name.trim().toLowerCase();
  if (ecosystem === "pypi") {
    return lower.replace(/[-_.]+/g, "-");
  }
  return lower;
}

function stripScope(name: string): string {
  if (name.startsWith("@") && name.includes("/")) {
    return name.slice(name.indexOf("/") + 1);
  }
  return name;
}

function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  const prev = new Array<number>(b.length + 1);
  const curr = new Array<number>(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
      // Damerau transposition
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        curr[j] = Math.min(curr[j], prev[j - 1] + 1);
      }
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
  }
  return prev[b.length];
}

export function checkTyposquatting(ecosystem: Ecosystem, rawName: string): TyposquatResult {
  const packageName = rawName.trim();
  const normalized = normalizeName(packageName, ecosystem);
  const unscoped = stripScope(normalized);
  const popularList = ecosystem === "npm" ? POPULAR_NPM : POPULAR_PYPI;
  const popularSet = new Set(popularList.map((p) => normalizeName(p, ecosystem)));

  const findings: PkgFinding[] = [];
  const matches: TyposquatMatch[] = [];

  if (!packageName) {
    throw new Error("Field 'name' is required");
  }

  // Non-ASCII / homoglyph check
  if (/[^\x20-\x7e]/.test(packageName)) {
    findings.push({
      id: "PKG-TYPO-001",
      category: "typosquatting",
      severity: "critical",
      message: "Package name contains non-ASCII / homoglyph characters (high-confidence spoofing attempt).",
      evidence: packageName,
    });
  }

  const isKnownPopular = popularSet.has(normalized) || popularSet.has(unscoped);
  if (!isKnownPopular) {
    const flatInput = unscoped.replace(/[-_.]/g, "");

    for (const target of popularSet) {
      const flatTarget = target.replace(/[-_.]/g, "");

      // 1. Separator-only confusion (e.g., fast-api vs fastapi, scikit_learn vs scikitlearn)
      if (flatInput === flatTarget && unscoped !== target) {
        matches.push({ target, distance: 1, reason: "separator_confusion" });
        continue;
      }

      // 2. Combosquatting (prefix/suffix added to high-value target, e.g., requests-official, python-requests)
      for (const affix of COMBOSQUAT_AFFIXES) {
        if (
          unscoped === `${target}-${affix}` ||
          unscoped === `${affix}-${target}` ||
          unscoped === `${target}_${affix}` ||
          unscoped === `${affix}_${target}` ||
          unscoped === `${target}${affix}` ||
          unscoped === `${affix}${target}`
        ) {
          matches.push({ target, distance: 1, reason: `combosquat_${affix}` });
          break;
        }
      }

      // 3. Edit distance check
      if (Math.abs(unscoped.length - target.length) <= 2) {
        const dist = levenshtein(unscoped, target);
        if (dist === 1 || (dist === 2 && target.length >= 6)) {
          matches.push({ target, distance: dist, reason: dist === 1 ? "edit_distance_1" : "edit_distance_2" });
        }
      }
    }
  }

  // Deduplicate matches by target, keeping smallest distance
  const deduped = new Map<string, TyposquatMatch>();
  for (const m of matches) {
    const prev = deduped.get(m.target);
    if (!prev || m.distance < prev.distance) deduped.set(m.target, m);
  }
  const topMatches = Array.from(deduped.values())
    .sort((a, b) => a.distance - b.distance)
    .slice(0, 5);

  let riskScore = findings.length > 0 ? 90 : 0;
  for (const m of topMatches) {
    if (m.distance === 1 && (m.reason === "edit_distance_1" || m.reason === "separator_confusion")) {
      riskScore = Math.max(riskScore, 80);
      findings.push({
        id: "PKG-TYPO-002",
        category: "typosquatting",
        severity: "high",
        message: `Name '${packageName}' is 1 edit away from popular ${ecosystem} package '${m.target}' (${m.reason}).`,
        evidence: m.target,
      });
    } else if (m.reason.startsWith("combosquat_")) {
      riskScore = Math.max(riskScore, 65);
      findings.push({
        id: "PKG-TYPO-003",
        category: "typosquatting",
        severity: "high",
        message: `Possible combosquatting of popular ${ecosystem} package '${m.target}' (${m.reason}).`,
        evidence: m.target,
      });
    } else {
      riskScore = Math.max(riskScore, 45);
      findings.push({
        id: "PKG-TYPO-004",
        category: "typosquatting",
        severity: "medium",
        message: `Name '${packageName}' closely resembles popular ${ecosystem} package '${m.target}' (edit distance ${m.distance}).`,
        evidence: m.target,
      });
    }
  }

  const verdict: Verdict =
    riskScore >= 85 ? "malicious" : riskScore >= 60 ? "high_risk" : riskScore >= 30 ? "caution" : "safe";

  return {
    ecosystem,
    packageName,
    verdict,
    riskScore,
    isKnownPopular,
    matches: topMatches,
    findings,
    checkedAt: new Date().toISOString(),
  };
}
