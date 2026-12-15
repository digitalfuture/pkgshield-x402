import type {
  BatchAuditItem,
  BatchAuditResult,
  Ecosystem,
  OsvAdvisorySummary,
  PackageAuditResult,
  PkgFinding,
  Severity,
  Verdict,
} from "../types.js";
import { checkTyposquatting } from "./typosquat.js";

const OSV_API = "https://api.osv.dev/v1";
const DANGEROUS_SCRIPT_RE =
  /\b(curl|wget|bash|sh\s+-c|powershell|pwsh|Invoke-WebRequest|eval\(|base64|chmod\s+\+x|nc\s+|python\s+-c|node\s+-e)\b/i;

function osvEcosystem(eco: Ecosystem): string {
  return eco === "npm" ? "npm" : "PyPI";
}

async function fetchJsonWithTimeout(
  url: string,
  init: RequestInit,
  fetchFn: typeof fetch,
  timeoutMs = 7500
): Promise<{ status: number; data: unknown }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, { ...init, signal: controller.signal });
    const text = await res.text();
    let data: unknown = null;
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

function classifyOsvSeverity(vuln: Record<string, unknown>, isMalware: boolean): Severity {
  if (isMalware) return "critical";
  const dbSpec = vuln.database_specific as Record<string, unknown> | undefined;
  const rawSev = String(dbSpec?.severity || "").toUpperCase();
  if (rawSev === "CRITICAL") return "critical";
  if (rawSev === "HIGH") return "high";
  if (rawSev === "MODERATE" || rawSev === "MEDIUM") return "medium";
  if (rawSev === "LOW") return "low";
  return "high";
}

function parseOsvVulns(rawVulns: unknown): OsvAdvisorySummary[] {
  if (!Array.isArray(rawVulns)) return [];
  const out: OsvAdvisorySummary[] = [];
  for (const item of rawVulns.slice(0, 20)) {
    const v = item as Record<string, unknown>;
    const id = String(v.id || "");
    if (!id) continue;
    const isMalware = id.startsWith("MAL-");
    const aliases = Array.isArray(v.aliases) ? v.aliases.map(String) : [];
    const summary = String(v.summary || v.details || "Security advisory").slice(0, 220);
    const fixedVersions: string[] = [];
    if (Array.isArray(v.affected)) {
      for (const aff of v.affected as Array<Record<string, unknown>>) {
        if (!Array.isArray(aff.ranges)) continue;
        for (const r of aff.ranges as Array<Record<string, unknown>>) {
          if (!Array.isArray(r.events)) continue;
          for (const ev of r.events as Array<Record<string, unknown>>) {
            if (typeof ev.fixed === "string" && !fixedVersions.includes(ev.fixed)) {
              fixedVersions.push(ev.fixed);
            }
          }
        }
      }
    }
    const refs = Array.isArray(v.references) ? (v.references as Array<{ url?: string }>) : [];
    const referenceUrl = refs.find((r) => r.url)?.url || `https://osv.dev/vulnerability/${id}`;
    out.push({
      id,
      aliases,
      summary,
      isMalware,
      severity: classifyOsvSeverity(v, isMalware),
      fixedVersions: fixedVersions.slice(0, 5),
      referenceUrl,
    });
  }
  return out;
}

interface RegistryMetadata {
  exists: boolean;
  version: string | null;
  license: string | null;
  deprecated: boolean;
  publishedAt: string | null;
  ageDays: number | null;
  maintainerCount: number | null;
  installScripts: string[];
  repositoryUrl: string | null;
  findings: PkgFinding[];
}

async function fetchNpmMetadata(
  name: string,
  requestedVersion: string | undefined,
  fetchFn: typeof fetch
): Promise<RegistryMetadata> {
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
          message: `Package '${name}' does not exist on npm registry (possible hallucinated / slopsquatting name).`,
        },
      ],
    };
  }

  const doc = data as Record<string, unknown>;
  const distTags = (doc["dist-tags"] || {}) as Record<string, string>;
  const targetVersion = requestedVersion || distTags.latest || null;
  const versions = (doc.versions || {}) as Record<string, Record<string, unknown>>;
  const verObj = (targetVersion && versions[targetVersion]) || {};
  const timeMap = (doc.time || {}) as Record<string, string>;
  const createdStr = timeMap.created || (targetVersion ? timeMap[targetVersion] : null) || null;
  const ageDays = createdStr
    ? Math.max(0, Math.floor((Date.now() - Date.parse(createdStr)) / 86_400_000))
    : null;

  const rawLicense = verObj.license ?? doc.license ?? null;
  const license =
    typeof rawLicense === "string"
      ? rawLicense
      : rawLicense && typeof rawLicense === "object" && "type" in rawLicense
      ? String((rawLicense as { type?: unknown }).type || "")
      : null;

  const deprecated = Boolean(verObj.deprecated);
  const maintainers = Array.isArray(doc.maintainers) ? doc.maintainers.length : null;
  const repoRaw = verObj.repository ?? doc.repository;
  const repositoryUrl =
    typeof repoRaw === "string"
      ? repoRaw
      : repoRaw && typeof repoRaw === "object" && "url" in repoRaw
      ? String((repoRaw as { url?: unknown }).url || "")
      : null;

  const scripts = (verObj.scripts || {}) as Record<string, string>;
  const installScripts: string[] = [];
  const findings: PkgFinding[] = [];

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
          evidence: cmd.slice(0, 140),
        });
      } else if (hook === "preinstall" || hook === "postinstall") {
        findings.push({
          id: "PKG-SCR-002",
          category: "install_script",
          severity: "medium",
          message: `Package defines automatic '${hook}' lifecycle script executed on npm install.`,
          evidence: cmd.slice(0, 140),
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
      evidence: String(verObj.deprecated).slice(0, 140),
    });
  }
  if (ageDays !== null && ageDays < 14) {
    findings.push({
      id: "PKG-MNT-002",
      category: "maintenance",
      severity: "medium",
      message: `Very young package (${ageDays} days old) — higher supply-chain risk.`,
    });
  }
  if (!license) {
    findings.push({
      id: "PKG-LIC-001",
      category: "license",
      severity: "low",
      message: "No SPDX license declared in npm metadata.",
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
    findings,
  };
}

async function fetchPypiMetadata(
  name: string,
  requestedVersion: string | undefined,
  fetchFn: typeof fetch
): Promise<RegistryMetadata> {
  const url = requestedVersion
    ? `https://pypi.org/pypi/${encodeURIComponent(name)}/${encodeURIComponent(requestedVersion)}/json`
    : `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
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
          message: `Package '${name}' does not exist on PyPI (possible hallucinated / slopsquatting name).`,
        },
      ],
    };
  }

  const doc = data as Record<string, unknown>;
  const info = (doc.info || {}) as Record<string, unknown>;
  const version = String(info.version || requestedVersion || "");
  const license = typeof info.license === "string" && info.license.trim() ? info.license.trim().slice(0, 80) : null;
  const yanked = Boolean(info.yanked);
  const projectUrls = (info.project_urls || {}) as Record<string, string>;
  const repositoryUrl =
    projectUrls.Source ||
    projectUrls.Repository ||
    projectUrls.Homepage ||
    (typeof info.home_page === "string" && info.home_page) ||
    null;

  let earliestIso: string | null = null;
  const urlsArr = Array.isArray(doc.urls) ? (doc.urls as Array<{ upload_time_iso_8601?: string }>) : [];
  if (urlsArr[0]?.upload_time_iso_8601) {
    earliestIso = urlsArr[0].upload_time_iso_8601;
  }
  const ageDays = earliestIso
    ? Math.max(0, Math.floor((Date.now() - Date.parse(earliestIso)) / 86_400_000))
    : null;

  const findings: PkgFinding[] = [];
  if (yanked) {
    findings.push({
      id: "PKG-MNT-003",
      category: "maintenance",
      severity: "high",
      message: `PyPI release ${version} has been yanked.`,
      evidence: String(info.yanked_reason || "").slice(0, 140),
    });
  }
  if (!repositoryUrl) {
    findings.push({
      id: "PKG-MNT-004",
      category: "maintenance",
      severity: "low",
      message: "No source repository URL linked on PyPI metadata.",
    });
  }
  if (!license) {
    findings.push({
      id: "PKG-LIC-001",
      category: "license",
      severity: "low",
      message: "No license string declared in PyPI metadata.",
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
    findings,
  };
}

function computeScoreAndVerdict(
  vulnerabilities: OsvAdvisorySummary[],
  findings: PkgFinding[],
  typosquatRisk: number
): { riskScore: number; verdict: Verdict } {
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
  const verdict: Verdict =
    score >= 85 ? "malicious" : score >= 60 ? "high_risk" : score >= 30 ? "caution" : "safe";
  return { riskScore: score, verdict };
}

export async function auditSinglePackage(
  input: { ecosystem?: string; name?: string; version?: string },
  fetchFn: typeof fetch = fetch
): Promise<PackageAuditResult> {
  const ecoRaw = String(input.ecosystem || "npm").toLowerCase().trim();
  if (ecoRaw !== "npm" && ecoRaw !== "pypi") {
    throw new Error("Field 'ecosystem' must be 'npm' or 'pypi'");
  }
  const ecosystem: Ecosystem = ecoRaw;
  const packageName = String(input.name || "").trim();
  if (!packageName || packageName.length > 140) {
    throw new Error("Field 'name' must be a non-empty package name (<= 140 chars)");
  }
  const requestedVersion = input.version ? String(input.version).trim() : undefined;

  const typo = checkTyposquatting(ecosystem, packageName);
  const osvBody: Record<string, unknown> = {
    package: { name: packageName, ecosystem: osvEcosystem(ecosystem) },
  };
  if (requestedVersion) osvBody.version = requestedVersion;

  const [meta, osvRes] = await Promise.all([
    ecosystem === "npm"
      ? fetchNpmMetadata(packageName, requestedVersion, fetchFn)
      : fetchPypiMetadata(packageName, requestedVersion, fetchFn),
    fetchJsonWithTimeout(
      `${OSV_API}/query`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(osvBody),
      },
      fetchFn
    ),
  ]);

  const osvObj = (osvRes.data || {}) as { vulns?: unknown };
  const vulnerabilities = parseOsvVulns(osvObj.vulns);
  const findings: PkgFinding[] = [...typo.findings, ...meta.findings];

  for (const v of vulnerabilities) {
    findings.push({
      id: v.id,
      category: v.isMalware ? "malware" : "vulnerability",
      severity: v.severity,
      message: v.summary,
      evidence: v.fixedVersions.length > 0 ? `Fixed in: ${v.fixedVersions.join(", ")}` : undefined,
    });
  }

  // Compound signal: brand-new package + typosquatting = likely live supply-chain attack
  let extraRisk = typo.riskScore;
  if (meta.ageDays !== null && meta.ageDays < 14 && typo.matches.length > 0) {
    extraRisk = Math.max(extraRisk, 90);
    findings.push({
      id: "PKG-COMP-001",
      category: "malware",
      severity: "critical",
      message: "Brand-new package (<14 days old) closely mimics a popular package (high slopsquatting/malware risk).",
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
    auditedAt: new Date().toISOString(),
  };
}

export async function auditDependenciesBatch(
  items: BatchAuditItem[],
  fetchFn: typeof fetch = fetch
): Promise<BatchAuditResult> {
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
      ecosystem: eco as Ecosystem,
      name,
      version: it.version ? String(it.version).trim() : undefined,
    };
  });

  const queries = normalized.map((p) => {
    const q: Record<string, unknown> = { package: { name: p.name, ecosystem: osvEcosystem(p.ecosystem) } };
    if (p.version) q.version = p.version;
    return q;
  });

  const osvBatchRes = await fetchJsonWithTimeout(
    `${OSV_API}/querybatch`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries }),
    },
    fetchFn,
    8500
  );

  const resultsArr = Array.isArray((osvBatchRes.data as { results?: unknown[] } | null)?.results)
    ? ((osvBatchRes.data as { results: Array<{ vulns?: unknown }> }).results)
    : [];

  let maliciousCount = 0;
  let highRiskCount = 0;
  let cautionCount = 0;
  let safeCount = 0;

  const packages = normalized.map((pkg, idx) => {
    const typo = checkTyposquatting(pkg.ecosystem, pkg.name);
    const vulns = parseOsvVulns(resultsArr[idx]?.vulns);
    const findings: PkgFinding[] = [...typo.findings];
    for (const v of vulns) {
      findings.push({
        id: v.id,
        category: v.isMalware ? "malware" : "vulnerability",
        severity: v.severity,
        message: v.summary,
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
      findings,
    };
  });

  const overallVerdict: Verdict =
    maliciousCount > 0
      ? "malicious"
      : highRiskCount > 0
      ? "high_risk"
      : cautionCount > 0
      ? "caution"
      : "safe";

  return {
    totalChecked: packages.length,
    maliciousCount,
    highRiskCount,
    cautionCount,
    safeCount,
    overallVerdict,
    packages,
    auditedAt: new Date().toISOString(),
  };
}
