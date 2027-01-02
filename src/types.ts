export type Ecosystem = "npm" | "pypi";
export type Verdict = "safe" | "caution" | "high_risk" | "malicious";
export type Severity = "critical" | "high" | "medium" | "low";

export interface D1RunResultLike {
  success: boolean;
  meta?: { changes?: number };
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = unknown>(): Promise<T | null>;
  all<T = unknown>(): Promise<{ results: T[] }>;
  run(): Promise<D1RunResultLike>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface Env {
  DB?: D1DatabaseLike;
  BILLING_DB?: D1DatabaseLike;
  APP_NAME?: string;
  APP_VERSION?: string;
  X402_NETWORK?: string;
  X402_ASSET?: string;
  X402_FACILITATOR_URL?: string;
  X402_FACILITATOR_AUTH?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
  PAY_TO_ADDRESS?: string;
  SOLANA_PAY_TO_ADDRESS?: string;
  SOLANA_FEE_PAYER?: string;
  X402_ENABLED?: string;
  BASE_RPC_URL?: string;
}

export interface PkgFinding {
  id: string;
  category:
    | "malware"
    | "vulnerability"
    | "typosquatting"
    | "install_script"
    | "license"
    | "maintenance"
    | "registry";
  severity: Severity;
  message: string;
  evidence?: string;
}

export interface OsvAdvisorySummary {
  id: string;
  aliases: string[];
  summary: string;
  isMalware: boolean;
  severity: Severity;
  fixedVersions: string[];
  referenceUrl: string;
}

export interface TyposquatMatch {
  target: string;
  distance: number;
  reason: string;
}

export interface TyposquatResult {
  ecosystem: Ecosystem;
  packageName: string;
  verdict: Verdict;
  riskScore: number;
  isKnownPopular: boolean;
  matches: TyposquatMatch[];
  findings: PkgFinding[];
  checkedAt: string;
}

export interface PackageAuditResult {
  ecosystem: Ecosystem;
  packageName: string;
  version: string | null;
  exists: boolean;
  verdict: Verdict;
  riskScore: number;
  license: string | null;
  deprecated: boolean;
  publishedAt: string | null;
  ageDays: number | null;
  maintainerCount: number | null;
  installScripts: string[];
  repositoryUrl: string | null;
  vulnerabilities: OsvAdvisorySummary[];
  typosquatMatches: TyposquatMatch[];
  findings: PkgFinding[];
  auditedAt: string;
}

export interface BatchAuditItem {
  ecosystem: Ecosystem;
  name: string;
  version?: string;
}

export interface BatchAuditResult {
  totalChecked: number;
  maliciousCount: number;
  highRiskCount: number;
  cautionCount: number;
  safeCount: number;
  overallVerdict: Verdict;
  packages: Array<{
    ecosystem: Ecosystem;
    name: string;
    version: string | null;
    verdict: Verdict;
    riskScore: number;
    vulnerabilityCount: number;
    malwareCount: number;
    typosquatTarget: string | null;
    topAdvisories: OsvAdvisorySummary[];
    findings: PkgFinding[];
  }>;
  auditedAt: string;
}
