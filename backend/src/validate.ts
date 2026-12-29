// Validation of incoming pattern reports.
//
// The report format is an allowlist, not a denylist: every field has a small
// closed vocabulary or a tight pattern, and unknown fields are rejected, so a
// buggy or modified client cannot upload paths, names or free text.

export const SCHEMA_VERSION = 1;

export const RULES = ["decoy_access", "decoy_sweep", "credential_hunt", "state_tamper", "ai_config_change", "custom"];
export const SEVERITIES = ["info", "low", "medium", "high", "critical"];
export const EVENTS = ["open", "write", "delete", "rename", "access", "modified", "missing"];
export const COUNT_BUCKETS = ["1", "2-4", "5-19", "20+"];
export const OS = ["windows", "linux", "macos"];

const FIELDS = [
  "schema", "client", "os", "rule", "severity", "decoy_kind", "event", "chain", "tags", "count_bucket", "pattern_hash",
];

export interface PatternReport {
  schema: number;
  client: string;
  os: string;
  rule: string;
  severity: string;
  decoy_kind: string | null;
  event: string | null;
  chain: string[];
  tags: string[];
  count_bucket: string;
  pattern_hash: string;
}

export type Validation = { ok: true; report: PatternReport } | { ok: false; error: string };

const isStr = (v: unknown): v is string => typeof v === "string";

export function validateReport(input: unknown): Validation {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    return { ok: false, error: "body must be a JSON object" };
  }
  const o = input as Record<string, unknown>;
  for (const key of Object.keys(o)) {
    if (!FIELDS.includes(key)) return { ok: false, error: `unknown field '${key}'` };
  }
  if (o.schema !== SCHEMA_VERSION) return { ok: false, error: "unsupported schema version" };
  if (!isStr(o.client) || !/^flare-guard\/[0-9][0-9a-z.+-]{0,23}$/.test(o.client)) {
    return { ok: false, error: "bad client" };
  }
  if (!isStr(o.os) || !OS.includes(o.os)) return { ok: false, error: "bad os" };
  if (!isStr(o.rule) || !RULES.includes(o.rule)) return { ok: false, error: "bad rule" };
  if (!isStr(o.severity) || !SEVERITIES.includes(o.severity)) return { ok: false, error: "bad severity" };
  const decoyKind = o.decoy_kind ?? null;
  if (decoyKind !== null && (!isStr(decoyKind) || !/^[a-z0-9_]{1,48}$/.test(decoyKind))) {
    return { ok: false, error: "bad decoy_kind" };
  }
  const event = o.event ?? null;
  if (event !== null && (!isStr(event) || !EVENTS.includes(event))) return { ok: false, error: "bad event" };
  if (!Array.isArray(o.chain) || o.chain.length > 8 || !o.chain.every((c) => isStr(c) && /^[a-z0-9._+-]{1,32}$/.test(c))) {
    return { ok: false, error: "bad chain" };
  }
  if (!Array.isArray(o.tags) || o.tags.length > 12 || !o.tags.every((t) => isStr(t) && /^[a-z_]{1,40}$/.test(t))) {
    return { ok: false, error: "bad tags" };
  }
  if (!isStr(o.count_bucket) || !COUNT_BUCKETS.includes(o.count_bucket)) {
    return { ok: false, error: "bad count_bucket" };
  }
  if (!isStr(o.pattern_hash) || !/^[0-9a-f]{64}$/.test(o.pattern_hash)) {
    return { ok: false, error: "bad pattern_hash" };
  }
  return {
    ok: true,
    report: {
      schema: SCHEMA_VERSION,
      client: o.client,
      os: o.os,
      rule: o.rule,
      severity: o.severity,
      decoy_kind: decoyKind,
      event,
      chain: o.chain as string[],
      tags: o.tags as string[],
      count_bucket: o.count_bucket,
      pattern_hash: o.pattern_hash,
    },
  };
}

/** The string the client hashes; must match `intel::report_for` in the Rust client. */
export function canonicalPattern(r: Pick<PatternReport, "rule" | "decoy_kind" | "chain" | "tags">): string {
  return `${r.rule}|${r.decoy_kind ?? ""}|${r.chain.join(">")}|${[...r.tags].sort().join(",")}`;
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function maxSeverity(a: string, b: string): string {
  return SEVERITIES.indexOf(a) >= SEVERITIES.indexOf(b) ? a : b;
}

export function utcDay(date: Date): string {
  return date.toISOString().slice(0, 10);
}
