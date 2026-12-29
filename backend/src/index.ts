// flare-guard intel backend (Cloudflare Workers + D1) - v0.1 stub.
//
//   POST /v1/patterns   submit one anonymous behaviour pattern
//   GET  /v1/patterns   feed of patterns seen by several reports (?days=7)
//   GET  /v1/materials  wording / puzzle material updates (not implemented)
//   GET  /v1/health
//
// Privacy: the Worker never stores or logs the caller's IP address and the
// report format has no identifying field. See ../docs/intel-api.md.

import { canonicalPattern, maxSeverity, sha256Hex, utcDay, validateReport } from "./validate.ts";

export interface Env {
  DB: D1Database;
  MIN_REPORTS_TO_PUBLISH?: string;
}

const MAX_BODY_BYTES = 4096;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

async function submit(request: Request, env: Env): Promise<Response> {
  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) return json({ error: "body too large" }, 413);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return json({ error: "invalid JSON" }, 400);
  }
  const v = validateReport(parsed);
  if (!v.ok) return json({ error: v.error }, 400);
  const r = v.report;
  if ((await sha256Hex(canonicalPattern(r))) !== r.pattern_hash) {
    return json({ error: "pattern_hash does not match the report" }, 400);
  }
  const day = utcDay(new Date());
  const existing = await env.DB.prepare("SELECT max_severity FROM patterns WHERE pattern_hash = ?")
    .bind(r.pattern_hash)
    .first<{ max_severity: string }>();
  const severity = existing ? maxSeverity(existing.max_severity, r.severity) : r.severity;
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO patterns (pattern_hash, rule, decoy_kind, event, chain, tags, max_severity, first_day, last_day, reports)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(pattern_hash) DO UPDATE SET reports = reports + 1, last_day = excluded.last_day,
         max_severity = excluded.max_severity`,
    ).bind(r.pattern_hash, r.rule, r.decoy_kind, r.event, JSON.stringify(r.chain), JSON.stringify(r.tags), severity, day, day),
    env.DB.prepare(
      `INSERT INTO daily_reports (pattern_hash, day, reports) VALUES (?, ?, 1)
       ON CONFLICT(pattern_hash, day) DO UPDATE SET reports = reports + 1`,
    ).bind(r.pattern_hash, day),
  ]);
  return json({ ok: true }, 202);
}

async function feed(url: URL, env: Env): Promise<Response> {
  const days = Math.min(Math.max(Number(url.searchParams.get("days") ?? "7") || 7, 1), 90);
  const since = utcDay(new Date(Date.now() - days * 86_400_000));
  const min = Math.max(Number(env.MIN_REPORTS_TO_PUBLISH ?? "3") || 3, 1);
  const rows = await env.DB.prepare(
    `SELECT pattern_hash, rule, decoy_kind, event, chain, tags, max_severity, first_day, last_day, reports
     FROM patterns WHERE last_day >= ? AND reports >= ? ORDER BY reports DESC LIMIT 200`,
  )
    .bind(since, min)
    .all<Record<string, string | number | null>>();
  const patterns = rows.results.map((row) => ({
    ...row,
    chain: JSON.parse(String(row.chain)),
    tags: JSON.parse(String(row.tags)),
  }));
  return json({ schema: 1, days, min_reports: min, patterns });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/v1/health") return json({ ok: true, service: "flare-guard-intel", schema: 1 });
      if (url.pathname === "/v1/patterns" && request.method === "POST") return await submit(request, env);
      if (url.pathname === "/v1/patterns" && request.method === "GET") return await feed(url, env);
      if (url.pathname === "/v1/materials") {
        return json({ error: "not implemented in v0.1; see docs/intel-api.md" }, 501);
      }
      return json({ error: "not found" }, 404);
    } catch {
      // Do not echo internals back to callers.
      return json({ error: "internal error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
