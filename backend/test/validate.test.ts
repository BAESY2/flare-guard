import assert from "node:assert/strict";
import { test } from "node:test";

import { canonicalPattern, maxSeverity, sha256Hex, utcDay, validateReport } from "../src/validate.ts";

function sample(): Record<string, unknown> {
  return {
    schema: 1,
    client: "flare-guard/0.1.0",
    os: "windows",
    rule: "decoy_access",
    severity: "critical",
    decoy_kind: "ssh_key",
    event: "open",
    chain: ["claude", "node", "npm", "other"],
    tags: ["ai_agent", "package_manager"],
    count_bucket: "2-4",
    pattern_hash: "0".repeat(64),
  };
}

test("a well-formed report is accepted", () => {
  const v = validateReport(sample());
  assert.equal(v.ok, true);
});

test("identifying or free-form data is rejected", () => {
  const cases: Array<[string, Record<string, unknown>]> = [
    ["unknown field", { ...sample(), path: "C:\\Users\\hong\\.ssh\\id_rsa" }],
    ["device id", { ...sample(), device_id: "abc" }],
    ["path in chain", { ...sample(), chain: ["C:\\Users\\hong\\tool.exe"] }],
    ["upper-case name in chain", { ...sample(), chain: ["Hong-Tool"] }],
    ["long chain", { ...sample(), chain: Array(9).fill("node") }],
    ["free text tag", { ...sample(), tags: ["my secret project"] }],
    ["custom rule name", { ...sample(), rule: "hong-private-rule" }],
    ["path as decoy kind", { ...sample(), decoy_kind: "../../etc" }],
    ["bad hash", { ...sample(), pattern_hash: "xyz" }],
    ["bad client", { ...sample(), client: "curl/8.0" }],
    ["bad schema", { ...sample(), schema: 2 }],
    ["bad bucket", { ...sample(), count_bucket: "17" }],
  ];
  for (const [name, body] of cases) {
    assert.equal(validateReport(body).ok, false, name);
  }
  assert.equal(validateReport("text").ok, false);
  assert.equal(validateReport(null).ok, false);
  assert.equal(validateReport([sample()]).ok, false);
});

test("optional fields may be null", () => {
  const v = validateReport({ ...sample(), decoy_kind: null, event: null, chain: [], tags: [] });
  assert.equal(v.ok, true);
});

test("the canonical pattern matches the Rust client", async () => {
  // Same inputs as src/intel.rs: rule|decoy_kind|chain joined by '>'|sorted tags joined by ','
  const canonical = canonicalPattern({
    rule: "decoy_access",
    decoy_kind: "ssh_key",
    chain: ["claude", "node", "npm", "other"],
    tags: ["package_manager", "ai_agent"],
  });
  assert.equal(canonical, "decoy_access|ssh_key|claude>node>npm>other|ai_agent,package_manager");
  assert.match(await sha256Hex(canonical), /^[0-9a-f]{64}$/);
  assert.equal(await sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("helpers", () => {
  assert.equal(maxSeverity("low", "high"), "high");
  assert.equal(maxSeverity("critical", "medium"), "critical");
  assert.equal(utcDay(new Date(Date.UTC(2026, 11, 29, 23, 59))), "2026-12-29");
});
