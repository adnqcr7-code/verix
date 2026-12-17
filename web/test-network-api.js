// VERIX Network v1 API handler tests. Run: node test-network-api.js
// Real handlers + real lib/network.js, fake in-test store injected via
// __setStoreForTest (implements the lib/store.js interface). Synthetic
// IDs only, no network, no real tokens.
"use strict";
const assert = require("assert");

let passed = 0, failed = 0;
async function t(name, fn) {
  try { await fn(); passed++; console.log("ok  -", name); }
  catch (e) { failed++; console.log("FAIL-", name, "::", e.message); }
}

const ADMIN_TOKEN = "test-admin-token-0123456789abcdef0123456789";
process.env.VERIX_ADMIN_TOKEN = ADMIN_TOKEN;

const lookupApi = require("./api/v1/lookup");
const reportApi = require("./api/v1/report");
const appealApi = require("./api/v1/appeal");
const adminApi = require("./api/v1/admin");

// --- fake store implementing the lib/store.js interface -------------------
function makeStore() {
  const data = { reports: new Map(), appeals: new Map(), verdicts: new Map() };
  const audit = []; // newest first, like the real store
  const clone = (o) => (o == null ? null : JSON.parse(JSON.stringify(o)));
  return {
    configured: true,
    limits: require("./lib/report-limits").limits(),
    kind: "memory",
    async getRecord(kind, id) { return clone(data[kind].get(id) || null); },
    async putRecord(kind, id, obj) { data[kind].set(id, clone(obj)); return obj; },
    async listRecords(kind) { return [...data[kind].values()].map(clone); },
    async appendAudit(entry) { audit.unshift(clone(entry)); return entry; },
    async listAudit(limit = 100) { return audit.slice(0, limit).map(clone); },
  };
}
function makeUnconfiguredStore() {
  const fail = async () => {
    const e = new Error("not configured"); e.code = "STORE_UNCONFIGURED"; throw e;
  };
  return { configured: false, kind: "unconfigured",
    getRecord: fail, putRecord: fail, listRecords: fail,
    appendAudit: fail, listAudit: fail };
}
const store = makeStore();
function setStore(s) {
  for (const h of [lookupApi, reportApi, appealApi, adminApi]) h.__setStoreForTest(s);
}
setStore(store);

// --- mock req/res, test-security.js style ---------------------------------
function mockRes() {
  return { headers: {}, code: null, body: null, writableEnded: false,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    status(c) { this.code = c; return this; },
    json(b) { this.body = b; this.writableEnded = true; return this; } };
}
let ipCounter = 0;
function mockReq({ method = "POST", headers = {}, body = "", url = "/", ip } = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  // Unique IP per call by default so rate limits don't bleed between tests.
  const useIp = ip || `10.9.${Math.floor(++ipCounter / 250)}.${ipCounter % 250}`;
  return { method, url, destroyed: false,
    headers: { "x-real-ip": useIp, ...headers },
    destroy() { this.destroyed = true; },
    async *[Symbol.asyncIterator]() { if (buf.length) yield buf; } };
}
const call = async (handler, opts) => {
  const res = mockRes(); await handler(mockReq(opts), res); return res;
};
const post = (handler, obj, headers = {}, ip) =>
  call(handler, { method: "POST", body: JSON.stringify(obj), headers, ip });
const getLookup = (id, ip) =>
  call(lookupApi, { method: "GET", url: `/api/v1/lookup?id=${encodeURIComponent(id)}`, ip });
const admin = (obj, headers = { authorization: `Bearer ${ADMIN_TOKEN}` }, ip) =>
  post(adminApi, obj, headers, ip);

// --- synthetic fixtures -----------------------------------------------------
const FLAGGED = "1058897343283323456";
const CLEAN = "1058897343283323457";
const REJECT_ID = "1058897343283323458";
const REMOVE_ID = "1058897343283323459";
const APPEAL_CLEAN = "1058897343283323460";
const CASE_ONLY = "1058897343283323461";
const PRIVATE_DESC = "PRIVATE-DESCRIPTION-xyz the victim was scammed in DMs";
const REPORTER = "reporter-private-xyz@example.com";
const PRIVATE_EXPL = "PRIVATE-EXPLANATION-xyz my account was compromised that week";
const APPELLANT = "appellant-private-xyz@example.com";
const EVIDENCE = "https://example.com/evidence/original-xyz.png";
const REDACTED = "https://example.com/evidence/redacted-xyz.png";
const reportBody = (discord_id, evidence_url = EVIDENCE) => ({
  discord_id,
  username_at_report: "synthetic_scammer_example",
  reason_category: "fake_giveaway",
  description: PRIVATE_DESC,
  evidence_url,
  reporter_contact: REPORTER,
});
const appealBody = (extra) => ({
  grounds: "account_compromised",
  explanation: PRIVATE_EXPL,
  contact: APPELLANT,
  ...extra,
});

(async () => {
  let caseId, appeal1, appeal2;

  // ---- lookup basics
  await t("lookup clean ID -> 200 no_reports + security headers", async () => {
    const r = await getLookup(CLEAN);
    assert.equal(r.code, 200); assert.equal(r.body.verdict, "no_reports");
    assert.equal(r.body.discord_id, CLEAN);
    assert.equal(r.headers["cache-control"], "no-store");
    assert.equal(r.headers["x-content-type-options"], "nosniff");
  });
  await t("lookup username / missing / short ID -> 400 invalid discord_id", async () => {
    for (const bad of ["synthetic_scammer_example", "", "12345"]) {
      const r = await getLookup(bad);
      assert.equal(r.code, 400, bad); assert.equal(r.body.error, "invalid discord_id");
      assert.match(r.body.detail, /usernames are not searchable/);
    }
    const r = await call(lookupApi, { method: "GET", url: "/api/v1/lookup" });
    assert.equal(r.code, 400);
  });
  await t("wrong methods -> 405 on all four handlers", async () => {
    assert.equal((await call(lookupApi, { method: "PUT", url: "/api/v1/lookup" })).code, 405);
    assert.equal((await call(reportApi, { method: "GET" })).code, 405);
    assert.equal((await call(appealApi, { method: "GET" })).code, 405);
    assert.equal((await call(adminApi, { method: "GET" })).code, 405);
  });
  await t("report bad json -> 400, oversized body -> 413", async () => {
    assert.equal((await call(reportApi, { body: "not json" })).code, 400);
    assert.equal((await call(reportApi, { body: "[] " })).code, 400);
    assert.equal((await call(reportApi, { body: "x".repeat(20000) })).code, 413);
    assert.equal((await call(reportApi, { body: "{}",
      headers: { "content-length": "999999" } })).code, 413);
  });

  // ---- report intake
  await t("username-only report -> 400 validation failed", async () => {
    const { discord_id, ...noId } = reportBody(FLAGGED);
    const r = await post(reportApi, noId);
    assert.equal(r.code, 400); assert.equal(r.body.error, "validation failed");
    assert.ok(Array.isArray(r.body.errors) && r.body.errors.length > 0);
  });
  await t("no-evidence report -> 400", async () => {
    const { evidence_url, ...noEv } = reportBody(FLAGGED);
    const r = await post(reportApi, noEv);
    assert.equal(r.code, 400); assert.equal(r.body.error, "validation failed");
  });
  await t("valid report -> 201 pending, and lookup still no_reports (not public)", async () => {
    const r = await post(reportApi, reportBody(FLAGGED));
    assert.equal(r.code, 201); assert.equal(r.body.ok, true);
    assert.equal(r.body.status, "pending"); assert.match(r.body.case_id, /^rpt_[0-9a-f]{24}$/);
    assert.match(r.body.note, /NOT public/);
    caseId = r.body.case_id;
    const look = await getLookup(FLAGGED);
    assert.equal(look.body.verdict, "no_reports");
  });
  await t("duplicate pending report (same ID + evidence) -> 200 same case", async () => {
    const r = await post(reportApi, reportBody(FLAGGED));
    assert.equal(r.code, 200); assert.equal(r.body.duplicate, true);
    assert.equal(r.body.case_id, caseId);
  });
  await t("admin list_pending shows report incl. private fields + ip hash only", async () => {
    const r = await admin({ action: "list_pending" });
    assert.equal(r.code, 200);
    const rep = r.body.reports.find((x) => x.case_id === caseId);
    assert.ok(rep, "pending report listed");
    assert.equal(rep.description, PRIVATE_DESC); // admin review sees it
    assert.match(rep.source_ip_hash, /^[0-9a-f]{16}$/);
    assert.ok(!("source_ip" in rep) && !JSON.stringify(rep).includes("10.9."));
    assert.ok(Array.isArray(r.body.appeals));
  });

  // ---- admin auth
  await t("admin no token / wrong token -> 401", async () => {
    assert.equal((await admin({ action: "list_pending" }, {})).code, 401);
    assert.equal((await admin({ action: "list_pending" },
      { authorization: "Bearer wrong-token-wrong-token-wrong-token" })).code, 401);
  });
  await t("admin fails closed when VERIX_ADMIN_TOKEN unset", async () => {
    delete process.env.VERIX_ADMIN_TOKEN;
    try { assert.equal((await admin({ action: "list_pending" })).code, 401); }
    finally { process.env.VERIX_ADMIN_TOKEN = ADMIN_TOKEN; }
  });
  await t("admin unknown action -> 400, approve unknown case -> 404", async () => {
    assert.equal((await admin({ action: "explode" })).code, 400);
    assert.equal((await admin({})).code, 400);
    const r = await admin({ action: "approve", case_id: "rpt_" + "0".repeat(24),
      redacted_evidence_url: REDACTED, redaction_verified: true });
    assert.equal(r.code, 404);
  });

  // ---- approve gate (redaction) + publish
  await t("approve without verified redacted evidence -> 422, still not public", async () => {
    for (const payload of [
      { action: "approve", case_id: caseId },
      { action: "approve", case_id: caseId, redacted_evidence_url: REDACTED },
      { action: "approve", case_id: caseId, redaction_verified: true },
      { action: "approve", case_id: caseId, redaction_verified: true,
        redacted_evidence_url: "http://example.com/evidence/redacted-xyz.png" },
      { action: "approve", case_id: caseId, redaction_verified: "true",
        redacted_evidence_url: REDACTED },
    ]) {
      const r = await admin(payload);
      assert.equal(r.code, 422, JSON.stringify(payload));
      assert.equal(r.body.error, "verified redacted evidence required to publish");
    }
    assert.equal((await getLookup(FLAGGED)).body.verdict, "no_reports");
  });
  await t("approve with verified redacted evidence -> lookup flagged, whitelist only", async () => {
    const r = await admin({ action: "approve", case_id: caseId,
      redacted_evidence_url: REDACTED, redaction_verified: true });
    assert.equal(r.code, 200); assert.equal(r.body.status, "flagged");
    const look = await getLookup(FLAGGED);
    assert.equal(look.code, 200); assert.equal(look.body.verdict, "flagged");
    assert.equal(look.body.evidence_url, REDACTED);
    assert.equal(look.body.reason_category, "fake_giveaway");
    assert.equal(look.body.source, "VERIX Network");
    assert.match(look.body.date, /^\d{4}-\d{2}-\d{2}$/);
    const allowed = ["discord_id", "verdict", "source", "reason_category", "date",
      "evidence_url", "appeal_pending", "appeal_url", "username_at_report"];
    for (const k of Object.keys(look.body)) assert.ok(allowed.includes(k), "leaked key " + k);
    const json = JSON.stringify(look.body);
    for (const secret of [PRIVATE_DESC, REPORTER, EVIDENCE, caseId, "source_ip_hash"])
      assert.ok(!json.includes(secret), "lookup leaked: " + secret);
    // approving again is a conflict, not a re-publish
    assert.equal((await admin({ action: "approve", case_id: caseId,
      redacted_evidence_url: REDACTED, redaction_verified: true })).code, 409);
  });

  // ---- batch lookup
  await t("batch mixed valid/invalid/dupes -> in-place invalid_id, deduped", async () => {
    const r = await post(lookupApi,
      { ids: [FLAGGED, "synthetic_scammer_example", CLEAN, FLAGGED, 123, null] });
    assert.equal(r.code, 200); assert.equal(r.body.count, 5);
    assert.deepEqual(r.body.results.map((x) => x.verdict),
      ["flagged", "invalid_id", "no_reports", "invalid_id", "invalid_id"]);
    assert.equal(r.body.results[1].discord_id, "synthetic_scammer_example");
    assert.equal(r.body.results[3].discord_id, null);
  });
  await t("batch >100 / non-array / empty -> 400", async () => {
    assert.equal((await post(lookupApi, { ids: Array(101).fill(CLEAN) })).code, 400);
    assert.equal((await post(lookupApi, { ids: CLEAN })).code, 400);
    assert.equal((await post(lookupApi, { ids: [] })).code, 400);
    assert.equal((await post(lookupApi, {})).code, 400);
  });

  // ---- appeals: no oracle, appeal_pending, SLA fields
  await t("appeal flagged ID -> 201, verdict appeal_pending, still flagged", async () => {
    const r = await post(appealApi, appealBody({ discord_id: FLAGGED }));
    assert.equal(r.code, 201); assert.equal(r.body.status, "open");
    assert.match(r.body.case_id, /^apl_[0-9a-f]{24}$/);
    appeal1 = r.body.case_id;
    const ackH = (Date.parse(r.body.ack_due_at) - Date.now()) / 3600000;
    const decD = (Date.parse(r.body.decision_due_at) - Date.now()) / 86400000;
    assert.ok(ackH > 71 && ackH <= 72, "ack due ~72h: " + ackH);
    assert.ok(decD > 13.9 && decD <= 14, "decision due ~14d: " + decD);
    const verdict = await store.getRecord("verdicts", FLAGGED);
    assert.equal(verdict.appeal_pending, true);
    const look = await getLookup(FLAGGED);
    assert.equal(look.body.verdict, "flagged"); assert.equal(look.body.appeal_pending, true);
  });
  await t("appeal clean ID -> same response shape (no oracle)", async () => {
    const flaggedShape = Object.keys(
      (await post(appealApi, appealBody({ discord_id: APPEAL_CLEAN }))).body).sort();
    const r = await post(appealApi, appealBody({ discord_id: CLEAN }));
    assert.equal(r.code, 201);
    assert.deepEqual(Object.keys(r.body).sort(), flaggedShape);
    assert.equal((await getLookup(CLEAN)).body.verdict, "no_reports");
  });
  await t("appeal unknown case -> 404, bad grounds -> 400", async () => {
    const r = await post(appealApi, appealBody({ case_id: "rpt_" + "0".repeat(24) }));
    assert.equal(r.code, 404); assert.equal(r.body.error, "case not found");
    assert.equal((await post(appealApi,
      appealBody({ discord_id: CLEAN, grounds: "because" }))).code, 400);
  });

  // ---- suppress / unsuppress / appeal decisions
  await t("suppress -> lookup no_reports; unsuppress -> flagged again", async () => {
    assert.equal((await admin({ action: "suppress", discord_id: FLAGGED })).code, 200);
    assert.equal((await getLookup(FLAGGED)).body.verdict, "no_reports");
    assert.equal((await admin({ action: "unsuppress", discord_id: FLAGGED })).code, 200);
    assert.equal((await getLookup(FLAGGED)).body.verdict, "flagged");
    assert.equal((await admin({ action: "suppress", discord_id: CLEAN })).code, 404);
    assert.equal((await admin({ action: "suppress", discord_id: "nope" })).code, 400);
  });
  await t("appeal denied -> flagged, markers cleared; re-decide -> 409", async () => {
    const r = await admin({ action: "appeal_decide", case_id: appeal1,
      decision: "denied", note: "evidence ties ID to the act" });
    assert.equal(r.code, 200); assert.equal(r.body.status, "denied");
    const verdict = await store.getRecord("verdicts", FLAGGED);
    assert.equal(verdict.status, "flagged");
    assert.equal(verdict.appeal_pending, false); assert.equal(verdict.suppressed, false);
    assert.equal((await getLookup(FLAGGED)).body.verdict, "flagged");
    assert.equal((await admin({ action: "appeal_decide", case_id: appeal1,
      decision: "granted" })).code, 409);
    assert.equal((await admin({ action: "appeal_decide", case_id: appeal1,
      decision: "maybe" })).code, 400);
  });
  await t("appeal granted -> verdict removed, lookup no_reports", async () => {
    const a = await post(appealApi, appealBody({ discord_id: FLAGGED }));
    assert.equal(a.code, 201); appeal2 = a.body.case_id;
    const r = await admin({ action: "appeal_decide", case_id: appeal2, decision: "granted" });
    assert.equal(r.code, 200); assert.equal(r.body.status, "granted");
    assert.equal((await store.getRecord("verdicts", FLAGGED)).status, "removed");
    assert.equal((await getLookup(FLAGGED)).body.verdict, "no_reports");
  });

  // ---- reject + remove flows
  await t("reject pending report -> never public; approve/reject again -> 409", async () => {
    const rep = await post(reportApi,
      reportBody(REJECT_ID, "https://example.com/evidence/reject-xyz.png"));
    assert.equal(rep.code, 201);
    const r = await admin({ action: "reject", case_id: rep.body.case_id, note: "not proven" });
    assert.equal(r.code, 200); assert.equal(r.body.status, "rejected");
    assert.equal((await getLookup(REJECT_ID)).body.verdict, "no_reports");
    assert.equal((await admin({ action: "approve", case_id: rep.body.case_id,
      redacted_evidence_url: REDACTED, redaction_verified: true })).code, 409);
    assert.equal((await admin({ action: "reject", case_id: rep.body.case_id })).code, 409);
    assert.equal((await admin({ action: "reject",
      case_id: "rpt_" + "1".repeat(24) })).code, 404);
  });
  await t("remove flagged verdict -> no_reports; suppress removed -> 409", async () => {
    const rep = await post(reportApi,
      reportBody(REMOVE_ID, "https://example.com/evidence/remove-xyz.png"));
    await admin({ action: "approve", case_id: rep.body.case_id,
      redacted_evidence_url: REDACTED, redaction_verified: true });
    assert.equal((await getLookup(REMOVE_ID)).body.verdict, "flagged");
    assert.equal((await admin({ action: "remove", discord_id: REMOVE_ID })).code, 200);
    assert.equal((await getLookup(REMOVE_ID)).body.verdict, "no_reports");
    assert.equal((await admin({ action: "suppress", discord_id: REMOVE_ID })).code, 409);
    assert.equal((await admin({ action: "remove", discord_id: CLEAN })).code, 404);
  });

  // ---- appeal by case_id only
  await t("appeal by case_id only resolves discord_id; mismatched pair -> 404", async () => {
    const rep = await post(reportApi,
      reportBody(CASE_ONLY, "https://example.com/evidence/caseonly-xyz.png"));
    assert.equal(rep.code, 201);
    const r = await post(appealApi, appealBody({ case_id: rep.body.case_id }));
    assert.equal(r.code, 201);
    const listed = await admin({ action: "list_pending" });
    const appeal = listed.body.appeals.find((x) => x.case_id === r.body.case_id);
    assert.ok(appeal); assert.equal(appeal.discord_id, CASE_ONLY);
    assert.equal(appeal.report_case_id, rep.body.case_id);
    const mismatch = await post(appealApi,
      appealBody({ case_id: rep.body.case_id, discord_id: CLEAN }));
    assert.equal(mismatch.code, 404);
  });

  // ---- audit log: complete, no private detail
  await t("audit entries exist for mutations and contain no private strings", async () => {
    const r = await admin({ action: "audit", limit: 200 });
    assert.equal(r.code, 200); assert.ok(Array.isArray(r.body.entries));
    const actions = new Set(r.body.entries.map((e) => e.action));
    for (const a of ["report.submitted", "report.approved", "report.rejected",
      "appeal.submitted", "appeal.denied", "appeal.granted",
      "verdict.suppressed", "verdict.unsuppressed", "verdict.removed"])
      assert.ok(actions.has(a), "missing audit action " + a);
    const json = JSON.stringify(r.body.entries);
    for (const secret of [PRIVATE_DESC, REPORTER, PRIVATE_EXPL, APPELLANT, "original-xyz"])
      assert.ok(!json.includes(secret), "audit leaked: " + secret);
  });

  // ---- unconfigured store: 503 everywhere, never a fake verdict
  await t("unconfigured store -> 503 (lookup/report/appeal/admin), no fake clean", async () => {
    setStore(makeUnconfiguredStore());
    try {
      const look = await getLookup(FLAGGED);
      assert.equal(look.code, 503);
      assert.equal(look.body.error, "network store not configured");
      assert.match(look.body.detail, /KV_REST_API_URL/);
      assert.ok(!JSON.stringify(look.body).includes("no_reports"));
      assert.equal((await post(reportApi, reportBody(CLEAN))).code, 503);
      assert.equal((await post(appealApi, appealBody({ discord_id: CLEAN }))).code, 503);
      assert.equal((await admin({ action: "list_pending" })).code, 503);
      assert.equal((await post(lookupApi, { ids: [CLEAN] })).code, 503);
    } finally { setStore(store); }
  });

  // ---- rate limits (last: they exhaust buckets for their IPs)
  await t("lookup rate limit: 60/min/IP then 429 {error: rate limited}", async () => {
    let last;
    for (let i = 0; i < 61; i++) last = await getLookup(CLEAN, "10.8.0.1");
    assert.equal(last.code, 429); assert.equal(last.body.error, "rate limited");
  });
  await t("admin rate limit checked before auth: guessing throttled at 30/min", async () => {
    let first, last;
    for (let i = 0; i < 31; i++) {
      last = await admin({ action: "list_pending" }, {}, "10.8.0.2");
      if (i === 0) first = last;
    }
    assert.equal(first.code, 401); assert.equal(last.code, 429);
  });
  await t("report rate limit: 5/hour/IP then 429", async () => {
    let last;
    for (let i = 0; i < 6; i++) last = await post(reportApi, {}, {}, "10.8.0.3");
    assert.equal(last.code, 429);
  });

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();
