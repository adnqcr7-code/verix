// VERIX Network v1 — report intake. POST /api/v1/report
// A report is PRIVATE and pending: it does not flag the account and is
// not publicly visible in any form. Only a human reviewer approving it
// with verified redacted evidence (api/v1/admin.js) publishes a verdict.
// See verix-teams/database/DESIGN.md.
"use strict";
const {verify,mac}=require("../../lib/identity");
const localKey=require("crypto").randomBytes(32);
const { createStore } = require("../../lib/store");
const net = require("../../lib/network");
const { apiHeaders, rateLimit, clientIp } = require("../../lib/security");
const { readGuardedBody } = require("../../lib/request-guard");
const { sendError, storeUnavailable, isStoreUnconfigured } =
  require("../../lib/http");

// Store resolution: lazily createStore() per request (env may change
// between requests / in tests), unless a test injected one via
// handler.__setStoreForTest(store). Pass null there to clear the override.
let testStore = null;
function getStore() {
  return testStore || createStore();
}

const NOTE =
  "Report received. It is NOT public and does not flag the account unless a human reviewer approves it with verified redacted evidence.";

// listRecords returns record objects; tolerate {record} wrappers defensively.
function unwrap(records) {
  if (!Array.isArray(records)) return [];
  return records.map((r) =>
    r && typeof r === "object" && r.record && typeof r.record === "object" ? r.record : r);
}

async function handler(req, res) {
  apiHeaders(res);
  try {
    if (req.method !== "POST") return sendError(res, 405, "POST only");
    const ip = clientIp(req);
    if (!rateLimit("v1report:" + ip, 5, 3600000))
      return sendError(res, 429, "rate limited");

    const body = await readGuardedBody(req, res);
    if (body === null) return; // response already sent

    const { ok, value, errors } = net.validateReportInput(body);
    if (!ok) return sendError(res, 400, "validation failed", { errors: errors || [] });

    const store = getStore();
    // Never pretend a report was saved when there is nowhere to save it.
    if (store && store.configured === false) return storeUnavailable(res);

    const reporter=verify(req,"session");
    const secret=process.env.VERIX_SESSION_SECRET || process.env.VERIX_ADMIN_TOKEN ||
      process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || localKey;
    const source=mac(secret,"ip:"+ip).slice(0,16);
    const wait=await store.limits.reserve(source,reporter,value.discord_id);
    if(wait){
      res.setHeader("Retry-After",String(wait));
      return sendError(res,429,"rate limited",{retry_after:wait});
    }

    // Duplicate guard: same account + same evidence already pending ->
    // hand back the existing case instead of queueing a second copy.
    if (value.evidence_url) {
      const existing = unwrap(await store.listRecords("reports")).find(
        (r) =>
          r &&
          r.status === "pending" &&
          r.discord_id === value.discord_id &&
          r.evidence_url &&
          r.evidence_url === value.evidence_url
      );
      if (existing)
        return res.status(200).json({
          ok: true,
          case_id: existing.case_id,
          status: "pending",
          duplicate: true,
          note: NOTE,
        });
    }

    const now = new Date().toISOString();
    const caseId = net.newCaseId("rpt");
    const record = {
      ...value,
      triage: await require("../../lib/triage").triage(value.description),
      case_id: caseId,
      status: "pending",
      created_at: now,
      updated_at: now,
      // Abuse triage only — never store the raw IP.
      source_ip_hash: source,
      ...(reporter?{reporter_key:reporter}:{}),
    };
    await store.putRecord("reports", caseId, record);
    await store.appendAudit(
      net.auditEntry("system", "report.submitted", caseId, {
        discord_id: value.discord_id,
        reason_category: value.reason_category,
      })
    );
    return res.status(201).json({ ok: true, case_id: caseId, status: "pending", note: NOTE });
  } catch (err) {
    if (isStoreUnconfigured(err)) return storeUnavailable(res);
    console.error("v1 report error:", err && err.name);
    if (!res.writableEnded) return sendError(res, 500, "internal error");
  }
}

module.exports = handler;
module.exports.config = { api: { bodyParser: false } };
module.exports.__setStoreForTest = (store) => { testStore = store || null; };
