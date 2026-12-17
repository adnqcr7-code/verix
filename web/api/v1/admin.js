// VERIX Network v1 — admin / reviewer actions. POST /api/v1/admin
// Auth: net.adminAuthorized(req) against VERIX_ADMIN_TOKEN (see
// lib/network.js); fails closed when the token env var is unset.
// Rate-limited BEFORE auth so token guessing is throttled.
// This is the ONLY path that publishes a verdict, and it hard-requires
// verified redacted evidence: no public flag on unredacted evidence
// (verix-teams/database/DESIGN.md). Every mutation is audit-logged with
// no private detail (no description / contact / explanation / notes).
"use strict";
const { createStore } = require("../../lib/store");
const net = require("../../lib/network");
const { apiHeaders, rateLimit, clientIp, safeHttpsUrl } = require("../../lib/security");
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

const ACTIONS = new Set([
  "list_pending", "approve", "reject", "remove",
  "suppress", "unsuppress", "appeal_decide", "audit",
]);

// listRecords returns record objects; tolerate {record} wrappers defensively.
function unwrap(records) {
  if (!Array.isArray(records)) return [];
  return records.map((r) =>
    r && typeof r === "object" && r.record && typeof r.record === "object" ? r.record : r);
}
function newestFirst(records) {
  return records
    .filter((r) => r && typeof r === "object")
    .sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")))
    .slice(0, 200);
}
const noteOf = (body) =>
  typeof body.note === "string" && body.note ? body.note.slice(0, 1000) : null;

async function audit(store, action, subject, detail) {
  await store.appendAudit(net.auditEntry("admin", action, subject, detail || {}));
}

async function handler(req, res) {
  apiHeaders(res);
  try {
    if (req.method !== "POST") return sendError(res, 405, "POST only");
    // Throttle before auth: unauthenticated guessing counts too.
    if (!rateLimit("v1admin:" + clientIp(req), 30, 60000))
      return sendError(res, 429, "rate limited");
    if (!net.adminAuthorized(req)) return sendError(res, 401, "unauthorized");

    const body = await readGuardedBody(req, res);
    if (body === null) return; // response already sent
    const action = body.action;
    if (typeof action !== "string" || !ACTIONS.has(action))
      return sendError(res, 400, "unknown action");

    const store = getStore();
    if (store && store.configured === false) return storeUnavailable(res);
    const now = new Date().toISOString();

    if (action === "list_pending") {
      // Admin sees private fields — that is the point of review.
      const reports = newestFirst(
        unwrap(await store.listRecords("reports")).filter((r) => r.status === "pending"));
      const appeals = newestFirst(
        unwrap(await store.listRecords("appeals")).filter((r) => r.status === "open"));
      return res.status(200).json({ reports: require("../../lib/triage").reviewQueue(reports), appeals });
    }

    if (action === "audit") {
      const raw = Number(body.limit);
      const limit = Number.isFinite(raw) && raw > 0 ? Math.min(Math.floor(raw), 500) : 100;
      const entries = await store.listAudit(limit);
      return res.status(200).json({ entries: Array.isArray(entries) ? entries : [] });
    }

    if (action === "approve" || action === "reject") {
      const caseId = body.case_id;
      const report =
        typeof caseId === "string" ? await store.getRecord("reports", caseId) : null;
      if (!report) return sendError(res, 404, "report not found");
      if (report.status !== "pending") return sendError(res, 409, "report not pending");

      if (action === "reject") {
        if(body.confirm_abuse===true){
          if(!noteOf(body)||noteOf(body).trim().length<12)
            return sendError(res,400,"Explain the confirmed abuse before pausing reports");
          await store.limits.pause(report);
          report.abuse_confirmed=true;
          await audit(store,"report.abuse_pause",caseId,{signed_in:!!report.reporter_key});
        }
        report.status = "rejected";
        report.decided_at = now;
        report.updated_at = now;
        report.decision_note = noteOf(body);
        await store.putRecord("reports", caseId, report);
        await audit(store, "report.rejected", caseId, { discord_id: report.discord_id });
        return res.status(200).json({ ok: true, case_id: caseId, status: "rejected" });
      }

      // approve — DESIGN.md hard rule: verified redacted evidence or no flag.
      const evidenceUrl = safeHttpsUrl(body.redacted_evidence_url);
      if (body.redaction_verified !== true || !evidenceUrl)
        return sendError(res, 422, "verified redacted evidence required to publish");

      const existing = await store.getRecord("verdicts", report.discord_id);
      const verdict = {
        discord_id: report.discord_id,
        status: "flagged",
        suppressed: false,
        appeal_pending: false,
        reason_category: report.reason_category,
        date: now.slice(0, 10), // YYYY-MM-DD (UTC)
        evidence_url: evidenceUrl,
        redaction_verified: true,
        username_at_report: report.username_at_report || null,
        source: "VERIX Network",
        case_id: caseId,
        created_at: (existing && existing.created_at) || now,
        updated_at: now,
      };
      await store.putRecord("verdicts", report.discord_id, verdict);
      report.status = "approved";
      report.decided_at = now;
      report.updated_at = now;
      await store.putRecord("reports", caseId, report);
      await audit(store, "report.approved", caseId, {
        discord_id: report.discord_id,
        reason_category: report.reason_category,
      });
      return res.status(200).json({
        ok: true, case_id: caseId, discord_id: report.discord_id, status: "flagged",
      });
    }

    if (action === "remove" || action === "suppress" || action === "unsuppress") {
      const discordId = body.discord_id;
      if (!net.isValidDiscordId(discordId))
        return sendError(res, 400, "invalid discord_id");
      const verdict = await store.getRecord("verdicts", discordId);
      if (!verdict) return sendError(res, 404, "verdict not found");

      if (action === "remove") {
        // Publicly indistinguishable from never-reported from here on.
        verdict.status = "removed";
        verdict.suppressed = false;
        verdict.appeal_pending = false;
        verdict.updated_at = now;
        await store.putRecord("verdicts", discordId, verdict);
        await audit(store, "verdict.removed", discordId, { case_id: verdict.case_id || null });
        return res.status(200).json({ ok: true, discord_id: discordId, status: "removed" });
      }
      // suppress / unsuppress only make sense on a live flag.
      if (verdict.status !== "flagged")
        return sendError(res, 409, "verdict not flagged");
      verdict.suppressed = action === "suppress";
      verdict.updated_at = now;
      await store.putRecord("verdicts", discordId, verdict);
      await audit(store, action === "suppress" ? "verdict.suppressed" : "verdict.unsuppressed",
        discordId, { case_id: verdict.case_id || null });
      return res.status(200).json({
        ok: true, discord_id: discordId, status: "flagged", suppressed: verdict.suppressed,
      });
    }

    if (action === "appeal_decide") {
      const decision = body.decision;
      if (decision !== "granted" && decision !== "denied")
        return sendError(res, 400, "invalid decision");
      const caseId = body.case_id;
      const appeal =
        typeof caseId === "string" ? await store.getRecord("appeals", caseId) : null;
      if (!appeal) return sendError(res, 404, "appeal not found");
      if (appeal.status !== "open") return sendError(res, 409, "appeal not open");

      const verdict = await store.getRecord("verdicts", appeal.discord_id);
      if (verdict) {
        if (decision === "granted") verdict.status = "removed";
        // Granted: removed + unsuppressed. Denied: flag stands, back to
        // fully public. Either way the pending marker clears.
        verdict.suppressed = false;
        verdict.appeal_pending = false;
        verdict.updated_at = now;
        await store.putRecord("verdicts", appeal.discord_id, verdict);
      }
      appeal.status = decision;
      appeal.decided_at = now;
      appeal.updated_at = now;
      appeal.decision_note = noteOf(body);
      await store.putRecord("appeals", caseId, appeal);
      await audit(store, "appeal." + decision, caseId, { discord_id: appeal.discord_id });
      return res.status(200).json({
        ok: true, case_id: caseId, discord_id: appeal.discord_id, status: decision,
      });
    }

    return sendError(res, 400, "unknown action"); // unreachable: ACTIONS checked above
  } catch (err) {
    if (isStoreUnconfigured(err)) return storeUnavailable(res);
    console.error("v1 admin error:", err && err.name);
    if (!res.writableEnded) return sendError(res, 500, "internal error");
  }
}

module.exports = handler;
module.exports.config = { api: { bodyParser: false } };
module.exports.__setStoreForTest = (store) => { testStore = store || null; };
