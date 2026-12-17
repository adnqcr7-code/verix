// VERIX Network v1 — appeal intake. POST /api/v1/appeal
// Anyone may appeal by discord_id and/or report case_id. The response
// NEVER confirms or denies whether the ID is currently flagged (no
// oracle): the same shape comes back either way. Filing an appeal marks
// a flagged verdict appeal_pending but publication continues —
// suppression for credible not-me / compromised claims is a separate
// admin decision (api/v1/admin.js). SLA: ack <=72h, decision <=14d.
"use strict";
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

const HOUR_MS = 3600000;

async function handler(req, res) {
  apiHeaders(res);
  try {
    if (req.method !== "POST") return sendError(res, 405, "POST only");
    if (!rateLimit("v1appeal:" + clientIp(req), 5, 3600000))
      return sendError(res, 429, "rate limited");

    const body = await readGuardedBody(req, res);
    if (body === null) return; // response already sent

    const { ok, value, errors } = net.validateAppealInput(body);
    if (!ok) return sendError(res, 400, "validation failed", { errors: errors || [] });

    const store = getStore();
    if (store && store.configured === false) return storeUnavailable(res);

    // Resolve the account: from the body, or via the report case_id.
    // A case_id that is unknown — or that belongs to a different ID than
    // the one given — is a plain 404, so this endpoint can't be used to
    // probe which cases exist for whom.
    let discordId = value.discord_id || null;
    if (value.case_id) {
      const report = await store.getRecord("reports", value.case_id);
      if (!report || (discordId && report.discord_id !== discordId))
        return sendError(res, 404, "case not found");
      discordId = report.discord_id;
    }
    if (!discordId) return sendError(res, 400, "validation failed", {
      errors: ["discord_id or case_id required"],
    });

    const now = new Date();
    const caseId = net.newCaseId("apl");
    const record = {
      case_id: caseId,
      discord_id: discordId,
      report_case_id: value.case_id || null,
      grounds: value.grounds,
      explanation: value.explanation,
      contact: value.contact,
      status: "open",
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
      ack_due_at: new Date(now.getTime() + 72 * HOUR_MS).toISOString(),
      decision_due_at: new Date(now.getTime() + 14 * 24 * HOUR_MS).toISOString(),
    };
    await store.putRecord("appeals", caseId, record);

    // Mark a flagged verdict appeal-pending; it stays published until an
    // admin suppresses it or the appeal is granted.
    const verdict = await store.getRecord("verdicts", discordId);
    if (verdict && verdict.status === "flagged") {
      verdict.appeal_pending = true;
      verdict.updated_at = now.toISOString();
      await store.putRecord("verdicts", discordId, verdict);
    }

    await store.appendAudit(
      net.auditEntry("system", "appeal.submitted", caseId, {
        discord_id: discordId,
        grounds: value.grounds,
      })
    );
    return res.status(201).json({
      ok: true,
      case_id: caseId,
      status: "open",
      ack_due_at: record.ack_due_at,
      decision_due_at: record.decision_due_at,
      note: "Appeal received. A human reviews it; acknowledgement within 72 hours, decision within 14 days.",
    });
  } catch (err) {
    if (isStoreUnconfigured(err)) return storeUnavailable(res);
    console.error("v1 appeal error:", err && err.name);
    if (!res.writableEnded) return sendError(res, 500, "internal error");
  }
}

module.exports = handler;
module.exports.config = { api: { bodyParser: false } };
module.exports.__setStoreForTest = (store) => { testStore = store || null; };
