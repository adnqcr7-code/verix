"use strict";

const crypto = require("node:crypto");
const { safeHttpsUrl } = require("./security");

const REASON_CATEGORIES = Object.freeze([
  "phishing", "malware", "impersonation", "fake_giveaway", "account_theft",
  "payment_scam", "qr_scam", "other",
]);
const APPEAL_GROUNDS = Object.freeze([
  "not_me", "account_compromised", "evidence_wrong", "reformed", "other",
]);

function isValidDiscordId(id) {
  if (typeof id !== "string" || !/^[1-9]\d{16,18}$/.test(id)) return false;
  // Discord snowflakes encode UTC milliseconds since 2015 in the upper bits.
  return (BigInt(id) >> 22n) + 1420070400000n <= BigInt(Date.now() + 86400000);
}

function newCaseId(prefix) {
  if (prefix !== "rpt" && prefix !== "apl") throw new TypeError("Invalid case type");
  return prefix + "_" + crypto.randomBytes(12).toString("hex");
}

function isCaseId(id, prefix) {
  return typeof id === "string" && /^(rpt|apl)_[0-9a-f]{24}$/.test(id) &&
    (prefix === undefined || id.slice(0, 3) === prefix);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// Only ever construct records from explicitly permitted keys. Keep identifiers
// and enum values exact. Strip control and directional override characters from prose.
function intake(input, fields) {
  const errors = [];
  const value = {};
  const body = isObject(input) ? input : {};
  if (body !== input) errors.push("Expected a JSON object");
  for (const key of Object.keys(body)) {
    if (!Object.hasOwn(fields, key)) {
      errors.push(/^[a-z_]{1,40}$/.test(key) ? "Unknown field: " + key : "Unknown field");
      break;
    }
  }
  for (const [key, limits] of Object.entries(fields)) {
    const raw = Object.hasOwn(body, key) ? body[key] : null;
    value[key] = null;
    if (raw == null || raw === "") continue;
    if (typeof raw !== "string") {
      errors.push(key + " must be text");
      continue;
    }
    if (!limits) {
      value[key] = raw;
      continue;
    }
    const clean = raw.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, " ").trim();
    const [min, max] = limits;
    if (clean.length < min || clean.length > max) {
      errors.push(key + " must be " + min + "–" + max + " characters");
    } else {
      value[key] = clean;
    }
  }
  return { errors, value };
}

const {sensitive}=require("../public/report-checks");
function validateReportInput(input) {
  const { errors, value } = intake(input, {
    ...(isObject(input) && Object.hasOwn(input,"perspective") ? {perspective:null} : {}),
    discord_id: null, reason_category: null, description: [20, 2000],
    evidence_url: null, evidence_note: [20, 2000],
    reporter_contact: [3, 254], username_at_report: null,
  });
  if (!isValidDiscordId(value.discord_id))
    errors.push("A valid discord_id is required. A username alone cannot identify an account.");
  if (!REASON_CATEGORIES.includes(value.reason_category)) errors.push("Invalid reason_category");
  if (value.perspective && !["recipient","witness","moderator"].includes(value.perspective))
    errors.push("Invalid report perspective");
  if ([value.description,value.evidence_note,value.evidence_url,value.reporter_contact,value.username_at_report].some(sensitive))
    errors.push("Remove passwords, codes and private access links before sending.");
  if (!value.description) errors.push("A description is required");
  if (value.username_at_report && !validUsername(value.username_at_report))
    errors.push("Invalid username_at_report");
  if (value.evidence_url) {
    value.evidence_url = value.evidence_url.length <= 2048 && safeHttpsUrl(value.evidence_url);
    if (!value.evidence_url) errors.push("Invalid HTTPS evidence URL");
  } else if (!value.evidence_note) {
    errors.push("Supporting evidence is required (evidence_url or evidence_note)");
  }
  return errors.length ? { ok: false, errors } : { ok: true, value };
}

function validateAppealInput(input) {
  const { errors, value } = intake(input, {
    discord_id: null, case_id: null, grounds: null,
    explanation: [20, 2000], contact: [3, 254],
  });
  if (!value.discord_id && !value.case_id) errors.push("discord_id or case_id required");
  if (value.discord_id && !isValidDiscordId(value.discord_id)) errors.push("Invalid discord_id");
  if (value.case_id && !isCaseId(value.case_id, "rpt")) errors.push("Invalid case_id");
  if (!APPEAL_GROUNDS.includes(value.grounds)) errors.push("Invalid grounds");
  if (!value.explanation) errors.push("An explanation is required");
  return errors.length ? { ok: false, errors } : { ok: true, value };
}

function validUsername(name) {
  return typeof name === "string" && /^[a-zA-Z0-9_.]{2,32}$/.test(name);
}

function publicVerdict(record) {
  if (record?.status !== "flagged" || record.suppressed !== false ||
      !isValidDiscordId(record.discord_id) || !REASON_CATEGORIES.includes(record.reason_category) ||
      typeof record.date !== "string" || !/^\d{4}-\d\d-\d\d$/.test(record.date)) return null;
  const result = {
    discord_id: record.discord_id,
    verdict: "flagged",
    source: "VERIX Network",
    reason_category: record.reason_category,
    date: record.date,
    evidence_url: record.redaction_verified === true ? safeHttpsUrl(record.evidence_url) : null,
    appeal_pending: record.appeal_pending === true,
    appeal_url: "/appeal.html",
  };
  if (validUsername(record.username_at_report)) result.username_at_report = record.username_at_report;
  return result;
}

function noReportsResult(id) {
  return {
    discord_id: id,
    verdict: "no_reports",
    note: "No published reports found. This is not a guarantee of safety.",
  };
}

async function lookupOne(store, id) {
  if (!isValidDiscordId(id))
    throw Object.assign(new Error("Invalid Discord ID"), { code: "INVALID_ID" });
  const record = await store.getRecord("verdicts", id);
  if (record && record.discord_id !== id) throw new Error("Verdict ID mismatch");
  return publicVerdict(record) || noReportsResult(id);
}

function adminAuthorized(req, env = process.env) {
  const secret = env.VERIX_ADMIN_TOKEN;
  if (typeof secret !== "string" || secret.length < 32 || /\s/.test(secret)) return false;
  const headers = req?.headers || {};
  const auth = headers.authorization;
  let supplied = headers["x-verix-admin-token"];
  if (auth !== undefined) {
    if (supplied !== undefined || typeof auth !== "string" || !auth.startsWith("Bearer ")) return false;
    supplied = auth.slice(7);
  }
  if (typeof supplied !== "string") return false;
  const digest = text => crypto.createHash("sha256").update(text).digest();
  return crypto.timingSafeEqual(digest(secret), digest(supplied));
}

const privateField = /contact|description|explanation|evidence|note|token|secret|password|email|username|authorization|ip_hash|__proto__|constructor|prototype/i;
function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (!isObject(value)) return value;
  return Object.fromEntries(Object.entries(value)
    .filter(([key]) => !privateField.test(key))
    .map(([key, child]) => [key, redact(child)]));
}

function auditEntry(actor, action, subject, detail = {}) {
  if (!["system", "admin"].includes(actor) || !isObject(detail))
    throw new TypeError("Invalid audit entry");
  return { at: new Date().toISOString(), actor, action, subject, detail: redact(detail) };
}

module.exports = {
  REASON_CATEGORIES, APPEAL_GROUNDS, isValidDiscordId, validateReportInput,
  validateAppealInput, newCaseId, isCaseId, publicVerdict, noReportsResult,
  lookupOne, adminAuthorized, auditEntry,
};
