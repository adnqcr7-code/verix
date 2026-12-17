"use strict";
const { safeHttpsUrl } = require("./security");

// Only explicit, reviewed entries can produce a public result. The default
// state when offline is unavailable, never a negative lookup.
function search(query, { entries } = {}) {
  const discord_id = typeof query === "string" ? query.trim() : "";
  if (!/^\d{17,19}$/.test(discord_id)) return { verdict: "need_id", flags: [] };
  const created = Number(BigInt(discord_id) >> 22n) + 1420070400000;
  const account_created = created <= Date.now() ? new Date(created).toISOString() : null;
  const result = { discord_id, account_created, flags: [], verdict: "unavailable" };
  if (!Array.isArray(entries)) return result;
  for (const entry of entries) {
    if (!entry || entry.status !== "flagged" || entry.discord_id !== discord_id) continue;
    const evidence_url = safeHttpsUrl(entry.evidence_url);
    const { reason, source, date } = entry;
    if (!evidence_url || ![reason, source, date].every(s => typeof s === "string" && s.trim())) continue;
    result.flags.push({ discord_id, reason, source, date, evidence_url });
  }
  result.verdict = result.flags.length ? "flagged" : "no_reports";
  return result;
}

async function searchLive(query) {
  const base = search(query);
  if (!base.discord_id) return base;
  try {
    const store = require("./store").createStore();
    if (!store || store.configured === false) return base;
    const record = await require("./network").lookupOne(store, base.discord_id);
    if (record.discord_id !== base.discord_id) return base;
    if (record.verdict === "no_reports") return search(query, { entries: [] });
    if (record.verdict !== "flagged") return base;
    const result = search(query, { entries: [{
      discord_id: record.discord_id, status: "flagged", source: "VERIX Network",
      reason: record.reason_category.replace(/_/g, " "), date: record.date,
      evidence_url: record.evidence_url,
    }] });
    if (!result.flags.length) return base;
    if (record.appeal_pending) result.notes = ["An appeal is pending review."];
    return result;
  } catch (err) {
    console.error("Registry unavailable:", err.name);
    return base;
  }
}
module.exports = { search, searchLive };
