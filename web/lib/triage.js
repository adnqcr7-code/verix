"use strict";

// Derive private review hints on intake. Never promote a report to a verdict.
async function triage(description) {
  const { analyze } = await import("../public/engine.mjs");
  const { score, signals } = analyze(description);
  return { score, signals };
}

function reviewQueue(reports) {
  const counts = new Map();
  for (const { discord_id } of reports)
    counts.set(discord_id, (counts.get(discord_id) || 0) + 1);
  // Repeated claims can be coordinated. Show counts without boosting priority.
  return reports.map(r => ({ ...r, pending_for_id: counts.get(r.discord_id) }))
    .sort((a, b) => (b.triage?.score || 0) - (a.triage?.score || 0));
}

module.exports = { triage, reviewQueue };
