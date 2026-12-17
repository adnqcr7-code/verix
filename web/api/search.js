// Public account-search API. Read-only, no auth (by design — it only ever
// returns whitelisted public registry fields, see lib/registry.js).
"use strict";
const { search, searchLive } = require("../lib/registry");
const { apiHeaders, rateLimit, clientIp } = require("../lib/security");

module.exports = async (req, res) => {
  apiHeaders(res);
  try {
    if (req.method !== "GET") return res.status(405).json({ error: "GET only" });
    if (!rateLimit(`search:${clientIp(req)}`, 60, 60000))
      return res.status(429).json({ error: "rate limited" });
    const q = new URL(req.url, "https://x").searchParams.get("q") || "";
    if (q.length > 200) return res.status(400).json({ error: "query too long" });
    const result = search(q);
    if (!result.discord_id) return res.status(200).json(result);
    const live = await searchLive(q);
    return res.status(live.verdict === "unavailable" ? 503 : 200).json(live);
  } catch (err) {
    console.error("search error:", err && err.name);
    if (!res.writableEnded) return res.status(500).json({ error: "internal error" });
  }
};
