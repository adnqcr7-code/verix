// VERIX Network v1 — public flagged-account lookup.
//   GET  /api/v1/lookup?id=<discord_id>   single lookup
//   POST /api/v1/lookup  { ids: [...] }   batch lookup (1..100)
// Public and read-only by design: responses are the whitelisted verdict
// shape from lib/network.js (lookupOne). Under-review / removed /
// suppressed accounts are indistinguishable from never-reported.
// If the store is unconfigured/down we return 503 — never a fake
// "no_reports", which would read as a false "clean".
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

const INVALID_ID_DETAIL =
  "17-19 digit Discord user ID required; usernames are not searchable";

async function handler(req, res) {
  apiHeaders(res);
  try {
    const ip = clientIp(req);

    if (req.method === "GET") {
      if (!rateLimit("v1lookup:" + ip, 60, 60000))
        return sendError(res, 429, "rate limited");
      const id = new URL(req.url, "https://x").searchParams.get("id");
      if (!net.isValidDiscordId(id))
        return sendError(res, 400, "invalid discord_id", { detail: INVALID_ID_DETAIL });
      const store = getStore();
      if (store && store.configured === false) return storeUnavailable(res);
      return res.status(200).json(await net.lookupOne(store, id));
    }

    if (req.method === "POST") {
      // Separate bucket from single lookup: a batch is up to 100 lookups.
      if (!rateLimit("v1lookup-batch:" + ip, 20, 60000))
        return sendError(res, 429, "rate limited");
      const body = await readGuardedBody(req, res);
      if (body === null) return; // response already sent
      const ids = body.ids;
      if (!Array.isArray(ids) || ids.length < 1 || ids.length > 100)
        return sendError(res, 400, "invalid ids", {
          detail: "ids must be an array of 1 to 100 Discord user IDs",
        });
      const store = getStore();
      if (store && store.configured === false) return storeUnavailable(res);

      // Dedupe preserving first-seen order (invalid entries included).
      const seen = new Set();
      const unique = [];
      for (const entry of ids) {
        const key = typeof entry + ":" + JSON.stringify(entry);
        if (seen.has(key)) continue;
        seen.add(key);
        unique.push(entry);
      }

      const results = [];
      for (const entry of unique) {
        // Invalid entries fail in-place, not the whole batch.
        if (!net.isValidDiscordId(entry)) {
          results.push({
            discord_id: typeof entry === "string" ? entry : null,
            verdict: "invalid_id",
          });
        } else {
          results.push(await net.lookupOne(store, entry));
        }
      }
      return res.status(200).json({ results, count: results.length });
    }

    return sendError(res, 405, "GET or POST only");
  } catch (err) {
    if (isStoreUnconfigured(err)) return storeUnavailable(res);
    if (err && err.code === "INVALID_ID")
      return sendError(res, 400, "invalid discord_id", { detail: INVALID_ID_DETAIL });
    console.error("v1 lookup error:", err && err.name);
    if (!res.writableEnded) return sendError(res, 500, "internal error");
  }
}

module.exports = handler;
module.exports.config = { api: { bodyParser: false } };
module.exports.__setStoreForTest = (store) => { testStore = store || null; };
