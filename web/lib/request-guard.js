// Defensive boundary for Network v1. Browser metadata supplements, never
// replaces, endpoint authentication, quotas and domain validation.
"use strict";

const forbidden = new Set(["__proto__", "constructor", "prototype"]);

function checkHeaders(headers) {
  const site = headers["sec-fetch-site"];
  const origin = headers.origin;
  if (site && site !== "same-origin" && site !== "none")
    return [403, "cross-origin request rejected"];
  if (origin !== undefined) {
    try {
      const url = new URL(origin);
      if (!["http:", "https:"].includes(url.protocol) || url.origin !== origin ||
          url.host !== String(headers.host || "").toLowerCase())
        return [403, "cross-origin request rejected"];
    } catch {
      return [403, "cross-origin request rejected"];
    }
  }

  // Preserve API clients that send raw JSON without browser headers.
  const type = headers["content-type"];
  if ((type !== undefined || site || origin) &&
      (typeof type !== "string" || type.split(";")[0].trim().toLowerCase() !== "application/json"))
    return [415, "expected application/json"];
  if (headers["content-encoding"] && headers["content-encoding"] !== "identity")
    return [415, "unsupported content encoding"];
  return null;
}

// The current API accepts flat objects and a single list of lookup IDs.
// Cap structural complexity before downstream normalization and logging.
function safeShape(value, depth = 0) {
  if (value === null || typeof value !== "object") return true;
  if (depth > 3) return false;
  const keys = Object.keys(value);
  if (keys.length > (Array.isArray(value) ? 128 : 32)) return false;
  return keys.every(key => !forbidden.has(key) && safeShape(value[key], depth + 1));
}

async function readGuardedBody(req, res) {
  const { readJsonBody, sendError } = require("./http");
  const failure = checkHeaders(req.headers || {});
  if (failure) {
    sendError(res, ...failure);
    return null;
  }
  const body = await readJsonBody(req, res);
  if (!safeShape(body)) {
    sendError(res, 400, "invalid JSON structure");
    return null;
  }
  return body;
}

module.exports = { readGuardedBody, checkHeaders, safeShape };
