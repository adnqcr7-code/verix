"use strict";
const LIMIT = 16384;

function sendError(res, status, error, detail = {}) {
  return res.status(status).json({ error, ...detail });
}

async function readJsonBody(req, res) {
  function reject(status, message) {
    sendError(res, status, message);
    return null;
  }
  const oversized = () => reject(413, "body too large");
  if (Number(req.headers["content-length"]) > LIMIT) return oversized();
  try {
    let raw = req.body;
    if (raw === undefined) {
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        const bytes = Buffer.from(chunk);
        size += bytes.length;
        if (size > LIMIT) return oversized();
        chunks.push(bytes);
      }
      raw = Buffer.concat(chunks);
    }
    if (Buffer.isBuffer(raw)) raw = raw.toString("utf8");
    if (typeof raw !== "string") raw = JSON.stringify(raw);
    if (Buffer.byteLength(raw) > LIMIT) return oversized();
    const body = JSON.parse(raw);
    if (body && typeof body === "object" && !Array.isArray(body)) return body;
  } catch { /* Never echo private input. */ }
  return reject(400, "expected a JSON object");
}

module.exports = {
  readJsonBody, sendError,
  storeUnavailable: res => sendError(res, 503, "network store not configured", {detail: "Configure KV_REST_API_URL and KV_REST_API_TOKEN."}),
  isStoreUnconfigured: err => err?.code === "STORE_UNCONFIGURED",
};
