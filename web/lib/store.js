"use strict";

const collections = ["reports", "appeals", "verdicts"];
function key(kind, id) {
  if (!collections.includes(kind) || (arguments.length > 1 &&
      (typeof id !== "string" || !id.trim() || id.length > 128)))
    throw new TypeError("Invalid collection or record ID");
  return "verix:" + kind;
}
function limit(n) {
  return Number.isFinite(n) ? Math.max(1, Math.min(500, Math.trunc(n))) : 100;
}
function unavailable() {
  async function fail() {
    throw Object.assign(new Error("Configure Upstash Redis with KV_REST_API_URL and KV_REST_API_TOKEN"),
      { code: "STORE_UNCONFIGURED" });
  }
  return { kind: "unconfigured", configured: false, getRecord: fail, putRecord: fail,
    listRecords: fail, appendAudit: fail, listAudit: fail };
}

function memoryStore() {
  const data = new Map(collections.map(name => [key(name), new Map()]));
  const audit = [];
  return {
    kind: "memory", configured: true,
    limits: require("./report-limits").limits(),
    async getRecord(kind, id) {
      return structuredClone(data.get(key(kind, id)).get(id) ?? null);
    },
    async putRecord(kind, id, record) {
      data.get(key(kind, id)).set(id, structuredClone(record));
      return record;
    },
    async listRecords(kind) {
      return structuredClone([...data.get(key(kind)).values()]);
    },
    async appendAudit(entry) {
      audit.unshift(structuredClone(entry));
      return entry;
    },
    async listAudit(n) { return structuredClone(audit.slice(0, limit(n))); },
  };
}

function storeError() {
  return Object.assign(new Error("Network store request failed"), { code: "STORE_ERROR" });
}
function decode(raw) {
  try {
    const record = JSON.parse(raw);
    if (record && typeof record === "object" && !Array.isArray(record)) return record;
  } catch { /* Do not disclose record content in errors. */ }
  throw storeError();
}
function redisStore(url, token, request) {
  async function command(...args) {
    try {
      const response = await request(url, {
        method: "POST",
        headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
        body: JSON.stringify(args),
        redirect: "error", signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) throw storeError();
      const { result, error } = await response.json();
      if (error || result === undefined) throw storeError();
      return result;
    } catch { throw storeError(); }
  }

  return {
    kind: "upstash", configured: true,
    limits: require("./report-limits").limits(command),
    async getRecord(kind, id) {
      const raw = await command("HGET", key(kind, id), id);
      // A corrupt verdict must never be mistaken for a clean lookup.
      return raw === null ? null : decode(raw);
    },
    async putRecord(kind, id, record) {
      const count = await command("HSET", key(kind, id), id, JSON.stringify(record));
      if (count !== 0 && count !== 1) throw storeError();
      return record;
    },
    async listRecords(kind) {
      const pairs = await command("HGETALL", key(kind));
      if (!Array.isArray(pairs) || pairs.length % 2) throw storeError();
      const records = [];
      for (let i = 1; i < pairs.length; i += 2) {
        try { records.push(decode(pairs[i])); }
        catch { /* Keep the rest of the review queue accessible. */ }
      }
      return records;
    },
    async appendAudit(entry) {
      const count = await command("LPUSH", "verix:audit", JSON.stringify(entry));
      if (!Number.isInteger(count) || count < 1) throw storeError();
      return entry;
    },
    async listAudit(n) {
      const records = await command("LRANGE", "verix:audit", 0, limit(n) - 1);
      if (!Array.isArray(records)) throw storeError();
      return records.map(decode);
    },
  };
}

// Only the default development environment shares state across API handlers.
let developmentStore;
function createStore(env = process.env, request = globalThis.fetch) {
  for (const prefix of ["KV_REST_API", "UPSTASH_REDIS_REST"]) {
    const endpoint = env[prefix + "_URL"];
    const token = env[prefix + "_TOKEN"];
    if (!endpoint && !token) continue;
    if (!token?.trim() || !endpoint) return unavailable();
    let url;
    try { url = new URL(endpoint); } catch { return unavailable(); }
    if (url.protocol !== "https:" || url.username || url.password ||
        url.pathname !== "/" || url.search || url.hash) return unavailable();
    return redisStore(url.origin, token, request);
  }
  if (env.VERIX_ALLOW_MEMORY_STORE === "1" && env.NODE_ENV !== "production" &&
      env.VERCEL_ENV !== "production") {
    if (env !== process.env) return memoryStore();
    return developmentStore ??= memoryStore();
  }
  return unavailable();
}
module.exports = { createStore };
