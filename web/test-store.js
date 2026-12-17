"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { createStore } = require("./lib/store");
const memory = { VERIX_ALLOW_MEMORY_STORE: "1" };
const redis = { KV_REST_API_URL: "https://redis.example", KV_REST_API_TOKEN: "private" };

test("production and incomplete configuration never fall back to volatile data", () => {
  for (const config of [{ NODE_ENV: "production" }, { VERCEL_ENV: "production" },
    { KV_REST_API_TOKEN: "private" }, { ...redis, KV_REST_API_URL: "http://redis.example" }]) {
    assert.equal(createStore({ ...memory, ...config }).configured, false);
  }
});
test("memory store isolates reads, writes, collections and test environments", async () => {
  const db = createStore(memory);
  const entry = { detail: { x: 1 } };
  await db.putRecord("reports", "r", entry);
  entry.detail.x++;
  (await db.listRecords("reports"))[0].detail.x++;
  assert.equal((await db.getRecord("reports", "r")).detail.x, 1);
  assert.equal(await db.getRecord("appeals", "r"), null);
  assert.equal(await createStore(memory).getRecord("reports", "r"), null);
  for (let i = 0; i < 501; i++) await db.appendAudit({ i });
  const page = await db.listAudit(501);
  assert.equal(page.length, 500);
  assert.equal(page[0].i, 500);
});
test("Redis reads fail closed on corrupt records, transport and protocol errors", async () => {
  for (const payload of [{ result: "{" }, { error: "private" }, {}, null]) {
    let options;
    const db = createStore(redis, async (_, opts) => {
      options = opts;
      if (!payload) throw Error("private");
      return { ok: true, json: async () => payload };
    });
    await assert.rejects(db.getRecord("verdicts", "id"),
      e => e.code === "STORE_ERROR" && !e.message.includes("private"));
    assert.equal(options.redirect, "error");
    assert.ok(options.signal instanceof AbortSignal);
  }
});
