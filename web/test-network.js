// VERIX Network core-library tests. Run: node test-network.js
// Offline, synthetic data only. Stores are built from explicit env objects,
// never the real process.env, so a developer's shell can't change results.
"use strict";
const assert = require("assert");

let passed = 0, failed = 0;
async function t(name, fn) {
  try { await fn(); passed++; console.log("ok  -", name); }
  catch (e) { failed++; console.log("FAIL-", name, "::", e.message); }
}

const { createStore } = require("./lib/store");
const {
  REASON_CATEGORIES, APPEAL_GROUNDS, isValidDiscordId, validateReportInput,
  validateAppealInput, newCaseId, isCaseId, publicVerdict, noReportsResult,
  lookupOne, adminAuthorized, auditEntry,
} = require("./lib/network");

const ID = "803511102246789123"; // synthetic, snowflake-decodes to 2021
const ID2 = "1058897343283323456"; // synthetic 19-digit, decodes to 2022
const memoryStore = () => createStore({ VERIX_ALLOW_MEMORY_STORE: "1" });
const goodReport = {
  discord_id: ID,
  reason_category: "fake_giveaway",
  description: "DM'd a fake Nitro giveaway link to server members.",
  evidence_url: "https://example.com/evidence.png",
};

(async () => {
  // ---- discord id validation
  await t("valid ids accepted (18 and 19 digits)", async () => {
    assert.equal(isValidDiscordId(ID), true);
    assert.equal(isValidDiscordId(ID2), true);
  });
  await t("username / non-numeric / empty rejected", async () => {
    for (const bad of ["xX_free_nitro_Xx", "80351110224678912a", "", " 803511102246789123 ",
      null, undefined, {}, [], true])
      assert.equal(isValidDiscordId(bad), false, JSON.stringify(bad));
  });
  await t("number type rejected (snowflakes overflow JS numbers)", async () => {
    assert.equal(isValidDiscordId(803511102246789123), false);
    assert.equal(isValidDiscordId(BigInt(ID)), false);
  });
  await t("too short / too long rejected", async () => {
    assert.equal(isValidDiscordId("8035111022467891"), false); // 16
    assert.equal(isValidDiscordId("18035111022467891239"), false); // 20
  });
  await t("future snowflake rejected, tomorrow-ish accepted", async () => {
    const epoch = 1420070400000n;
    const mk = (ms) => ((BigInt(ms) - epoch) << 22n).toString();
    assert.equal(isValidDiscordId(mk(Date.now() + 30 * 86400000)), false);
    assert.equal(isValidDiscordId(mk(Date.now() - 86400000)), true);
  });
  await t("pre-2015 / leading-zero ids rejected", async () => {
    // A 17-19 digit id with no leading zero cannot decode before
    // 2015-01-28, so the only pre-2015 shapes are leading-zero strings.
    assert.equal(isValidDiscordId("00000000000000001"), false);
    assert.equal(isValidDiscordId("012345678901234567"), false);
  });

  // ---- report validation
  await t("report ok with evidence_url, value whitelisted + nulls filled", async () => {
    const r = validateReportInput({ ...goodReport, username_at_report: "nitro_giver",
      reporter_contact: "reporter@example.com" });
    assert.equal(r.ok, true, JSON.stringify(r.errors));
    assert.deepEqual(Object.keys(r.value).sort(),
      ["description", "discord_id", "evidence_note", "evidence_url",
       "reason_category", "reporter_contact", "username_at_report"]);
    assert.equal(r.value.evidence_note, null);
    assert.equal(r.value.evidence_url, "https://example.com/evidence.png");
  });
  await t("report ok with evidence_note instead of url", async () => {
    const { evidence_url, ...rest } = goodReport;
    const r = validateReportInput({ ...rest,
      evidence_note: "Screenshot held by reporter, ID visible in profile popup." });
    assert.equal(r.ok, true, JSON.stringify(r.errors));
    assert.equal(r.value.evidence_url, null);
    assert.ok(r.value.evidence_note.includes("Screenshot"));
  });
  await t("username-only report rejected with clear error", async () => {
    const { discord_id, ...rest } = goodReport;
    const r = validateReportInput({ ...rest, username_at_report: "nitro_giver" });
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => /discord_id is required/.test(e) && /username/.test(e)),
      JSON.stringify(r.errors));
  });
  await t("no evidence rejected", async () => {
    const { evidence_url, ...rest } = goodReport;
    const r = validateReportInput(rest);
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => /evidence is required/.test(e)));
    const short = validateReportInput({ ...rest, evidence_note: "trust me" });
    assert.equal(short.ok, false);
  });
  await t("http / javascript / credential evidence_url rejected", async () => {
    for (const url of ["http://example.com/ev.png", "javascript:alert(1)",
      "https://user:pass@example.com/ev.png", "data:image/png;base64,x", "//example.com/ev"])
      assert.equal(validateReportInput({ ...goodReport, evidence_url: url }).ok, false, url);
  });
  await t("unknown field rejected, private values never echoed in errors", async () => {
    const r = validateReportInput({ ...goodReport, victim_name: "innocent_person_42" });
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("victim_name")));
    assert.ok(!JSON.stringify(r.errors).includes("innocent_person_42"));
  });
  await t("bad category / missing category rejected", async () => {
    assert.equal(validateReportInput({ ...goodReport, reason_category: "being_rude" }).ok, false);
    const { reason_category, ...rest } = goodReport;
    assert.equal(validateReportInput(rest).ok, false);
    for (const c of REASON_CATEGORIES)
      assert.equal(validateReportInput({ ...goodReport, reason_category: c }).ok, true, c);
  });
  await t("oversized / undersized description rejected", async () => {
    assert.equal(validateReportInput({ ...goodReport, description: "x".repeat(2001) }).ok, false);
    assert.equal(validateReportInput({ ...goodReport, description: "scam" }).ok, false);
    assert.equal(validateReportInput({ ...goodReport, description: 42 }).ok, false);
  });
  await t("non-object bodies rejected, control chars stripped", async () => {
    for (const b of [null, [], "x", 42]) assert.equal(validateReportInput(b).ok, false);
    const r = validateReportInput({ ...goodReport,
      description: "Fake\u0000 giveaway\u0007 link sent to members." });
    assert.equal(r.ok, true);
    assert.ok(!/[\u0000-\u001f\u007f]/.test(r.value.description));
  });
  await t("numeric discord_id in report rejected", async () => {
    assert.equal(validateReportInput({ ...goodReport, discord_id: 803511102246789123 }).ok, false);
  });

  // ---- appeal validation
  await t("appeal ok by discord_id and by case_id", async () => {
    const a = validateAppealInput({ discord_id: ID, grounds: "account_compromised",
      explanation: "My account was hijacked that week; Discord restored it.",
      contact: "me@example.com" });
    assert.equal(a.ok, true, JSON.stringify(a.errors));
    assert.equal(a.value.case_id, null);
    const b = validateAppealInput({ case_id: newCaseId("rpt"), grounds: "not_me",
      explanation: "That screenshot shows a lookalike account, not mine." });
    assert.equal(b.ok, true, JSON.stringify(b.errors));
    assert.equal(b.value.discord_id, null);
    assert.equal(b.value.contact, null);
    for (const g of APPEAL_GROUNDS)
      assert.equal(validateAppealInput({ discord_id: ID, grounds: g,
        explanation: "Please review this decision again." }).ok, true, g);
  });
  await t("appeal needs id or case, valid grounds, real explanation", async () => {
    const base = { grounds: "not_me", explanation: "That was not my account at all." };
    assert.equal(validateAppealInput(base).ok, false);
    assert.equal(validateAppealInput({ ...base, discord_id: "nitro_giver" }).ok, false);
    assert.equal(validateAppealInput({ ...base, case_id: "rpt_xyz" }).ok, false);
    assert.equal(validateAppealInput({ ...base, discord_id: ID, grounds: "unfair" }).ok, false);
    assert.equal(validateAppealInput({ ...base, discord_id: ID, explanation: "no" }).ok, false);
    assert.equal(validateAppealInput({ ...base, discord_id: ID, extra: 1 }).ok, false);
  });

  // ---- case ids
  await t("case id format, prefix check, uniqueness", async () => {
    const seen = new Set();
    for (let i = 0; i < 200; i++) {
      const id = newCaseId(i % 2 ? "rpt" : "apl");
      assert.match(id, /^(rpt|apl)_[0-9a-f]{24}$/);
      assert.equal(isCaseId(id), true);
      assert.equal(isCaseId(id, id.slice(0, 3)), true);
      assert.equal(isCaseId(id, id.startsWith("rpt") ? "apl" : "rpt"), false);
      seen.add(id);
    }
    assert.equal(seen.size, 200);
    for (const bad of ["rpt_123", "rpt_" + "A".repeat(24), "xyz_" + "a".repeat(24),
      "rpt_" + "a".repeat(25), "", null, 42])
      assert.equal(isCaseId(bad), false, JSON.stringify(bad));
    assert.throws(() => newCaseId("xyz"));
  });

  // ---- public verdict whitelist
  const internal = {
    discord_id: ID, status: "flagged", suppressed: false, appeal_pending: true,
    reason_category: "fake_giveaway", date: "2026-12-01",
    evidence_url: "https://example.com/redacted.png", redaction_verified: true,
    username_at_report: "nitro_giver", source: "verix", case_id: newCaseId("rpt"),
    reporter_contact: "reporter@example.com", description: "victim_name was scammed",
    evidence_note: "private note", internal_notes: "do not publish",
  };
  await t("publicVerdict whitelists fields, private data absent", async () => {
    const v = publicVerdict(internal);
    assert.deepEqual(Object.keys(v).sort(),
      ["appeal_pending", "appeal_url", "date", "discord_id", "evidence_url",
       "reason_category", "source", "username_at_report", "verdict"]);
    assert.equal(v.verdict, "flagged");
    assert.equal(v.source, "VERIX Network");
    assert.equal(v.appeal_pending, true);
    assert.equal(v.evidence_url, "https://example.com/redacted.png");
    const json = JSON.stringify(v);
    for (const leak of ["reporter@example.com", "victim_name", "private note",
      "do not publish", internal.case_id])
      assert.ok(!json.includes(leak), leak);
  });
  await t("suppressed / removed / under-review -> null (indistinguishable)", async () => {
    assert.equal(publicVerdict({ ...internal, suppressed: true }), null);
    assert.equal(publicVerdict({ ...internal, status: "removed" }), null);
    assert.equal(publicVerdict({ ...internal, status: "under_review" }), null);
    assert.equal(publicVerdict(null), null);
    assert.equal(publicVerdict("flagged"), null);
  });
  await t("unverified redaction -> evidence_url null, verdict still flagged", async () => {
    for (const patch of [{ redaction_verified: false }, { redaction_verified: undefined },
      { evidence_url: "javascript:alert(1)" }, { evidence_url: "http://example.com/x.png" }]) {
      const v = publicVerdict({ ...internal, ...patch });
      assert.equal(v.verdict, "flagged");
      assert.equal(v.evidence_url, null, JSON.stringify(patch));
    }
  });
  await t("username_at_report omitted when absent", async () => {
    const { username_at_report, ...rest } = internal;
    assert.ok(!("username_at_report" in publicVerdict(rest)));
  });
  await t("noReports wording says not a guarantee", async () => {
    const r = noReportsResult(ID);
    assert.equal(r.verdict, "no_reports");
    assert.ok(r.note.includes("not a guarantee"), r.note);
    assert.equal(r.discord_id, ID);
  });

  // ---- lookupOne
  await t("lookupOne flagged / no_reports / suppressed via memory store", async () => {
    const store = memoryStore();
    await store.putRecord("verdicts", ID, internal);
    const hit = await lookupOne(store, ID);
    assert.equal(hit.verdict, "flagged");
    assert.equal(hit.discord_id, ID);
    assert.equal((await lookupOne(store, ID2)).verdict, "no_reports");
    await store.putRecord("verdicts", ID2, { ...internal, discord_id: ID2, suppressed: true });
    const suppressed = await lookupOne(store, ID2);
    assert.deepEqual(suppressed, noReportsResult(ID2));
  });
  await t("lookupOne invalid id throws INVALID_ID", async () => {
    await assert.rejects(lookupOne(memoryStore(), "nitro_giver"),
      (e) => e.code === "INVALID_ID");
    await assert.rejects(lookupOne(memoryStore(), 803511102246789123),
      (e) => e.code === "INVALID_ID");
  });

  // ---- store: unconfigured / memory / upstash stub
  await t("unconfigured store throws STORE_UNCONFIGURED naming provisioning", async () => {
    for (const env of [{}, { KV_REST_API_URL: "https://example.com" },
      { VERIX_ALLOW_MEMORY_STORE: "yes" }]) {
      const store = createStore(env);
      assert.equal(store.configured, false);
      assert.equal(store.kind, "unconfigured");
      await assert.rejects(store.getRecord("verdicts", ID),
        (e) => e.code === "STORE_UNCONFIGURED" && /Upstash Redis/.test(e.message) &&
          /KV_REST_API_URL/.test(e.message) && /KV_REST_API_TOKEN/.test(e.message));
      await assert.rejects(store.putRecord("reports", "rpt_x", {}),
        (e) => e.code === "STORE_UNCONFIGURED");
      await assert.rejects(store.listRecords("reports"),
        (e) => e.code === "STORE_UNCONFIGURED");
      await assert.rejects(store.appendAudit({}),
        (e) => e.code === "STORE_UNCONFIGURED");
      await assert.rejects(store.listAudit(),
        (e) => e.code === "STORE_UNCONFIGURED");
      await assert.rejects(lookupOne(store, ID),
        (e) => e.code === "STORE_UNCONFIGURED");
    }
  });
  await t("memory store CRUD, isolation, audit newest-first + limit cap", async () => {
    const store = memoryStore();
    assert.equal(store.configured, true);
    assert.equal(store.kind, "memory");
    assert.equal(await store.getRecord("reports", "rpt_missing"), null);
    const rec = { case_id: newCaseId("rpt"), discord_id: ID, status: "under_review" };
    assert.deepEqual(await store.putRecord("reports", rec.case_id, rec), rec);
    rec.status = "mutated-after-put";
    assert.equal((await store.getRecord("reports", rec.case_id)).status, "under_review");
    await store.putRecord("reports", newCaseId("rpt"), { discord_id: ID2 });
    assert.equal((await store.listRecords("reports")).length, 2);
    assert.deepEqual(await store.listRecords("appeals"), []);
    await assert.rejects(store.getRecord("users", ID));
    await assert.rejects(store.putRecord("reports", "", {}));
    for (let i = 0; i < 3; i++)
      await store.appendAudit(auditEntry("system", `test.event${i}`, ID, { i }));
    const audit = await store.listAudit();
    assert.deepEqual(audit.map((a) => a.action),
      ["test.event2", "test.event1", "test.event0"]);
    assert.equal((await store.listAudit(2)).length, 2);
    assert.equal((await store.listAudit(0)).length, 1); // clamped to >= 1
    assert.equal((await store.listAudit(99999)).length, 3); // clamped to <= 500
  });
  await t("upstash backend speaks REST commands, corrupt JSON skipped", async () => {
    const hashes = new Map(), lists = new Map(), calls = [];
    const fakeFetch = async (url, opts) => {
      calls.push({ url, opts });
      const [cmd, key, a, b] = JSON.parse(opts.body);
      let result = null;
      if (cmd === "HSET") { if (!hashes.has(key)) hashes.set(key, new Map());
        hashes.get(key).set(a, b); result = 1; }
      else if (cmd === "HGET") result = hashes.get(key)?.get(a) ?? null;
      else if (cmd === "HGETALL") result = [...(hashes.get(key) || new Map())].flat();
      else if (cmd === "LPUSH") { if (!lists.has(key)) lists.set(key, []);
        lists.get(key).unshift(a); result = lists.get(key).length; }
      else if (cmd === "LRANGE") result = (lists.get(key) || []).slice(a, b + 1);
      return { ok: true, status: 200, json: async () => ({ result }) };
    };
    const store = createStore(
      { KV_REST_API_URL: "https://kv.example.com/", KV_REST_API_TOKEN: "test-token" },
      fakeFetch);
    assert.equal(store.kind, "upstash");
    assert.equal(store.configured, true);
    await store.putRecord("verdicts", ID, internal);
    assert.equal((await store.getRecord("verdicts", ID)).discord_id, ID);
    assert.equal(await store.getRecord("verdicts", ID2), null);
    hashes.get("verix:verdicts").set("corrupt", "{not json");
    assert.equal((await store.listRecords("verdicts")).length, 1);
    await store.appendAudit(auditEntry("admin", "report.flagged", ID, {}));
    await store.appendAudit(auditEntry("admin", "report.removed", ID, {}));
    assert.deepEqual((await store.listAudit(10)).map((a) => a.action),
      ["report.removed", "report.flagged"]);
    const first = calls[0];
    assert.equal(first.url, "https://kv.example.com");
    assert.equal(first.opts.method, "POST");
    assert.equal(first.opts.headers.Authorization, "Bearer test-token");
    assert.deepEqual(JSON.parse(first.opts.body).slice(0, 3),
      ["HSET", "verix:verdicts", ID]);
    // Upstash-spelling env vars select the same backend.
    assert.equal(createStore({ UPSTASH_REDIS_REST_URL: "https://kv.example.com",
      UPSTASH_REDIS_REST_TOKEN: "t" }, fakeFetch).kind, "upstash");
    // Server error -> STORE_ERROR, token never in the message.
    const failing = createStore(
      { KV_REST_API_URL: "https://kv.example.com", KV_REST_API_TOKEN: "sekret-token" },
      async () => ({ ok: false, status: 401,
        json: async () => ({ error: "bad auth sekret-token" }) }));
    await assert.rejects(failing.getRecord("verdicts", ID),
      (e) => e.code === "STORE_ERROR" && !e.message.includes("sekret-token"));
  });

  // ---- admin auth
  await t("adminAuthorized correct / wrong / missing / short / array header", async () => {
    const token = "test-admin-token-0123456789abcdef"; // synthetic, 33 chars
    const env = { VERIX_ADMIN_TOKEN: token };
    const req = (headers) => ({ headers });
    assert.equal(adminAuthorized(req({ authorization: `Bearer ${token}` }), env), true);
    assert.equal(adminAuthorized(req({ "x-verix-admin-token": token }), env), true);
    assert.equal(adminAuthorized(req({ authorization: "Bearer wrong-token-wrong-token-wrong" }), env), false);
    assert.equal(adminAuthorized(req({ authorization: token }), env), false); // no Bearer
    assert.equal(adminAuthorized(req({}), env), false);
    assert.equal(adminAuthorized({}, env), false);
    assert.equal(adminAuthorized(null, env), false);
    assert.equal(adminAuthorized(req({ authorization: `Bearer ${token}` }), {}), false);
    assert.equal(adminAuthorized(req({ authorization: "Bearer short" }),
      { VERIX_ADMIN_TOKEN: "short" }), false);
    assert.equal(adminAuthorized(req({ authorization: [`Bearer ${token}`] }), env), false);
    assert.equal(adminAuthorized(req({ "x-verix-admin-token": [token] }), env), false);
  });

  // ---- audit entries
  await t("auditEntry strips private keys recursively, keeps safe detail", async () => {
    const entry = auditEntry("admin", "report.flagged", ID, {
      reason_category: "phishing",
      reporter_contact: "reporter@example.com",
      description: "victim_name was scammed",
      nested: { contact: "x@example.com", token: "abc", kept: 1,
        deeper: { explanation: "private", ok: true } },
      list: [{ password: "hunter2", kept: "yes" }],
    });
    assert.equal(entry.actor, "admin");
    assert.equal(entry.action, "report.flagged");
    assert.equal(entry.subject, ID);
    assert.ok(!Number.isNaN(Date.parse(entry.at)));
    assert.deepEqual(entry.detail, {
      reason_category: "phishing",
      nested: { kept: 1, deeper: { ok: true } },
      list: [{ kept: "yes" }],
    });
    assert.ok(!JSON.stringify(entry).includes("reporter@example.com"));
    assert.throws(() => auditEntry("reporter", "x", ID, {}));
    assert.throws(() => auditEntry("admin", "x", ID, "not-an-object"));
    assert.deepEqual(auditEntry("system", "store.boot", "verix").detail, {});
  });

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();
