// VERIX security regression tests. Run: node test-security.js
// Offline: feed fetch is stubbed. No real keys/tokens involved.
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const assert = require("assert");

let passed = 0, failed = 0;
async function t(name, fn) {
  try { await fn(); passed++; console.log("ok  -", name); }
  catch (e) { failed++; console.log("FAIL-", name, "::", e.message); }
}

// --- test keypair, installed as DISCORD_PUBLIC_KEY before requiring handler
const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const pubHex = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString("hex");
process.env.DISCORD_PUBLIC_KEY = pubHex;

const interactions = require("./api/interactions");
const searchApi = require("./api/search");
const { classify, __test: detectTest } = require("./lib/detect");
const { search, __test: regTest } = require("./lib/registry");
const { escapeDiscord, safeHttpsUrl, rateLimit } = require("./lib/security");

function mockRes() {
  return { headers: {}, code: null, body: null, writableEnded: false,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    status(c) { this.code = c; return this; },
    json(b) { this.body = b; this.writableEnded = true; return this; } };
}
function mockReq({ method = "POST", headers = {}, body = "", url = "/api/interactions", ip } = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  return { method, url, destroyed: false,
    headers: { ...(ip ? { "x-real-ip": ip } : {}), ...headers },
    destroy() { this.destroyed = true; },
    async *[Symbol.asyncIterator]() { if (buf.length) yield buf; } };
}
function signed(payloadObj, { ts = String(Math.floor(Date.now() / 1000)), signTs = null, key = privateKey } = {}) {
  const body = typeof payloadObj === "string" ? payloadObj : JSON.stringify(payloadObj);
  const sig = crypto.sign(null, Buffer.concat([Buffer.from(signTs ?? ts), Buffer.from(body)]), key).toString("hex");
  return { body, headers: { "x-signature-ed25519": sig, "x-signature-timestamp": ts } };
}
const call = async (req) => { const res = mockRes(); await interactions(req, res); return res; };

(async () => {
  // ---- signature verification / replay / type confusion
  await t("valid signed ping -> type 1", async () => {
    const { body, headers } = signed({ type: 1 });
    const r = await call(mockReq({ body, headers })); assert.equal(r.code, 200); assert.equal(r.body.type, 1);
  });
  await t("unsigned -> 401", async () => {
    const r = await call(mockReq({ body: '{"type":1}', ip: "10.0.0.1" })); assert.equal(r.code, 401);
  });
  await t("empty / short / non-hex / odd-length sig -> 401", async () => {
    for (const sig of ["", "ab", "zz".repeat(64), "a".repeat(127), "a".repeat(129), "ab".repeat(64) + " "]) {
      const r = await call(mockReq({ body: '{"type":1}', ip: "10.0.0.2",
        headers: { "x-signature-ed25519": sig, "x-signature-timestamp": String(Math.floor(Date.now()/1000)) } }));
      assert.equal(r.code, 401, JSON.stringify(sig));
    }
  });
  await t("wrong key sig -> 401", async () => {
    const other = crypto.generateKeyPairSync("ed25519").privateKey;
    const { body, headers } = signed({ type: 1 }, { key: other });
    assert.equal((await call(mockReq({ body, headers, ip: "10.0.0.3" }))).code, 401);
  });
  await t("tampered body after signing -> 401", async () => {
    const { headers } = signed({ type: 1 });
    assert.equal((await call(mockReq({ body: '{"type":2}', headers, ip: "10.0.0.4" }))).code, 401);
  });
  await t("stale timestamp (replay, -10min) -> 401 even with valid sig", async () => {
    const { body, headers } = signed({ type: 1 }, { ts: String(Math.floor(Date.now()/1000) - 600) });
    assert.equal((await call(mockReq({ body, headers, ip: "10.0.0.5" }))).code, 401);
  });
  await t("future timestamp (+10min) -> 401", async () => {
    const { body, headers } = signed({ type: 1 }, { ts: String(Math.floor(Date.now()/1000) + 600) });
    assert.equal((await call(mockReq({ body, headers, ip: "10.0.0.6" }))).code, 401);
  });
  await t("timestamp format tricks (1e9, +ts, spaces, decimal) -> 401", async () => {
    const now = Math.floor(Date.now() / 1000);
    for (const ts of [`${now}.0`, `+${now}`, ` ${now}`, `${now}e0`, "0x" + now.toString(16)]) {
      const { body, headers } = signed({ type: 1 }, { ts, signTs: ts });
      assert.equal((await call(mockReq({ body, headers, ip: "10.0.0.7" }))).code, 401, ts);
    }
  });
  await t("array/object header values -> 401 not crash", async () => {
    const r = await call(mockReq({ body: '{"type":1}', ip: "10.0.0.8",
      headers: { "x-signature-ed25519": ["a".repeat(128)], "x-signature-timestamp": {} } }));
    assert.equal(r.code, 401);
  });
  await t("missing/malformed DISCORD_PUBLIC_KEY fails closed", async () => {
    const { body, headers } = signed({ type: 1 });
    for (const v of ["", "zz", "abcd", pubHex.slice(0, 62)]) {
      process.env.DISCORD_PUBLIC_KEY = v;
      assert.equal((await call(mockReq({ body, headers, ip: "10.0.0.9" }))).code, 401, v);
    }
    process.env.DISCORD_PUBLIC_KEY = pubHex;
  });

  // ---- payload shape / size / methods
  await t("GET interactions -> 405", async () => {
    assert.equal((await call(mockReq({ method: "GET" }))).code, 405);
  });
  await t("oversized body -> 413 (streamed and declared)", async () => {
    const big = "x".repeat(70000);
    assert.equal((await call(mockReq({ body: big, ip: "10.0.1.1" }))).code, 413);
    assert.equal((await call(mockReq({ body: "{}", ip: "10.0.1.1",
      headers: { "content-length": "999999" } }))).code, 413);
  });
  await t("signed invalid JSON / null / array / string -> 400, no stack leak", async () => {
    for (const b of ["not json", "null", "[]", '"hi"', "42"]) {
      const { body, headers } = signed(b);
      const r = await call(mockReq({ body, headers }));
      assert.equal(r.code, 400, b); assert.ok(!JSON.stringify(r.body).match(/at \w+ \(|stack|node_modules/i));
    }
  });
  await t("signed hostile shapes (options not array, null option, object value) -> 200 safe", async () => {
    for (const payload of [
      { type: 2, data: { name: "check", options: "x" } },
      { type: 2, data: { name: "check", options: [null, { name: "text", value: { evil: 1 } }] } },
      { type: 2, data: null }, { type: 2, data: { name: 42 } }, { type: "1" },
    ]) {
      const { body, headers } = signed(payload);
      const r = await call(mockReq({ body, headers }));
      assert.equal(r.code, 200, JSON.stringify(payload));
    }
  });
  await t("prototype pollution payload does not pollute", async () => {
    const { body, headers } = signed('{"type":2,"__proto__":{"polluted":1},"data":{"name":"ping"}}');
    await call(mockReq({ body, headers }));
    assert.equal({}.polluted, undefined);
  });

  // ---- /check echo injection
  await t("/check: @everyone + markdown in domain cannot ping or linkify", async () => {
    const realFetch = global.fetch; global.fetch = async () => { throw new Error("offline"); };
    try {
      const payload = { type: 2, data: { name: "check", options: [
        { name: "text", value: "free nitro https://**discord**-gift.xyz/@everyone [click](https://evil.example)" }] } };
      const { body, headers } = signed(payload);
      const r = await call(mockReq({ body, headers }));
      assert.equal(r.code, 200);
      assert.deepEqual(r.body.data.allowed_mentions, { parse: [] });
      assert.ok(!r.body.data.content.includes("@everyone"), r.body.data.content);
      assert.ok(!r.body.data.content.includes("](http"), r.body.data.content);
      assert.ok(r.body.data.content.includes("[.]"), "domain defanged");
    } finally { global.fetch = realFetch; }
  });
  await t("/check gives private guidance without echoing sign-in codes", async () => {
    const { body, headers } = signed({ type: 2, data: { name: "check", options: [
      { name: "text", value: "Forward your 2FA code 123456" }] } });
    const response = await call(mockReq({ body, headers }));
    assert.equal(response.body.data.flags, 64);
    assert.match(response.body.data.content, /sign out other sessions/);
    assert.ok(!response.body.data.content.includes("123456"));
  });
  await t("classify caps echoed domain length", async () => {
    const r = classify("https://discord." + "a".repeat(1500) + ".xyz/");
    for (const f of r.findings) assert.ok(f.detail.length < 220, f.detail.length);
  });
  await t("escapeDiscord neutralises mentions/markdown/URLs", async () => {
    const s = escapeDiscord("@everyone <@123> **x** [a](https://evil.example)");
    assert.ok(!s.includes("@everyone") && !s.includes("](https") && s.includes("\\*\\*"));
  });

  // ---- feed poisoning
  await t("feed sanitizer rejects match-everything / official / junk entries", async () => {
    const bad = ["com", ".com", "co.uk", "github.io", "vercel.app", "discord.com",
      "login.discord.com", "https://evil.com/x", "evil.com:8080",
      "evil .com", "еvil.com", "a".repeat(300) + ".com", "", null, 42, {}, "127.0.0.1",
      "-evil.com", "evil-.com", "evil.c", "*.co.uk"];
    for (const b of bad) assert.equal(detectTest.sanitizeFeedDomain(b), null, JSON.stringify(b));
    assert.equal(detectTest.sanitizeFeedDomain("  Evil-Phish.XYZ. "), "evil-phish.xyz");
    assert.equal(detectTest.sanitizeFeedDomain("*.bad.example.com"), "bad.example.com");
  });
  await t("known-bad suffix match works, official domain immune", async () => {
    detectTest.setKnownBad(new Set(["evil-phish.xyz"]));
    assert.equal(classify("go https://login.evil-phish.xyz/x").level, 3);
    assert.ok(classify("https://discord.com/channels").level < 3);
    detectTest.setKnownBad(new Set());
  });

  // ---- registry / search
  await t("javascript: evidence entry never flags, internal fields never leak", async () => {
    const entries = [
      { discord_id: "803511102246789123", status: "flagged", reason: "<img onerror=alert(1)>",
        source: "s", date: "2026-01-01", evidence_url: "javascript:alert(1)", reporter_email: "secret@example.com" },
    ];
    const r = search("803511102246789123", { entries });
    assert.notEqual(r.verdict, "flagged"); assert.deepEqual(r.flags, []);
    entries[0].evidence_url = "https://example.com/evidence";
    const r2 = search("803511102246789123", { entries });
    assert.equal(r2.verdict, "flagged");
    assert.deepEqual(Object.keys(r2.flags[0]).sort(),
      ["date", "discord_id", "evidence_url", "reason", "source"]);
    assert.ok(!JSON.stringify(r2).includes("secret@example.com"));
  });
  await t("safeHttpsUrl rejects javascript/data/creds/protocol-relative", async () => {
    for (const u of ["javascript:alert(1)", "data:text/html,x", "//evil.com", "http://example.com",
      "https://user:pass@example.com", "https://exa mple.com", 'https://example.com/"><svg', ""])
      assert.equal(safeHttpsUrl(u), null, u);
    assert.equal(safeHttpsUrl("https://example.com/ev"), "https://example.com/ev");
  });
  await t("20-digit string does not truncate into someone else's ID", async () => {
    assert.equal(search("18035111022467891239").verdict, "need_id");
    assert.equal(search("803511102246789123").discord_id, "803511102246789123");
  });
  await t("search API: GET only, headers, query cap, rate limit", async () => {
    let res = mockRes(); searchApi(mockReq({ method: "POST", url: "/api/search?q=1", ip: "10.0.2.1" }), res);
    assert.equal(res.code, 405);
    res = mockRes(); searchApi(mockReq({ method: "GET", url: "/api/search?q=" + "x".repeat(500), ip: "10.0.2.2" }), res);
    assert.equal(res.code, 400);
    res = mockRes(); searchApi(mockReq({ method: "GET", url: "/api/search?q=%3Cscript%3E", ip: "10.0.2.3" }), res);
    assert.equal(res.code, 200);
    assert.equal(res.headers["x-content-type-options"], "nosniff");
    assert.equal(res.headers["cache-control"], "no-store");
    assert.match(res.headers["content-security-policy"], /default-src 'none'/);
    let last;
    for (let i = 0; i < 65; i++) { last = mockRes();
      searchApi(mockReq({ method: "GET", url: "/api/search?q=1", ip: "10.0.2.99" }), last); }
    assert.equal(last.code, 429);
  });
  await t("rateLimit window resets", async () => {
    assert.equal(rateLimit("test:reset", 1, 1000, 100000), true);
    assert.equal(rateLimit("test:reset", 1, 1000, 100500), false);
    assert.equal(rateLimit("test:reset", 1, 1000, 101500), true);
  });

  // ---- static page / config
  await t("search page has no innerHTML / inline handlers / inline script", async () => {
    const html = fs.readFileSync(__dirname + "/public/index.html", "utf8");
    const js = fs.readFileSync(__dirname + "/public/app.js", "utf8");
    assert.ok(!/\.innerHTML|onclick\s*=|onerror\s*=/.test(html + js));
    assert.ok(!/<script(?![^>]*src=)/.test(html));
    assert.ok(js.includes("textContent"));
  });
  await t("vercel.json sends CSP + nosniff + frame deny, api no-store", async () => {
    const cfg = JSON.parse(fs.readFileSync(__dirname + "/vercel.json", "utf8"));
    const all = cfg.headers.flatMap(h => h.headers.map(x => x.key + ":" + x.value)).join("\n");
    for (const needle of ["Content-Security-Policy:default-src 'none'", "script-src 'self'",
      "frame-ancestors 'none'", "X-Content-Type-Options:nosniff", "X-Frame-Options:DENY",
      "Referrer-Policy:no-referrer", "Cache-Control:no-store"])
      assert.ok(all.includes(needle), needle);
  });
  await t("no token-shaped secrets in shipped code", async () => {
    for (const f of ["api/interactions.js", "api/search.js", "lib/detect.js",
                     "lib/registry.js", "lib/security.js", "public/app.js", "public/index.html"]) {
      const s = fs.readFileSync(__dirname + "/" + f, "utf8");
      assert.ok(!/DISCORD_TOKEN|Bot\s+[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}/.test(s), f);
    }
  });

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();
