// Discord slash-command endpoint (HTTP interactions). Verifies Ed25519 signature
// with DISCORD_PUBLIC_KEY env var. No token needed here: Discord calls us.
// Security notes: see SECURITY.md. Only a valid Discord signature gets past
// verify(); everything after it still treats the payload as untrusted shape.
"use strict";
const crypto = require("crypto");
const { classify, loadFeed } = require("../lib/detect");
const { searchLive } = require("../lib/registry");
const { apiHeaders, rateLimit, clientIp, escapeDiscord } = require("../lib/security");

const MAX_BODY = 65536;
const REPLAY_WINDOW_S = 300; // Discord delivery + clock skew; see SECURITY.md

function verify(req, rawBody) {
  const sig = req.headers["x-signature-ed25519"];
  const ts = req.headers["x-signature-timestamp"];
  const pub = process.env.DISCORD_PUBLIC_KEY;
  // Strict shapes first: Buffer.from(x,"hex") silently truncates invalid hex,
  // and Number(ts) accepts "1e9"/"+123"/" 123 " — none of that may reach the
  // verifier. Signature = 64 bytes hex, public key = 32 bytes hex.
  if (typeof sig !== "string" || !/^[0-9a-fA-F]{128}$/.test(sig)) return false;
  if (typeof ts !== "string" || !/^\d{1,12}$/.test(ts)) return false;
  if (typeof pub !== "string" || !/^[0-9a-fA-F]{64}$/.test(pub.trim())) return false;
  // Replay protection: reject stale/future timestamps. (Within the window a
  // captured request could replay — commands here are read-only/idempotent,
  // so impact is a duplicate reply; no state changes to abuse.)
  if (Math.abs(Date.now() / 1000 - Number(ts)) > REPLAY_WINDOW_S) return false;
  try {
    const key = crypto.createPublicKey({
      key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(pub.trim(), "hex")]),
      format: "der", type: "spki",
    });
    return crypto.verify(null, Buffer.concat([Buffer.from(ts), rawBody]), key, Buffer.from(sig, "hex"));
  } catch { return false; }
}

const reply = (res, content, ephemeral = false) => res.status(200).json({
  type: 4,
  data: {
    content: String(content).slice(0, 1900), // Discord hard limit is 2000
    allowed_mentions: { parse: [] },
    ...(ephemeral ? { flags: 64 } : {}),
  },
});

async function readBody(req, res) {
  const declared = Number(req.headers["content-length"]);
  if (Number.isFinite(declared) && declared > MAX_BODY) {
    res.status(413).json({ error: "too large" });
    req.destroy();
    return null;
  }
  const chunks = [];
  let size = 0;
  // Slow-loris guard: whole body must arrive within 5s (Discord sends at once).
  const timer = setTimeout(() => req.destroy(), 5000);
  try {
    for await (const c of req) {
      size += c.length;
      if (size > MAX_BODY) {
        res.status(413).json({ error: "too large" });
        req.destroy();
        return null;
      }
      chunks.push(c);
    }
  } catch {
    if (!res.writableEnded) res.status(400).json({ error: "bad request" });
    return null;
  } finally { clearTimeout(timer); }
  return Buffer.concat(chunks);
}

module.exports = async (req, res) => {
  apiHeaders(res);
  try {
    if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
    const raw = await readBody(req, res);
    if (raw === null) return; // response already sent
    if (!verify(req, raw)) {
      // Shed bad-signature floods per IP. Legit Discord traffic always
      // verifies, so this never throttles real commands from Discord's IPs.
      if (!rateLimit(`badsig:${clientIp(req)}`, 60, 60000))
        return res.status(429).json({ error: "rate limited" });
      return res.status(401).json({ error: "bad signature" });
    }
    let body;
    try { body = JSON.parse(raw.toString("utf8")); }
    catch { return res.status(400).json({ error: "bad json" }); }
    if (!body || typeof body !== "object" || Array.isArray(body))
      return res.status(400).json({ error: "bad payload" });
    if (body.type === 1) return res.status(200).json({ type: 1 }); // Discord ping
    const data = (body.data && typeof body.data === "object") ? body.data : {};
    const name = typeof data.name === "string" ? data.name : "";
    const options = Array.isArray(data.options) ? data.options : [];
    const opt = (n) => {
      const o = options.find(o => o && typeof o === "object" && o.name === n);
      return (o && (typeof o.value === "string" || typeof o.value === "number")) ? o.value : "";
    };
    if (name === "ping") return reply(res, "VERIX is watching. Risk levels are about messages, not people.");
    if (name === "check") {
      if (!String(opt("text") || "").trim()) return reply(res, "Provide a message or link to check.", true);
      // Budget the feed fetch: Discord drops interactions not acked in ~3s,
      // and a cold instance fetching both lists can take ~2s. Classify with
      // whatever is loaded after 1.2s (phrase rules always run; the feed
      // finishes in the background for the next request).
      await Promise.race([loadFeed(), new Promise(r => setTimeout(r, 1200))]);
      const text = String(opt("text") || "").slice(0, 2000);
      const { analyze } = await import("../public/engine.mjs");
      const scan = analyze(text);
      const r = classify(text);
      const level = Math.max(r.level, scan.score >= 70 ? 3 : scan.score >= 30 ? 2 : scan.score ? 1 : 0);
      const reasons = [...r.findings.map(f => f.detail), ...scan.signals].slice(0, 7)
        .map(reason => escapeDiscord(reason, 200)).join("; ") || "no known indicators";
      const scope = r.feedAvailable ? "" : " Domain feed unavailable, local rules only.";
      let tip = "A clean scan cannot guarantee safety. Keep sign-in codes private.";
      if (level) tip = "Avoid links and downloads. Verify the request through a separate channel.";
      if (scan.signals.some(s => /secret|sign-in code/i.test(s)) ||
          r.findings.some(f => f.detail.includes("credentials")))
        tip = "Keep codes and passwords private. If shared, change your password in the official app and sign out other sessions.";
      if (scan.signals.some(s => /remote/i.test(s)))
        tip = "Decline remote access. Contact support through the app you already use.";
      return reply(res, `Risk **${level}/3** — ${reasons}.${scope}\n${tip}`, true);
    }
    if (name === "checkuser") {
      const target = opt("user") || opt("id") || "";
      const r = await Promise.race([
        searchLive(String(target)),
        new Promise(resolve => setTimeout(() => resolve({ verdict: "unavailable" }), 1750)),
      ]);
      if (r.verdict === "unavailable")
        return reply(res, "Registry unavailable. We could not check this ID. Please try again later.", true);
      // Ephemeral: a flag check is for the person asking, not a public
      // accusation broadcast to the channel.
      if (r.verdict === "flagged")
        return reply(res, `🚩 **Flagged** — ${r.flags.map(f =>
          `${escapeDiscord(f.reason)} (source: ${escapeDiscord(f.source, 100)}, ${escapeDiscord(f.date, 20)})`).join("; ")}${r.notes ? " Appeal pending." : ""}`, true);
      if (r.verdict === "need_id")
        return reply(res, "Search by Discord user ID — usernames can be copied. Developer Mode → right-click user → Copy User ID.", true);
      return reply(res, `No reports found for that ID${r.account_created ? ` (account created ${r.account_created})` : ""}. Not a guarantee — stay careful with links and DMs.`, true);
    }
    if (name === "stats") return reply(res, "Hosted mode: no detection storage yet — `/check` is fully live.");
    return reply(res, "**VERIX** — scam-link detection, rules first, no auto-bans.\n`/check` test a message/link · `/ping` status · `/stats` counts.");
  } catch (err) {
    // Never leak stack traces / internals; log only the error class.
    console.error("interactions error:", err && err.name);
    if (!res.writableEnded) return res.status(500).json({ error: "internal error" });
  }
};
module.exports.config = { api: { bodyParser: false } };
module.exports.__test = { verify };
