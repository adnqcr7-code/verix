"use strict";
const { isIP } = require("node:net");

function apiHeaders(res) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
}

function clientIp(req) {
  // Trust the edge-injected address on Vercel, never arbitrary forwarded chains.
  const ip = process.env.VERCEL || !req.socket
    ? req.headers?.["x-real-ip"] : req.socket.remoteAddress;
  if (typeof ip !== "string" || !isIP(ip)) return "unknown";
  return isIP(ip) === 6 ? new URL("http://[" + ip.split("%")[0] + "]").hostname : ip;
}

// Bounded, per-instance fallback. Distributed deployments still need edge quotas.
const windows = new Map();
let nextSweep = 0;
function rateLimit(key, max, duration, now = Date.now()) {
  if (now >= nextSweep) {
    for (const [id, bucket] of windows)
      if (now >= bucket.until) windows.delete(id);
    nextSweep = now + 30000;
  }
  let bucket = windows.get(key);
  if (!bucket || now >= bucket.until) {
    if (!bucket && windows.size >= 20000) return false;
    bucket = { count: 0, until: now + duration };
    windows.set(key, bucket);
  }
  if (bucket.count >= max) return false;
  bucket.count++;
  return true;
}

// Validate links for display only. HTTPS does not establish trustworthiness.
function safeHttpsUrl(input) {
  if (typeof input !== "string" || input.length > 2048 ||
      !/^https:\/\/[^/]/i.test(input) || /[\s\x00-\x1f\x7f<>"'\\\u202a-\u202e\u2066-\u2069]/u.test(input))
    return null;
  try {
    const url = new URL(input);
    if (url.username || url.password || url.protocol !== "https:" ||
        !url.hostname.includes(".") || isIP(url.hostname) ||
        /\.(localhost|local|internal)\.?$/i.test(url.hostname)) return null;
    return url.href;
  } catch {
    return null;
  }
}

function escapeDiscord(text, max = 250) {
  if (typeof text !== "string") return "";
  return text.slice(0, max)
    .replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, " ")
    .replace(/([\\`*_~|<>[\]()#])/g, "\\$1")
    .replace(/@/g, "@\u200b")
    .replace(/:\/\//g, "[:]/\u200b/")
    .replace(/\./g, "[.]")
    .slice(0, max);
}

module.exports = { apiHeaders, clientIp, rateLimit, safeHttpsUrl, escapeDiscord };
