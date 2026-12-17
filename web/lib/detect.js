"use strict";
const { isIP } = require("node:net");
const official = new Set((
  "discord.com discordapp.com discord.gg discord.media discordstatus.com discord.gift " +
  "steampowered.com steamcommunity.com steamstatic.com roblox.com rbxcdn.com paypal.com " +
  "microsoft.com live.com outlook.com office.com apple.com icloud.com google.com " +
  "youtube.com youtu.be gmail.com twitch.tv epicgames.com fortnite.com"
).split(" "));
const shared = new Set((
  "github.io gitlab.io appspot.com blogspot.com wordpress.com vercel.app netlify.app " +
  "pages.dev workers.dev herokuapp.com firebaseapp.com web.app azurewebsites.net " +
  "cloudfront.net amazonaws.com googleapis.com githubusercontent.com"
).split(" "));

function suffixMatch(host, domains) {
  for (let name = host; name.includes("."); name = name.slice(name.indexOf(".") + 1)) {
    if (domains.has(name)) return true;
  }
  return false;
}

function sanitizeFeedDomain(value) {
  if (typeof value !== "string" || value.length > 265 || /[^\x20-\x7e]/.test(value)) return null;
  const name = value.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
  if (name.length > 253 || !/\.[a-z]{2,63}$/.test(name)) return null;
  if (name.split(".").some(s => !/^[a-z0-9-]{1,63}$/.test(s) || s.startsWith("-") || s.endsWith("-"))) return null;
  if (shared.has(name) || suffixMatch(name, official) || /^[a-z]{1,4}\.[a-z]{2}$/.test(name)) return null;
  return name;
}

let knownBad = new Set();
let refresh;
let nextRefresh = 0;
const sources = [
  "https://raw.githubusercontent.com/nikolaischunk/discord-phishing-links/main/domain-list.json",
  "https://raw.githubusercontent.com/Dogino/Discord-Phishing-URLs/main/scam-urls.txt",
];

async function readFeed(url) {
  const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(4000) });
  if (!response.ok) throw new Error("Feed unavailable");
  const parts = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 8 * 1024 * 1024) throw new Error("Oversize feed");
    parts.push(chunk);
  }
  const data = Buffer.concat(parts).toString("utf8");
  const list = url.endsWith(".json") ? JSON.parse(data) : data.split(/\r?\n/);
  if (!Array.isArray(list) || list.length > 200000) throw new Error("Invalid feed");
  const clean = new Set(list.map(sanitizeFeedDomain).filter(Boolean));
  if (clean.size < 1000) throw new Error("Incomplete feed");
  return clean;
}

function loadFeed() {
  if (refresh) return refresh;
  if (Date.now() < nextRefresh) return Promise.resolve();
  refresh = Promise.all(sources.map(readFeed)).then(([a, b]) => {
    for (const domain of b) a.add(domain);
    if (a.size > 200000) throw new Error("Oversize feed");
    knownBad = a;
    nextRefresh = Date.now() + 3600000;
  }).catch(() => {
    nextRefresh = Date.now() + 300000;
  }).finally(() => { refresh = undefined; });
  return refresh;
}

function classify(input) {
  const text = String(input).slice(0, 2000).normalize("NFKC").toLowerCase()
    .replace(/[\u200b-\u200f\ufeff*`]/g, "").replace(/hxxp/g, "http")
    .replace(/\[\.\]|\(dot\)| dot /g, ".");
  const findings = [];
  let level = 0;
  function add(severity, detail) {
    level = Math.max(level, severity);
    findings.push({ severity, detail });
  }
  const login = /\b(?:log ?in|verif\w+|password|connect (?:your )?wallet)\b/.test(text);
  const lure = /\b(?:free|claim|giveaway|prize|gift|reward|airdrop|won)\b/.test(text);
  const seen = new Set();
  for (const token of text.split(/[\s<>()[\]"']+/)) {
    if (!token.includes(".")) continue;
    let url;
    try { url = new URL(/^https?:\/\//.test(token) ? token : "https://" + token); }
    catch { continue; }
    const host = url.hostname.replace(/\.$/, "");
    if (!host.includes(".") || suffixMatch(host, official)) continue;
    const display = host.replaceAll(".", "[.]").slice(0, 145);
    if (url.username || url.password) add(3, "Disguised destination " + display);
    if (seen.has(host)) continue;
    seen.add(host);
    if (suffixMatch(host, knownBad)) add(3, "Phishing feed match " + display);
    else if (/d[i1]sc[o0]rd|steam|roblox|robux|paypa[l1]|nitro/.test(host))
      add(login ? 3 : 2, "Possible brand impersonation " + display);
    else if (isIP(host) || /^(?:bit\.ly|tinyurl\.com|rb\.gy|cutt\.ly|t\.co)$/.test(host) || host.includes("xn--"))
      add(login || lure ? 2 : 1, "Check the destination " + display);
    else if (login && /login|verify|support|account/.test(host)) add(3, "Unverified sign-in link " + display);
    else if (lure || /@everyone|@here|playtest/.test(text)) add(2, "Unverified link " + display);
  }
  if (/\b(?:paste|give|send|confirm|share)\b.{0,40}\b(?:token|password|cookie|code|seed phrase|recovery phrase)\b/.test(text))
    add(3, "Possible request for secret credentials");
  if (/scan.{0,20}qr|accidentally reported|guaranteed profit|double your crypto/.test(text))
    add(2, "Common social engineering pattern");
  if (/free (?:nitro|robux|skins)/.test(text)) add(1, "Free reward offer");
  findings.sort((a, b) => b.severity - a.severity);
  return { level, findings: findings.slice(0, 5), feedAvailable: knownBad.size > 0 };
}

module.exports = {
  classify, loadFeed,
  __test: { sanitizeFeedDomain, setKnownBad(domains) { knownBad = new Set(domains); } },
};
