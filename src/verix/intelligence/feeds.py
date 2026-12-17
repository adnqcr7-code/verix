"""Free public threat-intel feeds: known phishing/scam DOMAINS (not people).

Sources (free, public, credited):
- nikolaischunk/discord-phishing-links (MIT) — Discord phishing domains
- Dogino/Discord-Phishing-URLs — Discord scam domains
- OpenPhish community feed — live phishing URLs (non-commercial terms)

Run: python -m verix.intelligence.feeds   (writes data/known_bad_domains.json)
The bot loads that file; a listed domain is risk evidence, not proof about a person.

Feed data is UNTRUSTED input: entries are validated/sanitised on fetch AND on
load, file/response sizes are capped, official domains and public suffixes
can never be flagged, and a shrunken/empty refresh is refused so a poisoned
or truncated feed cannot silently strip (or weaponise) detection.
"""
import json
import os
import re
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

FEEDS = [
    ("discord-phishing-links",
     "https://raw.githubusercontent.com/nikolaischunk/discord-phishing-links/main/domain-list.json"),
    ("dogino-discord-phishing",
     "https://raw.githubusercontent.com/Dogino/Discord-Phishing-URLs/main/scam-urls.txt"),
    ("openphish-community", "https://openphish.com/feed.txt"),
    ("fish-fish", "https://api.fishfish.gg/v1/domains"),
    ("walshy-bad-domains", "https://bad-domains.walshy.dev/domains.json"),
]
# Anchored to the repo root, not the CWD, so launching from elsewhere cannot
# silently run with no feed (or read a planted file from the launch dir).
DEFAULT_PATH = Path(__file__).resolve().parents[3] / "data" / "known_bad_domains.json"
_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_SOURCE_RE = re.compile(r"[^a-z0-9-]")
MAX_FEED_BYTES = 16 * 1024 * 1024       # per upstream response
MAX_FILE_BYTES = 32 * 1024 * 1024       # on-disk known_bad_domains.json
MAX_DOMAINS = 500_000
MIN_DOMAINS = 1_000                     # a real refresh is tens of thousands

# Never flag these, whatever a feed says (mirrors rules.OFFICIAL + parents).
NEVER_FLAG = {
    "discord.com", "discordapp.com", "discord.gg", "discord.media",
    "discordstatus.com", "steampowered.com", "steamcommunity.com",
    "steamstatic.com", "roblox.com", "rbxcdn.com", "paypal.com",
    "microsoft.com", "live.com", "outlook.com", "office.com", "apple.com",
    "icloud.com", "google.com", "youtube.com", "youtu.be", "gmail.com",
    "twitch.tv", "epicgames.com", "fortnite.com",
}
# Public suffixes / shared-hosting roots: listing one would flag every tenant.
PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.nz", "com.br",
    "co.jp", "co.kr", "com.cn", "com.tw", "co.in", "com.mx", "co.za",
    "github.io", "gitlab.io", "appspot.com", "blogspot.com", "wordpress.com",
    "vercel.app", "netlify.app", "pages.dev", "workers.dev", "herokuapp.com",
    "firebaseapp.com", "web.app", "azurewebsites.net", "cloudfront.net",
    "amazonaws.com", "googleapis.com", "githubusercontent.com",
}


def _valid_domain(d: str) -> bool:
    return bool(_DOMAIN_RE.match(d)) and d not in NEVER_FLAG \
        and d not in PUBLIC_SUFFIXES \
        and not any(d.endswith("." + o) for o in NEVER_FLAG)


def _clean_source(value: object) -> str:
    # Source text is echoed into warnings/alerts: keep it inert.
    s = _SOURCE_RE.sub("-", str(value).lower())[:64].strip("-")
    return s or "feed"


def _domain_of(line: str) -> str | None:
    s = line.strip().lower().strip('",')
    s = re.sub(r"^https?://", "", s).removeprefix("www.")
    s = s.split("/")[0].split("?")[0].split("#")[0].split(":")[0].rsplit("@", 1)[-1]
    return s if _valid_domain(s) else None


def _sanitise(raw: object) -> dict[str, str]:
    """Validate an untrusted {domain: source} mapping from disk/feed."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for key, value in list(raw.items())[:MAX_DOMAINS]:
        if not isinstance(key, str):
            continue
        d = key.strip().lower().removeprefix("www.")
        if _valid_domain(d):
            out[d] = _clean_source(value)
    return out


def fetch_feeds() -> dict:
    domains: dict[str, str] = {}
    counts = {}
    for name, url in FEEDS:
        req = urllib.request.Request(url, headers={"User-Agent": "VERIX/0.2 (+anti-phishing)"})
        with urllib.request.urlopen(req, timeout=60) as r:
            if not r.geturl().lower().startswith("https://"):
                raise ValueError(f"feed {name} redirected off HTTPS; refusing")
            raw_bytes = r.read(MAX_FEED_BYTES + 1)
            if len(raw_bytes) > MAX_FEED_BYTES:
                raise ValueError(f"feed {name} exceeds {MAX_FEED_BYTES} bytes; refusing")
            raw = raw_bytes.decode("utf-8", "ignore")
        found = 0
        if url.endswith(".json") or "fishfish" in url:
            payload = json.loads(raw)
            items = payload if isinstance(payload, list) else payload.get("domains", [])
            if not isinstance(items, list):
                items = []
        else:
            items = raw.splitlines()
        for item in items[:MAX_DOMAINS]:
            d = _domain_of(str(item))
            if d and d not in domains:
                domains[d] = name
                found += 1
        counts[name] = found
    return {"fetched_at": datetime.now(timezone.utc).isoformat(),
            "counts": counts, "domains": domains}


def update(path: Path = DEFAULT_PATH) -> dict:
    data = fetch_feeds()
    n = len(data["domains"])
    if n < MIN_DOMAINS or n > MAX_DOMAINS:
        raise ValueError(f"refusing feed refresh: {n} domains is outside "
                         f"[{MIN_DOMAINS}, {MAX_DOMAINS}] (poisoned/truncated feed?)")
    existing = known_bad_domains(path)
    if existing and n < len(existing) // 2:
        raise ValueError(f"refusing feed refresh: {n} domains would drop "
                         f"over half of the current {len(existing)}; "
                         "delete the file manually if this is intentional")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".known_bad.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(data))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)  # atomic: a crash never leaves a half-written feed
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    _reset_cache()
    return data


_cache: dict[str, str] | None = None
_cache_key: tuple[str, int, int] | None = None


def _reset_cache() -> None:
    global _cache, _cache_key
    _cache, _cache_key = None, None


def known_bad_domains(path: Path = DEFAULT_PATH) -> dict[str, str]:
    """Load + validate the feed file; reload when it changes on disk.

    Any malformed/oversized/poisoned file degrades to {} (rules still run)
    instead of crashing message handling.
    """
    global _cache, _cache_key
    try:
        st = Path(path).stat()
        key = (str(path), st.st_mtime_ns, st.st_size)
        if _cache is not None and key == _cache_key:
            return _cache
        if st.st_size > MAX_FILE_BYTES:
            _cache, _cache_key = {}, key
            return _cache
        payload = json.loads(Path(path).read_text())
        domains = payload.get("domains", {}) if isinstance(payload, dict) else {}
        _cache, _cache_key = _sanitise(domains), key
    except Exception:
        _cache, _cache_key = {}, None
    return _cache


if __name__ == "__main__":
    d = update()
    print(f"{len(d['domains'])} known-bad domains from {d['counts']} -> {DEFAULT_PATH}")
