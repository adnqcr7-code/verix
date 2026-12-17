#!/usr/bin/env python3
"""VERIX over Discord REST polling (no gateway). Token read from stdin only,
never stored. Polls text channels in every server the bot is in, warns on
risk>=2, answers !verix commands. Ctrl-C to stop."""
import getpass, json, sys, time, urllib.request, urllib.error
sys.path.insert(0, "src")
from verix.bot.events import handle_message_text, warning_text
from verix.detection.classifier import classify
from verix.storage.database import connect, detection_stats
from verix.bot.ratelimit import Cooldown
cmd_cooldown, warn_cooldown = Cooldown(5), Cooldown(60)

TOKEN = (getpass.getpass("Discord bot token (hidden): ") if sys.stdin.isatty()
         else sys.stdin.readline()).strip()
if not TOKEN:
    print("no token given", flush=True); sys.exit(1)
API = "https://discord.com/api/v10"
conn = connect("data/verix.db")

def call(method, path, body=None, _retries=0):
    req = urllib.request.Request(API + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bot {TOKEN}", "Content-Type": "application/json",
                 "User-Agent": "DiscordBot (verix, 0.2.0)"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            try:
                return r.status, json.loads(r.read(1_000_000) or b"{}")
            except ValueError:
                return r.status, {}
    except urllib.error.HTTPError as e:
        if e.code == 429 and _retries < 3:  # bounded: no recursion/sleep DoS
            try:
                wait = float(json.loads(e.read() or b"{}").get("retry_after", 5))
            except (ValueError, TypeError):
                wait = 5.0
            wait = min(max(wait, 0.5), 60.0)
            print(f"rate limited, sleeping {wait}s", flush=True); time.sleep(wait + 0.5)
            return call(method, path, body, _retries + 1)
        return e.code, {}
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, {}

def send(channel_id, content, reply_to=None):
    if not str(channel_id).isdigit():
        return
    body = {"content": content[:2000], "allowed_mentions": {"parse": []}}
    if reply_to:
        body["message_reference"] = {"message_id": reply_to}
    call("POST", f"/channels/{channel_id}/messages", body)

status, me = call("GET", "/users/@me")
if status != 200:
    print(f"TOKEN REJECTED http={status}", flush=True); sys.exit(1)
print("VERIX online (REST polling)", flush=True)
_, guilds = call("GET", "/users/@me/guilds")
guilds = guilds if isinstance(guilds, list) else []
print(f"servers: {len(guilds)}", flush=True)

channels = {}   # channel_id -> (guild_id, name)
last_seen = {}  # channel_id -> last message id handled
def refresh_channels():
    for g in guilds:
        _, chans = call("GET", f"/guilds/{g['id']}/channels")
        for c in chans if isinstance(chans, list) else []:
            if c.get("type") == 0 and str(c.get("id", "")).isdigit() \
                    and str(g.get("id", "")).isdigit():
                channels[c["id"]] = (g["id"], "")
    print(f"watching {len(channels)} channel(s)", flush=True)

refresh_channels()
# seed last_seen so old history is not re-warned
for cid in channels:
    _, msgs = call("GET", f"/channels/{cid}/messages?limit=1")
    if isinstance(msgs, list) and msgs:
        last_seen[cid] = msgs[0]["id"]
print("READY - post a test scam message in Discord", flush=True)

tick = 0
while True:
    tick += 1
    if tick % 30 == 0:
        _, guilds = call("GET", "/users/@me/guilds")
        guilds = guilds if isinstance(guilds, list) else []
        refresh_channels()
    for cid, (gid, name) in list(channels.items()):
        after = last_seen.get(cid)
        path = f"/channels/{cid}/messages?limit=20" + (f"&after={after}" if after else "")
        status, msgs = call("GET", path)
        if status != 200 or not isinstance(msgs, list):
            continue
        for m in reversed(msgs):
            if not isinstance(m, dict) or not str(m.get("id", "")).isdigit():
                continue
            last_seen[cid] = m["id"]
            if m.get("author", {}).get("bot"):
                continue
            text = m.get("content", "")
            if not text:
                continue
            # Never log message content/usernames: journal would become the leak.
            if text.startswith("!verix"):
                if not cmd_cooldown.allow(m.get("author", {}).get("id", "")):
                    continue
                parts = text.split(maxsplit=2)
                cmd = parts[1] if len(parts) > 1 else "help"
                if cmd == "ping":
                    send(cid, "VERIX is watching. Risk levels are about messages, not people.", m["id"])
                elif cmd == "check" and len(parts) > 2:
                    r = classify(parts[2])
                    reasons = "; ".join(f["detail"] for f in r["findings"]) or "no known indicators"
                    send(cid, f"Risk **{r['risk_level']}/3** — {reasons}.", m["id"])
                elif cmd == "stats":
                    # REST runner cannot check mod perms cheaply: counts only,
                    # still cooldown-gated above. Prefer gateway bot for stats.
                    s = detection_stats(conn, gid)
                    by = ", ".join(f"level {k}: {v}" for k, v in sorted(s["by_level"].items())) or "none yet"
                    send(cid, f"Detections in this server: **{s['total']}** ({by}).", m["id"])
                else:
                    send(cid, "**VERIX** — `!verix check <text>` · `!verix stats` · `!verix ping`. I warn at risk 2+, never ban.", m["id"])
                continue
            try:
                result = handle_message_text(text, gid, cid, m["id"], conn=conn)
            except Exception as exc:
                print(f"  -> handling failed: {type(exc).__name__}", flush=True)
                continue
            if result["action"] in ("warn", "mod_alert") and \
                    warn_cooldown.allow((cid, m.get("author", {}).get("id", ""))):
                send(cid, warning_text(result), m["id"])
                print(f"  -> warned risk {result['risk_level']}", flush=True)
    time.sleep(4)
