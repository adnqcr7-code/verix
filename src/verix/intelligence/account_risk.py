"""Account-risk signals honestly computable from a Discord user ID plus an
optional username/avatar. Mirror of verix-vercel/lib/registry.js.

These are notes, never a verdict: verdict is "flagged" ONLY when an
evidence-backed registry entry matches the ID. A name alone never accuses
anyone, and there is no "100% scammer" output anywhere.
"""
import re
import time
import unicodedata

DISCORD_EPOCH_MS = 1420070400000  # 2015-01-01
DISCORD_LAUNCH_MS = 1431475200000  # 2015-05-13 public launch

_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
    "ο": "o", "α": "a", "ρ": "p", "τ": "t", "ν": "v", "κ": "k",
    "０": "0", "１": "1", "３": "3", "４": "4", "５": "5",
})
_INVISIBLE = re.compile("[​-‏⁠﻿­]")
_MIXED_SCRIPT = re.compile(r"[Ѐ-ӿͰ-Ͽ]")  # Cyrillic / Greek blocks


def _fold_name(name: str, one_as: str) -> str:
    t = unicodedata.normalize("NFKC", name or "")
    t = _INVISIBLE.sub("", t).translate(_CONFUSABLES).lower()
    leet = {"0": "o", "1": one_as, "3": "e", "4": "a", "5": "s",
            "7": "t", "@": "a", "$": "s"}
    return re.sub(r"[013457@$]", lambda m: leet[m.group(0)], t)


def _squeeze(s: str) -> str:
    return re.sub(r"(.)\1+", r"\1", s)  # diiiscord -> discord


# Keyword-combo categories: an A word next to a B word (either order) in the
# folded, separator-free name. Standalone words match anywhere joined.
_CATEGORIES = [
    {"code": "fake_discord_authority", "strength": "notable",
     "a": ["discord"],
     "b": ["staff", "support", "admin", "moderator", "mod", "official",
           "team", "helpdesk", "security", "safety", "trust",
           "verification", "verify"],
     "note": "This name is built to look like Discord staff/support. Real "
             "Discord staff never DM you to verify your account."},
    {"code": "fake_platform_support", "strength": "notable",
     "a": ["steam", "roblox", "paypal", "binance", "coinbase", "metamask",
           "trustwallet", "ledger", "epicgames", "fortnite", "minecraft",
           "twitch", "youtube", "instagram", "tiktok"],
     "b": ["support", "admin", "staff", "helpdesk", "official", "recovery",
           "security"],
     "note": "This name is built to look like a platform's support/admin "
             "team. Real support teams don't reach out over Discord DMs."},
    {"code": "crypto_support", "strength": "notable",
     "a": ["crypto", "wallet", "bitcoin", "btc", "ethereum", "eth",
           "seedphrase"],
     "b": ["support", "recovery", "helpdesk", "official", "admin", "help"],
     "standalone": ["seedphrase"],
     "note": "This name matches the fake crypto-support / wallet-recovery "
             "pattern. Nobody legitimate needs your seed phrase — anyone "
             "asking is stealing the wallet."},
    {"code": "giveaway_bait", "strength": "notable",
     "a": ["nitro", "robux", "vbucks", "mrbeast", "giveaway"],
     "b": ["free", "gift", "claim", "drop", "giveaway", "gen", "generator",
           "official", "winner", "prize"],
     "note": "This name matches a free-Nitro/Robux/giveaway bait pattern. "
             "Free Nitro and Robux generators don't exist — the link is "
             "the scam."},
    {"code": "beaming", "strength": "notable",
     "a": ["beam", "beaming", "cookie", "token", "account"],
     "b": ["method", "tutorial", "free", "robux", "limiteds", "steal",
           "logger", "grabber", "stealer"],
     "standalone": ["beaming", "beamer", "cookielogger", "tokenlogger",
                    "tokengrabber", "accountstealer"],
     "note": "This name uses 'beaming' / logger / grabber language — that's "
             "account-stealing slang. Treat links or files from it as hostile."},
]


def _combo_hit(joined: str, a: list, b: list) -> bool:
    return any(x != y and (x + y in joined or y + x in joined)
               for x in a for y in b)


def username_signals(raw_name: str) -> list:
    signals = []
    raw = (raw_name or "").strip()
    if not raw:
        return signals

    def add(code, strength, note):
        signals.append({"code": code, "strength": strength, "note": note})

    if _INVISIBLE.search(raw):
        add("invisible_chars", "notable",
            "This name contains invisible characters — a trick used to copy "
            "a real name while looking identical.")
    if re.search(r"[a-z]", raw, re.I) and _MIXED_SCRIPT.search(raw):
        add("mixed_scripts", "notable",
            "This name mixes Latin letters with Cyrillic/Greek lookalikes "
            "(like а vs a) — a common way to fake a trusted name.")

    variants = []
    for one_as in ("i", "l"):
        joined = re.sub(r"[^a-z0-9]", "", _fold_name(raw, one_as))
        variants += [joined, _squeeze(joined)]
    matched = set()
    for cat in _CATEGORIES:
        hit = any(
            _combo_hit(v, cat["a"], cat["b"])
            or _combo_hit(v, [_squeeze(w) for w in cat["a"]],
                          [_squeeze(w) for w in cat["b"]])
            or any(w in v or _squeeze(w) in v
                   for w in cat.get("standalone", []))
            for v in variants)
        if hit:
            matched.add(cat["code"])
            add(cat["code"], cat["strength"], cat["note"])

    if "fake_discord_authority" not in matched and \
            any("discord" in v for v in variants):
        add("discord_in_name", "weak",
            "This name contains 'discord' — Discord doesn't allow that in "
            "real usernames, so it's a display name set to look official.")
    tokens = [t for t in re.split(r"[^a-z0-9]+", _fold_name(raw, "i")) if t]
    if not matched and any(t in ("official", "verified", "staff", "support",
                                  "admin", "moderator") for t in tokens):
        add("authority_word", "weak",
            "This name contains a word like 'official'/'support'/'verified'. "
            "That alone proves nothing, but real staff don't DM you first.")

    # Structure — weak notes only, never a verdict.
    suffix = re.search(r"(\d{4,})$", raw)
    if suffix:
        add("digit_suffix", "weak",
            f"This name ends in {len(suffix.group(1))} digits. Throwaway "
            "accounts often look like that, but so do plenty of real users "
            "— weak signal only.")
    elif re.search(r"\d{5,}", raw):
        add("digit_run", "weak",
            "This name contains a long run of digits. Throwaway accounts "
            "often look like that, but so do plenty of real users — weak "
            "signal only.")
    if raw.isdigit():
        add("all_digits_name", "weak",
            "This name is only digits, which is unusual for a real person's "
            "account.")
    return signals


def account_created_ms(discord_id) -> int | None:
    try:
        return (int(discord_id) >> 22) + DISCORD_EPOCH_MS
    except (TypeError, ValueError):
        return None


def _age_signal(discord_id, now_ms: int):
    created = account_created_ms(discord_id)
    if created is None:
        return None
    age_days = (now_ms - created) // 86400000
    if created > now_ms + 86400000:
        tier, strength = "invalid_future", "notable"
        note = ("This ID's creation date is in the future, so it can't be a "
                "real issued Discord ID yet — check for a typo or a made-up ID.")
    elif created < DISCORD_LAUNCH_MS:
        tier, strength = "pre_launch", "notable"
        note = ("This ID dates from before Discord launched (May 2015), so it "
                "likely isn't a real user ID — check for a typo.")
    elif age_days < 1:
        tier, strength = "brand_new", "notable"
        note = ("This account was created today. Brand-new accounts are the "
                "classic throwaway setup for scams.")
    elif age_days < 7:
        tier, strength = "very_new", "notable"
        note = (f"This account is only {age_days} "
                f"day{'s' if age_days != 1 else ''} old — very new accounts "
                "are a common scam signal.")
    elif age_days < 30:
        tier, strength = "new", "notable"
        note = (f"This account is only {age_days} days old — new accounts "
                "are a common scam signal.")
    elif age_days < 90:
        tier, strength = "young", "weak"
        note = (f"This account is {age_days} days old. Still young, though "
                "plenty of real new users are too.")
    elif age_days < 180:
        tier, strength = "settling", "info"
        note = f"This account is about {round(age_days / 30)} months old."
    else:
        tier, strength = "established", "info"
        years = f"{age_days / 365.25:.1f}".removesuffix(".0")
        note = (f"This account is about {years} "
                f"year{'s' if years != '1' else ''} old. Age alone doesn't "
                "make an account safe — old accounts get stolen and resold.")
    return tier, int(age_days), {"code": "account_age",
                                 "strength": strength, "note": note}


_UNSET = object()  # avatar not passed in at all -> no avatar signal


def _avatar_signal(avatar):
    # Only computable when caller passes avatar data: None (Discord API: no
    # custom avatar) or an /embed/avatars/N.png URL. Absent => no guessing.
    if avatar is _UNSET:
        return None
    is_default = avatar is None or avatar == "" or (
        isinstance(avatar, str)
        and re.search(r"/embed/avatars/\d+\.png", avatar))
    if not is_default:
        return None
    return {"code": "default_avatar", "strength": "weak",
            "note": "This account still uses Discord's default avatar. "
                    "Common on throwaway accounts, but also on plenty of "
                    "real ones — weak signal only."}


def assess_account(query: str = "", username: str | None = None,
                   avatar=_UNSET, entries: list | None = None,
                   now_ms: int | None = None) -> dict:
    """Same shape as registry.js search(): verdict is flagged (evidence
    entries only) / no_reports / need_id, plus notes and structured signals.
    """
    q = str(query or "").strip()[:100]
    id_match = re.search(r"\d{17,19}", q)
    result = {"query": q, "verdict": "no_reports", "flags": [],
              "notes": [], "signals": []}
    name = (username if username is not None
            else (q.replace(id_match.group(0), " ") if id_match else q))
    name = name.strip().strip("@").strip()
    if name:
        result["username"] = name

    if id_match:
        discord_id = id_match.group(0)
        result["discord_id"] = discord_id
        created = account_created_ms(discord_id)
        if created is not None:
            result["account_created"] = time.strftime(
                "%Y-%m-%d", time.gmtime(created / 1000))
        age = _age_signal(discord_id,
                          now_ms if now_ms is not None
                          else int(time.time() * 1000))
        if age:
            result["age_tier"], result["account_age_days"] = age[0], age[1]
            result["signals"].append(age[2])
        hits = [e for e in (entries or [])
                if str(e.get("discord_id")) == discord_id
                and e.get("status") == "flagged"]
        if hits:
            result["verdict"] = "flagged"
            result["flags"] = hits
        else:
            result["notes"].append(
                "No reports found in the sources VERIX checks. That is not a "
                "guarantee — a scammer with a fresh account won't be listed yet.")
    else:
        result["verdict"] = "need_id"
        result["notes"].append(
            "Usernames can be copied and changed, so VERIX searches by "
            "Discord user ID. In Discord: Settings → Advanced → Developer "
            "Mode ON, then right-click the user → Copy User ID.")

    name_signals = username_signals(name)
    result["signals"] += name_signals
    av = _avatar_signal(avatar)
    if av:
        result["signals"].append(av)
    if result.get("age_tier") in ("brand_new", "very_new", "new") and \
            any(s["strength"] == "notable" for s in name_signals):
        result["signals"].append({
            "code": "young_plus_bait_name", "strength": "notable",
            "note": "A brand-new account with an official-sounding or "
                    "giveaway name is the standard fake-support setup. "
                    "Don't click its links or move to DMs."})
    result["notes"] += [s["note"] for s in result["signals"]]
    return result
