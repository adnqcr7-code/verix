"""Deterministic rule engine — reproducible checks, no AI, no network."""
import re

from .normalize import normalize, leet_fold
from .urls import extract_urls, domain_of, is_ip_host
from ..intelligence.feeds import known_bad_domains

# (pattern, label, weight)
SUSPICIOUS_PHRASES = [
    (r"free\s+(nitro|robux|v-?bucks|gift|skins?)", "free premium currency / gift lure", 1),
    (r"double\s+(your\s+)?(crypto|bitcoin|btc|eth|money)", "crypto doubling promise", 2),
    (r"(steam|discord|roblox)\s*gift", "gift-card / account gift lure", 1),
    (r"verify\s+(your\s+)?account", "account verification pressure", 1),
    (r"you('ve| have)\s+(won|been selected)", "prize / winner lure", 1),
    (r"limited\s+time.{0,120}claim|claim\s+(now|fast|before)", "false urgency to claim", 1),
    (r"send\s+\d{1,12}(?:\.\d{1,8})?\s*[a-z]{0,10}\s+(and\s+)?(get|receive)\s+\d{1,12}", "send-money-to-get-money pattern", 2),
    (r"\bairdrop\b.{0,120}\b(claim|free|wallet)\b", "crypto airdrop lure", 1),
    (r"(dm|message)\s+me\s+(for|to get)\s+.{0,120}(free|nitro|robux|money|crypto)", "DM-me lure", 1),
    (r"guaranteed\s+(profit|returns?|income)", "guaranteed profit promise", 2),
    (r"(scan|qr code).{0,120}(login|verify|claim|prize)", "QR-code login/claim lure", 1),
    (r"account\s+(will be|is being)\s+(deleted|banned|suspended).{0,120}(verify|click|login)", "fake account-deletion threat", 2),
    (r"investment\s+opportunity|passive income.{0,120}\b(daily|weekly)\b", "investment / passive-income pitch", 1),
    (r"accidentally reported (you|your account)", "fake 'accidentally reported you' Steam scam", 2),
    (r"(contact|message|dm) (the )?(steam|discord) (admin|support|staff|moderator)", "fake support/admin contact lure", 2),
    (r"(discord|steam) (staff|support|moderator|admin).{0,120}(verify|login|account|dm)", "staff impersonation", 2),
    (r"(playtest|test) my (game|app).{0,120}(download|install) (it|here|this|the file)", "fake game playtest malware lure", 2),
    (r"screen ?share.{0,120}(verify|login|qr|password|authenticator)", "screen-share verification scam", 2),
    (r"(mrbeast|giveaway).{0,120}(claim|winner|prize|free)", "celebrity giveaway impersonation", 1),
    (r"your account (has been|was) (flagged|reported|suspended)", "fake account-flagged scare", 1),
    (r"(free|claim).{0,120}(nitro|robux).{0,120}(qr|scan)", "QR Nitro/Robux scam", 2),
    # credential asks — nobody legit asks for these in chat
    (r"(paste|send|share|give|enter|confirm|type).{0,30}(seed phrase|recovery phrase|\.roblosecurity|auth token|discord token|your token|your cookie|your password)", "asks for password/token/seed phrase/cookie", 3),
    (r"(seed phrase|recovery phrase).{0,30}(unlock|recover|validate|verify|restore)", "seed/recovery phrase lure", 3),
    (r"send (me )?(the )?(code|2fa|otp).{0,20}(texted|sent|emailed)", "asks for a verification code", 3),
    (r"trade (your )?items to a (safe|secure|holding) account", "Steam trade-to-safe-account scam", 3),
    (r"(beam|dupe|duplicate).{0,25}(limiteds|robux|items)", "Roblox beaming/dupe lure", 2),
    (r"(giveaway bot|you (won|were selected)).{0,60}(claim|pay|fee|release|dm)", "fake giveaway bot", 2),
    (r"pay (the |a )?(small )?(fee|shipping).{0,30}(prize|release|claim|gift)", "pay-a-fee-to-release-prize scam", 2),
    (r"(verify bot|verification bot|scan and verify|verify your token|prove you'?re human).{0,40}(token|password|scan|authorize|bot)", "token-grabber verify bot", 2),
    (r"(wallet|exchange account|account) (is )?(frozen|locked|suspended).{0,50}(verify|validate|connect|unlock|support|login)", "fake frozen/locked account support", 2),
    (r"(connect|validate|sync) your wallet", "wallet-connect drainer lure", 2),
    (r"(support agent|official support|crypto support|exchange support).{0,50}(wallet|verify|login|recover|unlock|seed)", "fake crypto/exchange support", 2),
    (r"(recover|restore) your (lost )?(crypto|wallet|funds|account).{0,40}(phrase|send|share|fee)", "fake recovery service", 2),
    (r"(items|trades?) (are )?on hold.{0,40}(verify|admin|bot|release)", "Steam trade-hold scam", 2),
    (r"scan (the |this )?qr.{0,40}(log ?in|pay|verify|password|claim|nitro)", "QR login/payment scam", 2),
    (r"(moderator|server admin|trust and safety|school it|it department).{0,60}(send|login|log in|reset|confirm|password|code|flagged)", "authority impersonation", 2),
    (r"(i got hacked|my account (was|got) hacked).{0,60}(gift cards?|send money|pay you back)", "hacked-friend gift-card scam", 2),
    (r"(quest|quests).{0,40}(claim|log ?in|reward|drop)|claim.{0,30}(quest|orbs)", "fake Discord quest claim", 1),
    (r"claim (your )?(prize|reward|gift|nitro|robux)", "claim-your-prize lure", 1),
    (r"(re-?login|login) required", "forced re-login pressure", 1),
    (r"enter your password at", "password entry on a linked site", 1),
    (r"asks? for your (password|token|seed phrase|code)", "bot/site asks for credentials", 2),
    (r"send \d{1,12}(?:\.\d{1,8})? ?(eth|btc|sol|usdt|crypto).{0,50}(return|double|back|verify|support wallet)", "send-crypto-to-support-wallet scam", 2),
    (r"(won|win|winner).{0,30}(nitro|robux|prize|gift).{0,30}claim", "won-a-prize claim lure", 1),
    # --- round 2: NTTS techniques (extortion, NSFW/shame, Hypixel, downloads, flips, fake system) ---
    (r"\b(pay|send|give)\b.{0,50}\bor\b.{0,30}\b(leak|post|expose|share|tell)\b.{0,50}\b(pics|photos|pictures|nudes|info|everyone|family|friends|server|school)\b|\b(leak|post|expose|share)\b.{0,40}\b(pics|photos|pictures|nudes|info)\b.{0,50}\b(unless|or else)\b.{0,30}\b(pay|send|give)\b|\b(unless|if you (don'?t|do not))\b.{0,30}\b(pay|send|give)\b.{0,50}\b(leak|post|expose|share)\b.{0,40}\b(pics|photos|pictures|nudes|info|everyone|family|friends)\b", "extortion/blackmail threat - do not pay, save evidence (screenshots), tell a trusted adult, report and block; paying usually brings more demands", 3),
    (r"\b(record|make|send)\b.{0,30}\btrophy (video|vid)\b.{0,50}\b(or else|or i|or we|unless|leak|post)\b|\btrophy\b.{0,40}\b(or else|or i leak|or we leak)\b|\b(pay|send)\b.{0,40}\bor\b.{0,40}\b(mass ?report|report)\b.{0,40}\b(server|account)\b|\b(pay|send)\b.{0,40}\bor\b.{0,30}\b(your|ur)\b.{0,20}\b(server|account)\b.{0,30}\b(banned|deleted|gone)\b", "extortion/blackmail threat - do not pay, save evidence (screenshots), tell a trusted adult, report and block; paying usually brings more demands", 3),
    (r"(?:\b(?:nsfw|cam ?girl|nudes?)\b|\b18\+).{0,60}\b(verify|authorize|scan|discord\.gg)\b|\bon cam\b.{0,60}\b(verify|authorize|scan|discord\.gg)\b|\bverify\b.{0,40}(?:\b(?:nsfw|cam ?girl|nudes?)\b|\b18\+)", "NSFW/cam lure pushing verify/join - classic fake-verification funnel, do not scan or log in", 2),
    (r"\b(your|ur)\b.{0,20}\b(pics|photos|pictures|nudes|videos)\b.{0,50}\b(leaked|exposed|posted|shared|in this server|on this server)\b.{0,60}\b(join|verify|click|delete|remove|see them)\b|\bexposed\b.{0,50}\b(join|verify|click)\b.{0,40}\b(server|delete|pics|photos)\b", "shame/exposure lure (your pics are leaked, join/verify) - do not join or verify, report and block", 3),
    (r"\b(hypixel|minecraft|skyblock)\b.{0,50}\b(verify|verification)\b|\b(verify|verification)\b.{0,50}\b(hypixel|minecraft|skyblock)\b", "Hypixel/Minecraft verification lure - real linking is in-game, never a DM link or code", 2),
    (r"(?<!never )(?<!don't )(?<!do not )(?<!dont )\b(send|paste|give|share|tell)\b.{0,30}\b(microsoft|email|verification|security)\b.{0,20}\bcode\b|\b(enter|type|input)\b.{0,30}\b(microsoft|email)\b.{0,20}\bcode\b.{0,40}\b(here|this|verify|claim|hypixel|minecraft|rank)\b|\b(enter|type|paste|send)\b.{0,20}\bcode\b.{0,30}\b(microsoft|emailed|email)\b.{0,40}\b(here|this|verify|claim|hypixel|minecraft)\b", "asks for a Microsoft/email sign-in code - that code gives full account access, never share or enter it for anyone", 3),
    (r"\b(download|install)\b.{0,30}\b(mod|modpack|codec|player|file)\b.{0,60}\b(hurry|quick|starting|join|movie night|watch with|play with)\b|\bmovie night\b.{0,60}\b(download|install)\b.{0,30}\b(player|codec|file|this)\b", "download-this-mod/player lure from a possibly hacked friend - verify out of band before downloading", 2),
    (r"\b(cash ?app|venmo|zelle)\b.{0,60}\b(flip|double|triple)\b|\b(flip|double|triple)\s+(your|ur|the|it|money)\b.{0,40}\b(cash ?app|venmo|zelle|money)\b|\bmoney flip\b", "CashApp/Venmo money-flip promise - sent money is gone, nobody flips it back bigger", 2),
    (r"^\s*[\*_]{0,2}discord[\*_]{0,2}\s*[:\-].{0,60}\b(verify|disabled|suspended|nitro|warning|banned|deleted)\b|\b(discord system|system message|discord support team)\b\s*(warning|alert|notice)?\s*[:\-].{0,60}\b(verify|disabled|suspended|nitro|warning|banned)\b", "fake Discord system message - real Discord never DMs you to verify or claim Nitro", 2),
    (r"@everyone|@here", "mass-ping", 0),  # only counts combined with a link, handled below
]

SUSPICIOUS_TLDS = {".ru", ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
                   ".click", ".buzz", ".icu", ".vip", ".su", ".pw"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
              "is.gd", "s.id", "rebrand.ly", "shorturl.at", "t.ly"}

# Real domains: exact match or a true subdomain of these is fine.
OFFICIAL = {
    "discord": {"discord.com", "discordapp.com", "discord.gg", "discord.media", "discordstatus.com"},
    "steam": {"steampowered.com", "steamcommunity.com", "steamstatic.com"},
    "roblox": {"roblox.com", "rbxcdn.com"},
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "youtube.com", "youtu.be", "gmail.com"},
    "twitch": {"twitch.tv"},
    "epicgames": {"epicgames.com", "fortnite.com"},
}
ALL_OFFICIAL = set().union(*OFFICIAL.values())


def _is_official(domain: str) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in ALL_OFFICIAL)


def _squash(domain: str) -> str:
    """Undo common lookalike tricks: disc0rd, steamcommunlty, discord-nitro."""
    s = re.sub(r"[^a-z0-9]", "", domain.lower())
    for a, b in [("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"),
                 ("rn", "m"), ("vv", "w")]:
        s = s.replace(a, b)
    return s


def check_rules(text: str) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(rule: str, detail: str, weight: int) -> None:
        detail = re.sub(r"[@<>`_*~|\\\x00-\x1f\x7f]", "", str(detail))[:220]
        if weight <= 0 or (rule, detail) in seen:
            return
        seen.add((rule, detail))
        findings.append({"rule": rule, "detail": detail, "weight": weight})

    low = normalize(text or "")
    # A warning in one sentence must not suppress an independent request.
    for clause in re.split(r"[.!?;\n]|\b(?:but|however)\b", low):
        clause = " ".join(clause.split())
        if re.search(r"\b(?:don't|never|do not|avoid|won't|shouldn't)\b", clause):
            continue
        if re.search(r"\b(?:forward|dm|send|share|reply with|read (?:me|back)|paste|give|tell)\b[^.!?;\n]{0,38}\b(?:otp|(?:2fa|mfa|one[ -]time|authenticator|backup|sms|login|6[ -]digit) (?:pass)?code|session token|session cookie)\b", clause):
            add("credential_request", "request for a private sign-in code or session secret", 3)
        if re.search(r"\b(?:support|help ?desk|admin|moderator|security team|account recovery)\b.{0,96}\b(?:install|open|run|download|grant|allow)\b.{0,22}\b(?:anydesk|teamviewer|remote access|remote desktop|quick assist)\b", clause):
            add("remote_support", "purported support requests remote device access", 3)
    urls = extract_urls(low)
    folded = leet_fold(low)

    educational = bool(re.search(
        r"red flag|beware|scam (alert|warning)|(?:^|[.!]\s*)warning:|never share|don'?t fall|how to spot|is a scam|are scams|blackmail|extortion|tell an adult", low))
    for pat, label, weight in SUSPICIOUS_PHRASES:
        if weight and not educational and (re.search(pat, low) or re.search(pat, folded)):
            add("suspicious_language", label, weight)
    if urls and re.search(r"@everyone|@here", low):
        add("mass_ping_link", "mass-ping (@everyone/@here) with a link", 1)

    bad = known_bad_domains()
    for url in urls[:50]:
        d = domain_of(url)
        if len(d) > 253 or any(len(x) > 63 for x in d.split('.')):
            add('malformed_domain', 'link has an oversized/invalid domain name', 1)
            continue
        if not d:
            continue
        if "@" in url.split("://", 1)[-1].split("/")[0]:
            add("url_userinfo_trick", f"link hides its real destination behind '@' ({d})", 2)
        if is_ip_host(d):
            add("ip_host", f"link goes to a raw IP address ({d})", 2)
            continue
        if d.startswith("xn--") or ".xn--" in d:
            add("punycode", f"domain {d} uses punycode (possible lookalike characters)", 1)
        if d in SHORTENERS:
            add("url_shortener", f"link is shortened ({d}), real destination is hidden", 1)
        if (d == "discord.com" or d.endswith(".discord.com") or d == "discordapp.com") \
                and re.search(r"[?&]scope=[^&\s]{0,200}guilds(?:\.|%2e)join\b", url):
            add("oauth_guilds_join",
                "Discord authorize link asks for guilds.join (join servers for you) - do not authorize, it can re-add you to servers forever; check Settings, Authorized Apps", 3)
        if d in ("login.live.com", "login.microsoftonline.com", "account.microsoft.com") \
                and re.search(r"/[^\s]{0,300}(oauth|authorize|client_id=)", url) \
                and re.search(r"\b(hypixel|minecraft|skyblock|verify|verification|claim|rank|coins)\b", low):
            add("microsoft_oauth_game_verify",
                "Microsoft sign-in link used for game verification - real Hypixel linking is in-game, this consent can hand over your account", 2)
        if _is_official(d):
            continue
        if "nitro" in d and re.search(r"\bclaim (your )?(gift|nitro|reward)\b", low):
            add("nitro_claim", "gift claim on an unofficial Nitro domain", 3)
        bad_map = bad if d not in SHORTENERS else {}  # feeds list shortener roots; that alone is not phishing
        source = bad_map.get(d) or next((bad_map[p] for p in
            (".".join(d.split(".")[i:]) for i in range(1, len(d.split(".")) - 1)) if p in bad_map), None)
        if source:
            add("known_phishing_domain",
                f"domain {d} is on a known phishing list ({source})", 3)
            continue
        if any(d.endswith(t) for t in SUSPICIOUS_TLDS):
            add("suspicious_tld", f"domain {d} uses a high-abuse TLD", 1)
        squashed = _squash(d)
        for brand in OFFICIAL:
            if brand in squashed:
                add("brand_lookalike",
                    f"domain {d} looks like {brand} but is not an official {brand} domain", 2)
                break
    return findings
