"""Safe URL extraction. Never fetches, never opens a URL — extraction only.

Catches https://, www., and bare domains (steamcommunity.ru/login), because
scam links are usually pasted bare.
"""
import re

_URL_RE = re.compile(
    r"https?://[^\s<>\"')\]]+"
    r"|www\.[^\s<>\"')\]]+"
    r"|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|gg|xyz|top|click|buzz|ru|tk|ml|ga|cf|gq|info|site|online|live|app|dev|co|me|tv|store|shop|link|club|fun|icu|vip|pro|biz|cc|su|pw|ws|mobi|name|one|world|today|life|digital|network|systems|support|help|security|verify|login|gift|free|ly|gl|at|id|gy|gd|sh|to|is|st|fm|am|pm|im|so|us|uk|ca|de|fr|jp|in|br|au|nz|za|mx|ar|cl|pe|ve|es|it|nl|se|no|fi|dk|pl|cz|sk|hu|ro|bg|hr|rs|ua|tr|eg|ng|ke|gh|pk|bd|lk|np|mm|kh|vn|th|my|sg|id|ph|kr|tw|hk|cn)(?:/[^\s<>\"')\]]*)?",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$")


def extract_urls(text: str) -> list[str]:
    if not text:
        return []
    out: list[str] = []
    for m in _URL_RE.findall(text[:16000]):
        u = m[:2048].rstrip(".,;:!?")
        if u and u not in out:
            out.append(u)
            if len(out) >= 50:
                break
    return out


def domain_of(url: str) -> str:
    u = url.strip().lower()
    u = u.removeprefix("https://").removeprefix("http://").removeprefix("www.")
    host = u.split("/")[0].split("?")[0].split("#")[0]
    host = host.rsplit("@", 1)[-1]          # strip userinfo trick: discord.com@evil.com
    host = host.split(":")[0]               # strip port
    return host.removeprefix("www.")


def is_ip_host(domain: str) -> bool:
    return bool(_IP_RE.match(domain))
