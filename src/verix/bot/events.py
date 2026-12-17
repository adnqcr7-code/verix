"""Message handling: classify, record, decide the response.

Pure logic — no Discord objects here, so it is unit-testable without a token.
Never auto-ban, never accuse. Risk is about the message, not the person.
"""
from datetime import datetime, timezone

from ..ai.analyzer import analyze
from ..detection.urls import extract_urls
from ..moderation.alerts import alert_text
from ..storage.database import record_detection


def handle_message_text(text: str, guild_id: str, channel_id: str, message_id: str,
                        conn=None, warn_threshold: int = 2) -> dict:
    result = analyze(text)
    result.update({
        "guild_id": guild_id, "channel_id": channel_id,
        "message_id": message_id, "urls": extract_urls(text),
        "action": "none",
    })
    level = result["risk_level"]
    warn_threshold = min(3, max(1, int(warn_threshold)))
    if level >= 1 and conn is not None:
        try:
            result["detection_id"] = record_detection(
                conn, guild_id, channel_id, message_id,
                "url" if result["urls"] else "message", level, result["explanation"],
                datetime.now(timezone.utc).isoformat(),
            )
        except Exception:  # DB full/locked must never suppress the warning itself
            result["detection_id"] = None
    if level >= 3:
        result["action"] = "mod_alert"
        result["alert"] = alert_text(guild_id, channel_id, level, result["explanation"])
    elif level >= warn_threshold:
        result["action"] = "warn"
    elif level == 1:
        result["action"] = "monitor"
    return result


def warning_text(result: dict) -> str:
    reasons = "; ".join(f["detail"] for f in result["findings"][:6])
    return (
        f"⚠️ **Careful — that link/message looks suspicious** (risk {result['risk_level']}/3).\n"
        f"Why: {reasons}.\n"
        "Don't log in or download anything from it until a mod checks. "
        "This is about the message, not an accusation against the sender."
    )[:1900]
