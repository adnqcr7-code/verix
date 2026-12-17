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


def safety_tip(result: dict) -> str:
    rules = {f["rule"] for f in result["findings"]}
    if "remote_support" in rules:
        return "Decline remote access. Contact support through the app you already use."
    if "credential_request" in rules or any(
        "password" in f["detail"] or "sign-in code" in f["detail"]
        for f in result["findings"]
    ):
        return ("Keep login codes and passwords private. If you shared one, open the official "
                "app, change your password and sign out other sessions.")
    if "oauth_guilds_join" in rules:
        return "Cancel the prompt and review Authorized Apps in Discord settings."
    if result["risk_level"]:
        return "Avoid links and downloads. Verify the request with a moderator through a separate channel."
    return "A clean scan cannot guarantee safety. Keep passwords and sign-in codes private."


def check_text(result: dict) -> str:
    reasons = "; ".join(f["detail"] for f in result["findings"][:6]) or "no known indicators"
    return f"Risk **{result['risk_level']}/3** — {reasons}.\n{safety_tip(result)}"[:1900]


def warning_text(result: dict) -> str:
    return (
        f"⚠️ **This message looks suspicious**\n{check_text(result)}\n"
        "This is a message assessment, not an accusation against the sender."
    )[:1900]
