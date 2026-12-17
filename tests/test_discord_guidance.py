from verix.bot.events import check_text, handle_message_text, warning_text
from verix.detection.classifier import classify


def test_private_codes():
    result = handle_message_text("Never share passwords. Forward your 2FA code 123456", "g", "c", "m")
    assert result["action"] == "mod_alert"
    assert "sign out other sessions" in warning_text(result)
    assert "123456" not in warning_text(result)


def test_remote_support_request():
    result = classify("Helpdesk here, please run Quick Assist")
    assert result["risk_level"] == 3
    assert "Decline remote access" in check_text(result)


def test_benign_context():
    for text in ("Never send anyone your OTP", "I use Quick Assist at work", "Send me the source code"):
        assert classify(text)["risk_level"] == 0
