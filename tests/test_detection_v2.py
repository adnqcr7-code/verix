from verix.detection.classifier import classify
from verix.detection.urls import extract_urls, domain_of
from verix.bot.events import handle_message_text, warning_text
from verix.storage.database import connect, detection_stats


def test_bare_domain_caught():
    assert classify("verify your account at steamcommunity.ru/login")["risk_level"] >= 3

def test_official_domains_clean():
    for u in ["https://discord.com/channels/1", "https://steamcommunity.com/id/x",
              "https://www.roblox.com/games/1", "https://youtube.com/watch?v=1"]:
        assert classify(f"check {u}")["risk_level"] == 0, u

def test_lookalike_tricks():
    assert classify("login disc0rd-login.com")["risk_level"] >= 2
    assert classify("go https://discord.com@evil.xyz/login")["risk_level"] >= 3
    assert classify("@everyone free robux bit.ly/abc")["risk_level"] >= 2
    assert classify("claim at http://185.220.1.5/login")["risk_level"] >= 2

def test_normal_chat_clean():
    assert classify("game night at 8? bring snacks. see docs.google.com later")["risk_level"] == 0

def test_extract_bare_and_domain():
    assert "steamcommunity.ru/login" in extract_urls("go steamcommunity.ru/login now")
    assert domain_of("https://discord.com@evil.xyz/x") == "evil.xyz"

def test_handle_records_and_warns(tmp_path):
    conn = connect(str(tmp_path / "t.db"))
    r = handle_message_text("free nitro discord-nitro.xyz", "g", "c", "m", conn=conn)
    assert r["action"] == "mod_alert" and r["detection_id"] == 1
    assert "not an accusation" in warning_text(r)
    assert detection_stats(conn, "g")["total"] == 1
    clean = handle_message_text("hello everyone", "g", "c", "m2", conn=conn)
    assert clean["action"] == "none"
