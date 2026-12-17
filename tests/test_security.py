"""Adversarial/security regression tests (2026-12-16 audit).

Each test pins a concrete attack that worked (or would have) before the fix.
"""
import json
import os
import stat
import time

import pytest
from pydantic import ValidationError

from verix.bot.events import handle_message_text, warning_text
from verix.bot.ratelimit import Cooldown
from verix.config import Settings
from verix.detection.classifier import classify
from verix.intelligence import feeds
from verix.storage.database import connect, detection_stats, record_detection


# --- ReDoS / CPU bounds ---------------------------------------------------
@pytest.mark.parametrize("text", [
    "send " + "1." * 50_000,                       # was 26.7s before the fix
    "send " + "1." * 50_000 + " eth double back",
    "limited time " + "x " * 50_000,
    "dm me for " + "x " * 50_000,
    "a " * 50_000,                                  # spaced-letter collapse
    "https://" + "a" * 100_000 + ".xyz/",           # oversized label
    " ".join(f"https://discord-nitro{i}.xyz" for i in range(300)),
    "\u200b" * 100_000 + "free nitro",
])
def test_pathological_inputs_are_fast_and_bounded(text):
    start = time.perf_counter()
    r = classify(text)
    assert time.perf_counter() - start < 2.0
    assert len(r["explanation"]) <= 1000
    assert all(len(f["detail"]) <= 220 for f in r["findings"])


def test_send_money_pattern_still_matches():
    assert classify("Send 0.1 BTC and get 0.2 BTC back")["risk_level"] >= 2


# --- Mention / markdown injection -----------------------------------------
def test_finding_details_cannot_ping_or_format():
    r = classify("check https://**discord**-nitro.xyz/@everyone")
    blob = r["explanation"] + warning_text({**r, "findings": r["findings"]})
    for bad in ("@everyone", "@here", "<@", "**discord**", "`"):
        assert bad not in blob


def test_poisoned_feed_source_cannot_ping(tmp_path, monkeypatch):
    f = tmp_path / "feed.json"
    f.write_text(json.dumps({"domains": {"evil-example.com": "@everyone <@123> `x`"}}))
    feeds._reset_cache()
    monkeypatch.setattr(feeds, "DEFAULT_PATH", f)
    from verix.detection import rules
    monkeypatch.setattr(rules, "known_bad_domains", lambda: feeds.known_bad_domains(f))
    r = classify("go https://evil-example.com/login")
    assert r["risk_level"] == 3
    assert "@" not in r["explanation"] and "<" not in r["explanation"]
    feeds._reset_cache()


# --- Feed poisoning ---------------------------------------------------------
def _load(tmp_path, payload):
    f = tmp_path / "feed.json"
    f.write_text(json.dumps(payload))
    feeds._reset_cache()
    out = feeds.known_bad_domains(f)
    feeds._reset_cache()
    return out


def test_feed_rejects_tld_official_suffix_and_junk(tmp_path):
    out = _load(tmp_path, {"domains": {
        "com": "x", "discord.com": "x", "sub.discord.com": "x",
        "co.uk": "x", "github.io": "x", "*.com": "x", "EVIL.COM": "Feed Name!",
        "a" * 300 + ".com": "x", "-bad-.com": "x", "ok-evil.com": 123,
    }})
    assert set(out) == {"evil.com", "ok-evil.com"}
    assert out["evil.com"] == "feed-name"


@pytest.mark.parametrize("payload", [
    {"domains": ["com"]}, {"domains": "com"}, ["x"], {"domains": None}, 42,
])
def test_malformed_feed_degrades_not_crashes(tmp_path, payload):
    assert _load(tmp_path, payload) == {}


def test_oversized_feed_file_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(feeds, "MAX_FILE_BYTES", 10)
    assert _load(tmp_path, {"domains": {"evil.com": "x"}}) == {}


def test_feed_reload_on_change(tmp_path):
    f = tmp_path / "feed.json"
    f.write_text(json.dumps({"domains": {"one-evil.com": "x"}}))
    feeds._reset_cache()
    assert "one-evil.com" in feeds.known_bad_domains(f)
    f.write_text(json.dumps({"domains": {"two-evil.com": "x"}}))
    os.utime(f, ns=(1, 1))
    assert "two-evil.com" in feeds.known_bad_domains(f)
    feeds._reset_cache()


# --- Token / config ---------------------------------------------------------
def test_secrets_never_in_repr():
    s = Settings(discord_token="FAKE_TOKEN_X", cloud_ai_api_key="FAKE_KEY_Y")
    assert "FAKE_TOKEN_X" not in repr(s) and "FAKE_KEY_Y" not in repr(s)
    assert s.has_discord_token


@pytest.mark.parametrize("kw", [
    {"warn_threshold": 0}, {"warn_threshold": 9},
    {"database_path": "../../etc/x.db"}, {"database_path": "/etc/x.db"},
    {"database_path": "data/x.txt"}, {"database_path": "data/x.db\x00"},
    {"log_level": "VERBOSE"}, {"retention_days": 1},
])
def test_dangerous_config_rejected(kw):
    with pytest.raises(ValidationError):
        Settings(**kw)


def test_warn_threshold_zero_cannot_warn_on_clean():
    assert handle_message_text("hello", "g", "c", "m", warn_threshold=0)["action"] == "none"


# --- SQLite -----------------------------------------------------------------
def test_db_file_is_private_and_injection_inert(tmp_path):
    db = tmp_path / "t.db"
    conn = connect(str(db))
    record_detection(conn, "g'; DROP TABLE detections;--", "c", "m", "url", 99,
                     "x" * 5000 + "\x1b[31m", "2026-12-16T00:00:00+00:00")
    row = conn.execute("SELECT guild_id, risk_level, length(explanation) "
                       "FROM detections").fetchone()
    assert row[0] == "invalid" and row[1] == 3 and row[2] <= 1000
    assert detection_stats(conn, "g' OR '1'='1")["total"] == 0
    if os.name == "posix":
        assert stat.S_IMODE(db.stat().st_mode) == 0o600


def test_db_symlink_refused(tmp_path):
    target = tmp_path / "real.db"
    connect(str(target)).close()
    link = tmp_path / "link.db"
    link.symlink_to(target)
    with pytest.raises(ValueError):
        connect(str(link))


def test_retention_prunes_old_rows(tmp_path):
    conn = connect(str(tmp_path / "t.db"))
    record_detection(conn, "g", "c", "m", "message", 1, "old", "2020-01-01T00:00:00+00:00")
    conn.close()
    conn = connect(str(tmp_path / "t.db"), retention_days=90)
    assert detection_stats(conn)["total"] == 0


def test_db_failure_does_not_suppress_warning():
    class Broken:
        def execute(self, *a):
            raise RuntimeError("disk full")
    r = handle_message_text("free nitro discord-nitro.xyz", "g", "c", "m", conn=Broken())
    assert r["action"] in ("warn", "mod_alert") and r["detection_id"] is None


# --- Abuse / rate limiting ----------------------------------------------------
def test_cooldown_blocks_spam_and_bounds_memory():
    cd = Cooldown(60, max_keys=3)
    assert cd.allow("u1") and not cd.allow("u1")
    assert cd.allow("u2") and cd.allow("u3")
    assert not cd.allow("u4")  # key-flood cannot grow the dict without bound
