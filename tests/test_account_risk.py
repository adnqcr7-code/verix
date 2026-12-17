"""Account-risk signals: honest notes only, verdict from evidence entries."""
from verix.intelligence.account_risk import assess_account, username_signals

EPOCH = 1420070400000
NOW = 1798761600000  # 2027-01-01 UTC, fixed for determinism
DAY = 86400000


def snowflake(created_ms):
    return str(((created_ms - EPOCH) << 22) + 12345)


def codes(result):
    return {s["code"]: s["strength"] for s in result["signals"]}


def test_age_tiers():
    cases = [(0, "brand_new"), (3, "very_new"), (20, "new"), (60, "young"),
             (120, "settling"), (900, "established")]
    for days, tier in cases:
        r = assess_account(snowflake(NOW - days * DAY), now_ms=NOW)
        assert r["age_tier"] == tier, (days, r)
        assert r["verdict"] == "no_reports"


def test_future_and_prelaunch_ids():
    r = assess_account(snowflake(NOW + 90 * DAY), now_ms=NOW)
    assert r["age_tier"] == "invalid_future"
    assert codes(r)["account_age"] == "notable"
    r = assess_account(snowflake(1422748800000), now_ms=NOW)  # 2015-02-01
    assert r["age_tier"] == "pre_launch"


def test_leet_and_homoglyph_impersonation():
    for name in ["disc0rd_support", "discord.staff", "diiiscord-support",
                 "discоrd.staff", "DISCORD-verify"]:
        assert "fake_discord_authority" in codes(
            assess_account(username=name, now_ms=NOW)), name


def test_platform_crypto_giveaway_beaming():
    assert "fake_platform_support" in codes(
        assess_account(username="steam_support_team", now_ms=NOW))
    assert "crypto_support" in codes(
        assess_account(username="wallet_recovery_help", now_ms=NOW))
    assert "crypto_support" in codes(
        assess_account(username="seedphrase_support", now_ms=NOW))
    assert "giveaway_bait" in codes(
        assess_account(username="fr33_n1tro_claim", now_ms=NOW))
    assert "giveaway_bait" in codes(
        assess_account(username="mrbeast_official_giveaway", now_ms=NOW))
    assert "beaming" in codes(
        assess_account(username="robux.beaming.method", now_ms=NOW))
    assert "beaming" in codes(
        assess_account(username="cookie.logger", now_ms=NOW))


def test_name_alone_never_flags():
    r = assess_account("discord_support_official", now_ms=NOW)
    assert r["verdict"] == "need_id"
    r = assess_account(snowflake(NOW - DAY), username="discord_support",
                       now_ms=NOW)
    assert r["verdict"] == "no_reports"  # notes only, no accusation
    assert "young_plus_bait_name" in codes(r)


def test_flagged_only_from_evidence_entries():
    uid = snowflake(NOW - 900 * DAY)
    entry = {"discord_id": uid, "source": "test", "evidence_url": "https://x",
             "reason": "scam", "date": "2026-01-01", "status": "flagged"}
    assert assess_account(uid, entries=[entry], now_ms=NOW)["verdict"] == "flagged"
    assert assess_account(uid, entries=[], now_ms=NOW)["verdict"] == "no_reports"


def test_weak_structure_signals_only():
    r = assess_account(snowflake(NOW - 900 * DAY), username="jake847291",
                       now_ms=NOW)
    assert codes(r)["digit_suffix"] == "weak"
    assert r["verdict"] == "no_reports"
    assert codes(assess_account(username="support_main", now_ms=NOW))[
        "authority_word"] == "weak"


def test_no_false_positive_on_fan_names():
    got = codes(assess_account(username="steampunk_support_main", now_ms=NOW))
    assert "fake_platform_support" not in got
    got = codes(assess_account(snowflake(NOW - 900 * DAY),
                               username="alex_plays", now_ms=NOW))
    assert got == {"account_age": "info"}


def test_invisible_and_mixed_script():
    assert "invisible_chars" in codes(
        assess_account(username="discord​staff", now_ms=NOW))
    assert "mixed_scripts" in codes(
        assess_account(username="discоrd", now_ms=NOW))


def test_default_avatar_only_when_passed():
    uid = snowflake(NOW - 900 * DAY)
    assert "default_avatar" not in codes(assess_account(uid, now_ms=NOW))
    assert codes(assess_account(uid, avatar=None, now_ms=NOW))[
        "default_avatar"] == "weak"
    assert "default_avatar" in codes(assess_account(
        uid, avatar="https://cdn.discordapp.com/embed/avatars/3.png",
        now_ms=NOW))
    assert "default_avatar" not in codes(
        assess_account(uid, avatar="a_abc123hash", now_ms=NOW))


def test_username_signals_direct():
    assert username_signals("") == []
    assert username_signals("alex") == []
