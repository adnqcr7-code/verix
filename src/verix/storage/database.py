"""SQLite detections store.

Privacy posture (owner fear: a DB leak kills the project): rows hold only
guild/channel/message IDs, risk level and a capped, sanitised explanation —
never message text, never usernames, never tokens. The file is forced to
0600, deleted rows are vacuumed out of freelist pages (secure_delete), and
rows older than the retention window are pruned on connect so a leak's
blast radius and disk-fill DoS stay bounded. All queries are parameterised.
"""
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import SCHEMA

_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _chmod_private(p: Path) -> None:
    if os.name == "posix":
        for suffix in ("", "-wal", "-shm", "-journal"):
            f = Path(str(p) + suffix)
            if f.exists() and not f.is_symlink():
                f.chmod(0o600)


def connect(path: str, retention_days: int = 90) -> sqlite3.Connection:
    p = Path(path)
    if str(path) != ":memory:":
        if p.is_symlink():
            raise ValueError("database path is a symlink; refusing to follow it")
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(str(p), timeout=10)
    conn.execute("PRAGMA secure_delete=ON")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(SCHEMA)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_detections_created "
                 "ON detections(created_at)")
    conn.commit()
    prune_detections(conn, retention_days)
    if str(path) != ":memory:":
        _chmod_private(p)
    return conn


def prune_detections(conn, retention_days: int = 90) -> int:
    cutoff = (datetime.now(timezone.utc)
              - timedelta(days=max(1, int(retention_days)))).isoformat()
    cur = conn.execute("DELETE FROM detections WHERE created_at < ?", (cutoff,))
    conn.commit()
    return cur.rowcount


def _clean_id(value: object) -> str:
    v = str(value)
    return v if _ID_RE.match(v) else "invalid"


def record_detection(conn, guild_id, channel_id, message_id, indicator_type,
                     risk_level, explanation, created_at):
    explanation = _CONTROL_RE.sub(" ", str(explanation))[:1000]
    cur = conn.execute(
        "INSERT INTO detections (guild_id, channel_id, message_id, indicator_type,"
        " risk_level, explanation, created_at) VALUES (?,?,?,?,?,?,?)",
        (_clean_id(guild_id), _clean_id(channel_id), _clean_id(message_id),
         indicator_type if indicator_type in {"url", "message"} else "message",
         min(3, max(0, int(risk_level))), explanation, str(created_at)[:40]),
    )
    conn.commit()
    return cur.lastrowid


def detection_stats(conn, guild_id: str | None = None) -> dict:
    if guild_id:
        if not _ID_RE.match(str(guild_id)):
            return {"total": 0, "by_level": {}}
        rows = conn.execute(
            "SELECT risk_level, COUNT(*) FROM detections WHERE guild_id=? "
            "GROUP BY risk_level", (str(guild_id),))
    else:
        rows = conn.execute(
            "SELECT risk_level, COUNT(*) FROM detections GROUP BY risk_level")
    by_level = {int(k): v for k, v in rows}
    return {"total": sum(by_level.values()), "by_level": by_level}
