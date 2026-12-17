#!/usr/bin/env python3
"""Run VERIX gateway bot (slash commands + auto-warn). Token from stdin only."""
import getpass, sys
sys.path.insert(0, "src")
from verix.bot.client import build_bot
token = (getpass.getpass("Discord bot token (hidden): ") if sys.stdin.isatty()
         else sys.stdin.readline()).strip()
if not token:
    raise SystemExit("no token given")
build_bot().run(token)
