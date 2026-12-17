"""VERIX Discord bot.

Reads server messages, classifies them locally (rules first, no cloud),
records detections, warns on risk >= threshold, and sends risk-3 alerts to
a mod channel when configured. Never bans, never deletes, never accuses.
Token only from env. Minimum permissions; message-content intent is required
for detection and must be enabled in the Discord Developer Portal.
"""
import os

import discord
from discord import app_commands
from discord.ext import commands

from ..config import settings
from ..detection.classifier import classify
from ..logging_config import setup_logging
from ..storage.database import connect, detection_stats
from .events import handle_message_text, warning_text
from .ratelimit import Cooldown

NO_MENTIONS = discord.AllowedMentions.none()

log = setup_logging(settings.log_level)


class VerixBot(commands.Bot):
    def __init__(self, conn=None, alert_channel_id=None, warn_threshold: int = 2):
        # Least privilege: guilds + guild messages + content only. No members,
        # presences, reactions, typing, or DM intents.
        intents = discord.Intents.none()
        intents.guilds = True
        intents.guild_messages = True
        intents.message_content = True
        super().__init__(command_prefix="!verix ", intents=intents, help_command=None,
                         proxy=os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"))
        self.conn = conn
        self.alert_channel_id = alert_channel_id
        self.warn_threshold = warn_threshold
        self._synced = False
        self.cmd_cooldown = Cooldown(5)      # per user, slash + prefix
        self.warn_cooldown = Cooldown(60)    # per (channel, author)
        self.alert_cooldown = Cooldown(30)   # per channel

    async def _sync_once(self):
        if self._synced or not self.guilds:
            return
        self._synced = True  # set first: reconnects must not re-sync (rate limits)
        for guild in self.guilds:
            self.tree.copy_global_to(guild=guild)
            await self.tree.sync(guild=guild)

    async def setup_hook(self):
        await self._sync_once()

    async def on_ready(self):
        await self._sync_once()  # setup_hook can run before guilds load
        log.info("VERIX connected as %s in %d server(s)", self.user, len(self.guilds))
        print(f"VERIX is online as {self.user} — in {len(self.guilds)} server(s). "
              "Try: !verix check free nitro at discord-nitro.xyz")

    async def on_message(self, message: discord.Message):
        if message.author.bot or message.guild is None:
            return  # no bots, no DMs — servers only, by design
        await self.process_commands(message)
        if message.content.startswith("!verix"):
            return
        try:
            result = handle_message_text(
                message.content, str(message.guild.id), str(message.channel.id),
                str(message.id), conn=self.conn, warn_threshold=self.warn_threshold,
            )
        except Exception as exc:  # never let one message kill handling / leak internals
            log.warning("message handling failed: %s", type(exc).__name__)
            return
        if result["action"] not in ("warn", "mod_alert"):
            return
        if self.warn_cooldown.allow((message.channel.id, message.author.id)):
            await message.reply(warning_text(result), mention_author=False,
                                allowed_mentions=NO_MENTIONS)
        if result["action"] == "mod_alert":
            channel = (self.get_channel(self.alert_channel_id)
                       if self.alert_channel_id else None)
            # Same-guild only: a misconfigured channel ID must not leak one
            # server's alerts (author + message link) into another server.
            if (channel is not None and channel.id != message.channel.id
                    and getattr(channel, "guild", None) is not None
                    and channel.guild.id == message.guild.id
                    and self.alert_cooldown.allow(message.channel.id)):
                await channel.send(
                    f"{result['alert']}\nMessage: {message.jump_url} "
                    f"by {message.author.mention}"[:1900],
                    allowed_mentions=NO_MENTIONS)


def build_bot() -> VerixBot:
    bot = VerixBot(
        conn=connect(settings.database_path, retention_days=settings.retention_days),
        alert_channel_id=settings.discord_alert_channel_id,
        warn_threshold=settings.warn_threshold,
    )

    @bot.event
    async def on_command_error(ctx, error):
        if isinstance(error, (commands.CommandNotFound, commands.CheckFailure)):
            return  # silent: error replies to spam are amplification
        log.warning("command failed: %s", type(error).__name__)
        await ctx.send("VERIX hit an error handling that. Nothing was recorded.",
                       allowed_mentions=NO_MENTIONS)

    @bot.tree.error
    async def on_app_command_error(interaction, error):
        log.warning("slash command failed: %s", type(error).__name__)
        if not interaction.response.is_done():
            await interaction.response.send_message(
                "VERIX hit an error handling that. Nothing was recorded.",
                ephemeral=True, allowed_mentions=NO_MENTIONS)

    @bot.tree.command(name="ping", description="Check VERIX is alive")
    async def slash_ping(interaction: discord.Interaction):
        if not bot.cmd_cooldown.allow(interaction.user.id):
            await interaction.response.send_message("Slow down a sec.", ephemeral=True)
            return
        await interaction.response.send_message(
            "VERIX is watching. Risk levels are about messages, not people.",
            ephemeral=True, allowed_mentions=NO_MENTIONS)

    @bot.tree.command(name="check", description="Check a message or link for scam indicators")
    @app_commands.describe(text="The message or link to check")
    async def slash_check(interaction: discord.Interaction, text: str):
        if not bot.cmd_cooldown.allow(interaction.user.id):
            await interaction.response.send_message("Slow down a sec.", ephemeral=True)
            return
        r = classify(text)
        reasons = "; ".join(f["detail"] for f in r["findings"][:6]) or "no known indicators"
        await interaction.response.send_message(
            f"Risk **{r['risk_level']}/3** — {reasons}."[:1900],
            ephemeral=True, allowed_mentions=NO_MENTIONS)

    @bot.tree.command(name="stats", description="Detection counts for this server (mods)")
    @app_commands.default_permissions(manage_messages=True)
    async def slash_stats(interaction: discord.Interaction):
        if not bot.cmd_cooldown.allow(interaction.user.id):
            await interaction.response.send_message("Slow down a sec.", ephemeral=True)
            return
        s = detection_stats(bot.conn, str(interaction.guild_id) if interaction.guild_id else None)
        by = ", ".join(f"level {k}: {v}" for k, v in sorted(s["by_level"].items())) or "none yet"
        await interaction.response.send_message(
            f"Detections in this server: **{s['total']}** ({by}).",
            ephemeral=True, allowed_mentions=NO_MENTIONS)

    @bot.tree.command(name="help", description="What VERIX does")
    async def slash_help(interaction: discord.Interaction):
        await interaction.response.send_message(
            "**VERIX** — scam-link detection, rules first, no auto-bans.\n"
            "`/check` test a message/link · `/stats` counts · `/ping` status.\n"
            "I warn in-channel at risk 2+ and alert mods at risk 3.",
            ephemeral=True, allowed_mentions=NO_MENTIONS)

    @bot.command(name="ping")
    async def ping(ctx):
        if bot.cmd_cooldown.allow(ctx.author.id):
            await ctx.send("VERIX is watching. Risk levels are about messages, not people.",
                           allowed_mentions=NO_MENTIONS)

    @bot.command(name="check")
    async def check(ctx, *, text: str = ""):
        if not bot.cmd_cooldown.allow(ctx.author.id):
            return
        if not text:
            await ctx.send("Usage: `!verix check <message or link>`",
                           allowed_mentions=NO_MENTIONS)
            return
        r = classify(text)
        reasons = "; ".join(f["detail"] for f in r["findings"][:6]) or "no known indicators"
        await ctx.send(f"Risk **{r['risk_level']}/3** — {reasons}."[:1900],
                       allowed_mentions=NO_MENTIONS)

    @bot.command(name="stats")
    @commands.has_permissions(manage_messages=True)
    async def stats(ctx):
        if not bot.cmd_cooldown.allow(ctx.author.id):
            return
        s = detection_stats(bot.conn, str(ctx.guild.id) if ctx.guild else None)
        by = ", ".join(f"level {k}: {v}" for k, v in sorted(s["by_level"].items())) or "none yet"
        await ctx.send(f"Detections in this server: **{s['total']}** ({by}).",
                       allowed_mentions=NO_MENTIONS)

    @bot.command(name="help")
    async def help_cmd(ctx):
        await ctx.send(
            "**VERIX** — scam-link detection, rules first, no auto-bans.\n"
            "`!verix check <text>` test a message/link · `!verix stats` counts · "
            "`!verix ping` status.\n"
            "I warn in-channel at risk 2+ and alert mods at risk 3.",
            allowed_mentions=NO_MENTIONS)

    return bot


def run() -> None:
    import stat as _stat
    from pathlib import Path as _Path
    _env = _Path(".env")
    if _env.exists() and _env.stat().st_mode & (_stat.S_IRWXG | _stat.S_IRWXO):
        log.warning(".env is group/world-accessible; run: chmod 600 .env")
    if not settings.has_discord_token:
        raise SystemExit(
            "DISCORD_TOKEN is not set.\n"
            "1. discord.com/developers/applications -> New Application -> Bot -> Reset Token\n"
            "2. Bot page: turn ON 'Message Content Intent'\n"
            "3. Put the token in .env as DISCORD_TOKEN=... (never commit it)\n"
            "4. Invite the bot to your test server (see docs/setup.md), then run again.")
    build_bot().run(settings.discord_token.get_secret_value())


if __name__ == "__main__":
    run()
