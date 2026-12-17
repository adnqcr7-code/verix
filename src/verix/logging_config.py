import logging
import sys


def setup_logging(level: str = "INFO") -> logging.Logger:
    logging.basicConfig(level=getattr(logging, str(level).upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s",
                        stream=sys.stdout)
    # discord.py/aiohttp at DEBUG log gateway payloads (i.e. message content)
    # into the journal. Cap them at WARNING whatever VERIX's own level is.
    for name in ("discord", "aiohttp", "websockets"):
        logging.getLogger(name).setLevel(logging.WARNING)
    return logging.getLogger("verix")
