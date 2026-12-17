"""Tiny in-memory cooldowns: command/warning spam must not turn VERIX into
an amplifier or get the bot rate-limited/banned by Discord."""
import time


class Cooldown:
    def __init__(self, seconds: float, max_keys: int = 10_000):
        self.seconds = seconds
        self.max_keys = max_keys
        self._seen: dict[object, float] = {}

    def allow(self, key: object) -> bool:
        now = time.monotonic()
        last = self._seen.get(key)
        if last is not None and now - last < self.seconds:
            return False
        if len(self._seen) >= self.max_keys:  # bound memory under key-flooding
            self._seen = {k: v for k, v in self._seen.items()
                          if now - v < self.seconds}
            if len(self._seen) >= self.max_keys:
                return False
        self._seen[key] = now
        return True
