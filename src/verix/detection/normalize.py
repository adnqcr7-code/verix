"""Undo scammer obfuscation before matching: homoglyphs, zero-width chars,
fullwidth text, spaced-out letters, defanged links, leetspeak."""
import re
import unicodedata

_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
    "ο": "o", "α": "a", "е": "e", "ρ": "p", "τ": "t", "ν": "v", "κ": "k",
    "０": "0", "１": "1", "３": "3", "４": "4", "５": "5",
})
_ZERO_WIDTH = re.compile(r"[​-‏⁠﻿­]")
_SPACED = re.compile(r"\b(?:[a-z0-9][ ._-]){3,}[a-z0-9]\b")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", (text or "")[:16000])
    t = _ZERO_WIDTH.sub("", t).translate(_CONFUSABLES).lower()
    t = t.replace("[.]", ".").replace("(.)", ".").replace("(dot)", ".").replace("[dot]", ".").replace("hxxp", "http")
    t = re.sub(r"\bdot\b", ".", t) if " dot " in t else t
    # collapse s p a c e d / d.o.t.t.e.d words
    t = _SPACED.sub(lambda m: re.sub(r"[ ._-]", "", m.group(0)), t)
    return t


def leet_fold(text: str) -> str:
    return text.translate(_LEET)
