"""Local classifier entry point — rule engine first. AI adapters plug in here later, never bypassing rules."""
from .rules import check_rules
from .scoring import risk_level, explain

MAX_TEXT = 8000  # Discord caps messages at 4000; slash input at 6000. Bound CPU regardless of caller.

def classify(text: str) -> dict:
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    findings = check_rules(text[:MAX_TEXT])
    weight = sum(f["weight"] for f in findings)
    level = risk_level(weight, len(findings))
    return {"risk_level": level, "findings": findings, "explanation": explain(level, findings)}
