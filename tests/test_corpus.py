from verix.detection.classifier import classify
from tests.corpus import SCAMS, LEGIT

def test_scam_recall():
    missed = [(t, classify(t)["risk_level"], m) for t, m in SCAMS if classify(t)["risk_level"] < m]
    assert not missed, f"missed/under-scored scams: {missed}"

def test_legit_precision():
    flagged = [(t, classify(t)["risk_level"]) for t in LEGIT if classify(t)["risk_level"] >= 2]
    assert not flagged, f"false positives (risk>=2): {flagged}"
