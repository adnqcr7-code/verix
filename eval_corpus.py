import sys; sys.path.insert(0, "src"); sys.path.insert(0, ".")
from verix.detection.classifier import classify
from tests.corpus import SCAMS, LEGIT
tp = sum(classify(t)["risk_level"] >= 2 for t, _ in SCAMS)
fp = sum(classify(t)["risk_level"] >= 2 for t in LEGIT)
print(f"scams caught at risk>=2: {tp}/{len(SCAMS)}  legit false-positives: {fp}/{len(LEGIT)}")
for t, m in SCAMS:
    r = classify(t)
    if r["risk_level"] < m: print("MISS", r["risk_level"], "<", m, t)
for t in LEGIT:
    r = classify(t)
    if r["risk_level"] >= 2: print("FP", r["risk_level"], t, r["explanation"])
