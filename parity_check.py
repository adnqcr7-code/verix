"""Python/JS parity: same corpus, same risk levels (feed-dependent cases excluded
by loading the same known-bad set into JS via loadFeed cache injection)."""
import json, subprocess, sys
sys.path.insert(0, "src"); sys.path.insert(0, ".")
from verix.detection.classifier import classify
from tests.corpus import SCAMS, LEGIT

texts = [t for t, _ in SCAMS] + LEGIT
py = [classify(t)["risk_level"] for t in texts]
js_code = """
const fs=require('fs');
const {classify, loadFeed} = require('../verix-vercel/lib/detect');
(async()=>{
  await loadFeed();
  const texts=JSON.parse(fs.readFileSync(0,'utf8'));
  console.log(JSON.stringify(texts.map(t=>classify(t).level)));
})();
"""
out = subprocess.run(["node", "-e", js_code], input=json.dumps(texts),
                     capture_output=True, text=True, cwd=".")
js = json.loads(out.stdout.strip().splitlines()[-1])
diffs = [(texts[i], py[i], js[i]) for i in range(len(texts)) if py[i] != js[i]]
print(f"parity: {len(texts)-len(diffs)}/{len(texts)} identical risk levels")
for t, a, b in diffs: print(f"DIFF py={a} js={b}  {t}")
sys.exit(1 if diffs else 0)
