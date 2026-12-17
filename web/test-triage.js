const test = require("node:test");
const assert = require("node:assert/strict");
const { triage, reviewQueue } = require("./lib/triage");

test("review priority uses signals, keeps text private and resists duplicate boosts", async () => {
  const high = await triage("Free Nitro! Scan this QR code immediately. private-name");
  assert.ok(high.score >= 70);
  assert.ok(!JSON.stringify(high).includes("private-name"));
  const reports = [{discord_id:"a"}, {discord_id:"a"}, {discord_id:"b", triage:high}];
  const queue = reviewQueue(reports);
  assert.equal(queue[0].discord_id, "b");
  assert.equal(queue[1].pending_for_id, 2);
  assert.equal(reports[0].pending_for_id, undefined);
});
