import { analyze } from "./engine.mjs";

const byId = id => document.getElementById(id);
const input = byId("message");
const results = byId("findings");
function select(mode) {
  for (const name of ["id", "message"]) {
    byId("tab-" + name).setAttribute("aria-pressed", String(name === mode));
    byId(name + "-panel").hidden = name !== mode;
  }
  (mode === "id" ? byId("q") : input).focus();
}
for (const mode of ["id", "message"]) {
  byId("tab-" + mode).addEventListener("click", () => select(mode));
}

function append(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  results.append(node);
  return node;
}
input.addEventListener("input", () => results.replaceChildren());
byId("scan-form").addEventListener("submit", event => {
  event.preventDefault();
  results.replaceChildren();
  if (!input.value.trim()) return append("p", "Paste a message first.");
  const {score, signals, indicators} = analyze(input.value);
  const priority = score >= 70 ? "High priority" : score >= 30 ? "Review carefully" :
    score ? "Some warning signs" : "No rules matched";
  append("h2", priority + " · " + score + "/100");
  append("p", "English rule score only. It can miss scams or flag legitimate messages.");
  for (const reason of signals) append("p", "• " + reason);
  if (indicators.length) append("p", "Found in the text · " + indicators.join(" · "));
  append("p", "Verify the sender separately. Never share login codes or scan a sign-in QR code for someone else.");
  const ids = indicators.filter(value => /^\d{17,19}$/.test(value));
  if (ids.length) append("p", "These numbers may refer to other accounts or messages. Confirm the sender’s ID in Discord.");
  for (const id of ids) {
    const button = append("button", "Check ID " + id);
    button.type = "button";
    button.addEventListener("click", () => {
      select("id");
      byId("q").value = id;
      byId("search-form").requestSubmit();
    });
  }
  append("a", "Start a private report →").href = "report.html";
});
