// Set theme before paint: saved choice wins, otherwise system preference.
// (Same mechanism as app.js; this file is loaded in <head> for that reason.)
(function(){
  var saved = null;
  try { saved = localStorage.getItem("verix-theme"); } catch(e) {}
  var dark = saved ? saved === "dark"
    : window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "dark" : "light";
})();

document.addEventListener("DOMContentLoaded", function(){
  "use strict";

  /* ---------- Theme toggle ---------- */
  var toggle = document.getElementById("theme-toggle");
  var label = document.getElementById("theme-label");
  function syncToggle(){
    var dark = document.documentElement.dataset.theme === "dark";
    label.textContent = dark ? "Light" : "Dark";
    toggle.setAttribute("aria-pressed", dark ? "true" : "false");
  }
  toggle.addEventListener("click", function(){
    var next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("verix-theme", next); } catch(e) {}
    syncToggle();
  });
  syncToggle();

  /* ---------- Helpers (textContent / createElement only) ---------- */
  function el(tag, cls, text){
    var n = document.createElement(tag);
    if(cls) n.className = cls;
    if(text != null) n.textContent = text;
    return n;
  }
  function iconNode(name){
    var paths = {
      ok: [["path",{d:"M4 12.5l5 5L20 6.5"}]],
      warn: [["circle",{cx:"12",cy:"12",r:"9"}],["path",{d:"M12 8v5"}],["circle",{cx:"12",cy:"16.4",r:"0.6",fill:"currentColor"}]],
      error: [["circle",{cx:"12",cy:"12",r:"9"}],["path",{d:"M9 9l6 6M15 9l-6 6"}]],
      copy: [["rect",{x:"9",y:"9",width:"11",height:"11",rx:"2"}],["path",{d:"M5 15V6a2 2 0 0 1 2-2h9"}]]
    }[name] || [];
    var svg = document.createElementNS("http://www.w3.org/2000/svg","svg");
    svg.setAttribute("viewBox","0 0 24 24"); svg.setAttribute("fill","none");
    svg.setAttribute("stroke","currentColor"); svg.setAttribute("stroke-width","2");
    svg.setAttribute("stroke-linecap","round"); svg.setAttribute("stroke-linejoin","round");
    svg.setAttribute("aria-hidden","true");
    paths.forEach(function(p){
      var n = document.createElementNS("http://www.w3.org/2000/svg", p[0]);
      Object.keys(p[1]).forEach(function(k){ n.setAttribute(k, p[1][k]); });
      svg.appendChild(n);
    });
    return svg;
  }

  /* ---------- Form ---------- */
  var form = document.getElementById("appeal-form");
  var status = document.getElementById("form-status");
  var submitBtn = document.getElementById("submit-btn");
  var submitLabel = document.getElementById("submit-label");
  var fields = {
    discordId: document.getElementById("discord-id"),
    caseId: document.getElementById("case-id"),
    explanation: document.getElementById("explanation"),
    contact: document.getElementById("contact"),
    confirm: document.getElementById("confirm")
  };

  function setError(input, message){
    var err = document.getElementById(input.id + "-error");
    if(message){
      err.textContent = "";
      err.appendChild(iconNode("warn"));
      err.appendChild(el("span", null, message));
      err.hidden = false;
      input.setAttribute("aria-invalid", "true");
      return false;
    }
    err.textContent = "";
    err.hidden = true;
    input.removeAttribute("aria-invalid");
    return true;
  }

  function validate(){
    var ok = true, firstBad = null;
    function check(input, message){
      var good = setError(input, message);
      if(!good){ ok = false; if(!firstBad) firstBad = input; }
    }
    var id = fields.discordId.value.trim();
    if(!id) check(fields.discordId, "Enter your Discord user ID.");
    else if(!/^\d{17,19}$/.test(id)) check(fields.discordId, "That doesn\u2019t look like a user ID. It should be 17\u201319 digits, no letters or spaces.");
    else check(fields.discordId, null);

    var caseId = fields.caseId.value.trim();
    if(caseId && !/^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/.test(caseId)) check(fields.caseId, "That case ID doesn\u2019t look right \u2014 letters, numbers, dashes only, or leave it blank.");
    else check(fields.caseId, null);

    var explanation = fields.explanation.value.trim();
    if(!explanation) check(fields.explanation, "Tell us why the listing should be removed.");
    else if(explanation.length < 40) check(fields.explanation, "Add a bit more detail \u2014 at least 40 characters (" + explanation.length + " so far).");
    else check(fields.explanation, null);

    var contact = fields.contact.value.trim();
    if(!contact) check(fields.contact, "Add a contact so the team can reply with the decision.");
    else if(contact.length < 3) check(fields.contact, "That contact looks too short \u2014 use a Discord username or an email.");
    else if(contact.indexOf("@") !== -1 && contact.indexOf(".") === -1 && /\s/.test(contact)) check(fields.contact, "That contact doesn\u2019t look like a Discord username or an email.");
    else check(fields.contact, null);

    if(!fields.confirm.checked) check(fields.confirm, "Please confirm this is your account, or that you\u2019re authorized to appeal for it.");
    else check(fields.confirm, null);

    if(firstBad) firstBad.focus();
    return ok;
  }

  Object.keys(fields).forEach(function(key){
    var input = fields[key];
    input.addEventListener("input", function(){ setError(input, null); });
    input.addEventListener("change", function(){ setError(input, null); });
  });

  var count = document.getElementById("explanation-count");
  fields.explanation.addEventListener("input", function(){
    count.textContent = fields.explanation.value.length + " / 4000";
  });

  function payload(){
    return {
      discord_id: fields.discordId.value.trim(),
      case_id: fields.caseId.value.trim() || null,
      explanation: fields.explanation.value.trim(),
      contact: fields.contact.value.trim(),
      confirm_ownership: fields.confirm.checked
    };
  }

  function summaryText(){
    var p = payload();
    var lines = [
      "VERIX appeal \u2014 wrongly listed",
      "Discord user ID: " + p.discord_id,
      "Case ID: " + (p.case_id || "(not provided)"),
      "Explanation: " + p.explanation,
      "Contact: " + p.contact,
      "Confirmed own / authorized account: " + (p.confirm_ownership ? "yes" : "no")
    ];
    return lines.join("\n");
  }

  function copySummary(btn){
    var text = summaryText();
    function done(){
      btn.textContent = "";
      btn.appendChild(iconNode("ok"));
      btn.appendChild(el("span", null, "Copied"));
    }
    function fallback(){
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); done(); }
      catch(e){ btn.querySelector("span").textContent = "Copy failed \u2014 select the text manually"; }
      document.body.removeChild(ta);
    }
    if(navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(text).then(done, fallback);
    } else { fallback(); }
  }

  function showStatus(cls, icon, title, sub, role){
    status.textContent = "";
    var box = el("div", "verdict " + cls);
    box.setAttribute("role", role || "status");
    var head = el("div", "verdict-head");
    var ic = el("span", "verdict-icon"); ic.appendChild(iconNode(icon));
    var wrap = el("div");
    wrap.appendChild(el("h2", null, title));
    if(sub) wrap.appendChild(el("p", "sub", sub));
    head.appendChild(ic); head.appendChild(wrap); box.appendChild(head);
    status.appendChild(box);
    status.focus({ preventScroll: false });
    return box;
  }

  function addCopyButton(box){
    var actions = el("div", "status-actions");
    var btn = el("button", "btn-ghost");
    btn.type = "button";
    btn.appendChild(iconNode("copy"));
    btn.appendChild(el("span", null, "Copy my appeal"));
    btn.addEventListener("click", function(){ copySummary(btn); });
    actions.appendChild(btn);
    box.appendChild(actions);
  }

  function showNotLive(){
    var box = showStatus("verdict-warn", "warn",
      "Appeals backend is not live yet",
      "Your appeal was NOT saved. Copy it now so you don\u2019t lose it, and send it again once appeals open.", "alert");
    addCopyButton(box);
  }

  form.addEventListener("submit", function(ev){
    ev.preventDefault();
    status.textContent = "";
    if(!validate()) return;
    submitBtn.disabled = true;
    submitLabel.textContent = "Sending\u2026";

    fetch("/api/v1/appeal", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify(payload())
    }).then(function(r){
      if(r.status === 200 || r.status === 201){
        return r.json().catch(function(){ return {}; }).then(function(d){
          var caseId = d && (d.case_id || d.id || d.reference);
          var box = showStatus("verdict-ok", "ok",
            "Appeal received",
            "It will be reviewed against the evidence, with a decision target of 14 days. We\u2019ll reply to the contact you gave.");
          if(caseId){
            var chip = el("p", "case-id", "Case ID: " + String(caseId).slice(0, 80));
            box.appendChild(chip);
          }
        });
      }
      if(r.status === 400){
        return r.json().catch(function(){ return null; }).then(function(d){
          var msg = d && (d.error || d.message || d.detail);
          var box = showStatus("verdict-flagged", "error",
            "The appeal wasn\u2019t accepted",
            typeof msg === "string" && msg ? msg.slice(0, 300)
              : "Something in the form was rejected. Check the fields and try again.", "alert");
          addCopyButton(box);
        });
      }
      if(r.status === 404 || r.status === 501){ showNotLive(); return; }
      var box = showStatus("verdict-flagged", "error",
        "Couldn\u2019t send the appeal",
        "The server returned an error (" + r.status + "). Your appeal was NOT saved \u2014 copy it and try again later.", "alert");
      addCopyButton(box);
    }).catch(function(){
      showNotLive();
    }).finally(function(){
      submitBtn.disabled = false;
      submitLabel.textContent = "Send appeal";
    });
  });
});
