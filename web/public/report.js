// Set theme before paint: saved choice wins, otherwise dark.
// (Same mechanism as app.js; this file is loaded in <head> for that reason.)
(function(){
  var saved = null;
  try { saved = localStorage.getItem("verix-theme"); } catch(e) {}
  var dark = saved !== "light";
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
      flagged: [["path",{d:"M12 4L2.5 20h19L12 4z"}],["path",{d:"M12 10v4"}],["circle",{cx:"12",cy:"17.2",r:"0.6",fill:"currentColor"}]],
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
  var form = document.getElementById("report-form");
  var status = document.getElementById("form-status");
  var submitBtn = document.getElementById("submit-btn");
  var submitLabel = document.getElementById("submit-label");
  var fields = {
    discordId: document.getElementById("discord-id"),
    category: document.getElementById("category"),
    description: document.getElementById("description"),
    evidenceUrl: document.getElementById("evidence-url"),
    contact: document.getElementById("contact"),
    confirm: document.getElementById("confirm")
  };
  var CATEGORY_LABELS = {
    phishing: "Phishing link",
    fake_giveaway: "Fake Nitro / giveaway",
    impersonation: "Impersonation",
    account_theft: "Account theft",
    payment_scam: "Payment scam",
    malware: "Malware",
    other: "Other"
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

  function validUrl(value){
    try {
      var u = new URL(value);
      return u.protocol === "https:" || u.protocol === "http:";
    } catch(e){ return false; }
  }

  function validate(){
    var ok = true, firstBad = null;
    function check(input, message){
      var good = setError(input, message);
      if(!good){ ok = false; if(!firstBad) firstBad = input; }
    }
    var id = fields.discordId.value.trim();
    if(!id) check(fields.discordId, "Enter the reported account\u2019s Discord user ID.");
    else if(!/^\d{17,19}$/.test(id)) check(fields.discordId, "That doesn\u2019t look like a user ID. It should be 17\u201319 digits, no letters or spaces.");
    else check(fields.discordId, null);

    if(!fields.category.value) check(fields.category, "Choose what kind of scam it was.");
    else check(fields.category, null);

    var desc = fields.description.value.trim();
    if(!desc) check(fields.description, "Tell us what happened.");
    else if(desc.length < 40) check(fields.description, "Add a bit more detail \u2014 at least 40 characters (" + desc.length + " so far).");
    else check(fields.description, null);

    var evidence = fields.evidenceUrl.value.trim();
    var contact = fields.contact.value.trim();
    if(evidence && !validUrl(evidence)) check(fields.evidenceUrl, "That link doesn\u2019t look valid. Paste a full link starting with https://");
    else if(!evidence && !contact) check(fields.evidenceUrl, "Add an evidence link, or leave a contact below so a reviewer can ask for your screenshots. Reports with no evidence are rejected.");
    else check(fields.evidenceUrl, null);

    if(contact && contact.length < 3) check(fields.contact, "That contact looks too short \u2014 use a Discord username or an email.");
    else if(contact.indexOf("@") !== -1 && contact.indexOf(".") === -1 && /\s/.test(contact)) check(fields.contact, "That contact doesn\u2019t look like a Discord username or an email.");
    else check(fields.contact, null);

    if(!fields.confirm.checked) check(fields.confirm, "Please confirm the evidence is real before sending.");
    else check(fields.confirm, null);

    if(firstBad) firstBad.focus();
    return ok;
  }

  Object.keys(fields).forEach(function(key){
    var input = fields[key];
    input.addEventListener("input", function(){ setError(input, null); });
    input.addEventListener("change", function(){ setError(input, null); });
  });

  var count = document.getElementById("description-count");
  fields.description.addEventListener("input", function(){
    count.textContent = fields.description.value.length + " / 2000";
  });

  const preset = new URLSearchParams(location.hash.slice(1)).get("id");
  if (/^[0-9]{17,19}$/.test(preset)) fields.discordId.value = preset;

  function payload(){
    return {
      discord_id: fields.discordId.value.trim(),
      reason_category: fields.category.value,
      description: fields.description.value.trim(),
      ...(fields.evidenceUrl.value.trim()
        ? {evidence_url: fields.evidenceUrl.value.trim()}
        : {evidence_note: "Contact the reporter privately to request redacted screenshots."}),
      ...(fields.contact.value.trim() ? {reporter_contact: fields.contact.value.trim()} : {})
    };
  }

  function summaryText(){
    var p = payload();
    var lines = [
      "VERIX report \u2014 scammer report",
      "Discord user ID: " + p.discord_id,
      "Category: " + (CATEGORY_LABELS[p.reason_category] || p.reason_category),
      "What happened: " + p.description,
      "Evidence link: " + (p.evidence_url || "(none \u2014 screenshots to attach after review contact)"),
      "Reporter contact: " + (p.reporter_contact || "(not provided)"),
      "Confirmed evidence is real: " + (fields.confirm.checked ? "yes" : "no")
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
    btn.appendChild(el("span", null, "Copy my report"));
    btn.addEventListener("click", function(){ copySummary(btn); });
    actions.appendChild(btn);
    box.appendChild(actions);
  }

  function showNotLive(){
    var box = showStatus("verdict-warn", "warn",
      "Reporting backend is not live yet",
      "Your report was NOT saved. Copy it now so you don\u2019t lose it, and send it again once reporting opens.", "alert");
    addCopyButton(box);
  }

  form.addEventListener("submit", function(ev){
    ev.preventDefault();
    status.textContent = "";
    if(!validate()) return;
    submitBtn.disabled = true;
    submitLabel.textContent = "Sending\u2026";

    fetch("/api/v1/report", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify(payload())
    }).then(function(r){
      if(r.status === 200 || r.status === 201){
        return r.json().catch(function(){ return {}; }).then(function(d){
          var caseId = d && (d.case_id || d.id || d.reference);
          var box = showStatus("verdict-ok", "ok",
            "Report received",
            "A human will review the evidence before anything is public. Keep your case ID if you need to follow up.");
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
            "The report wasn\u2019t accepted",
            typeof msg === "string" && msg ? msg.slice(0, 300)
              : "Something in the form was rejected. Check the fields and try again.", "alert");
          addCopyButton(box);
        });
      }
      if(r.status === 404 || r.status === 501){ showNotLive(); return; }
      var box = showStatus("verdict-flagged", "error",
        "Couldn\u2019t send the report",
        "The server returned an error (" + r.status + "). Your report was NOT saved \u2014 copy it and try again later.", "alert");
      addCopyButton(box);
    }).catch(function(){
      showNotLive();
    }).finally(function(){
      submitBtn.disabled = false;
      submitLabel.textContent = "Send report for review";
    });
  });
});
