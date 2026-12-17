
  // Set theme before paint: saved choice wins, otherwise dark.
  (function(){
    var saved = null;
    try { saved = localStorage.getItem("verix-theme"); } catch(e) {}
    var dark = saved !== "light";
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  })();


(function(){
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

  /* ---------- Search ---------- */
  var form = document.getElementById("search-form");
  var input = document.getElementById("q");
  var btn = document.getElementById("check-btn");
  var out = document.getElementById("result");


  function safeUrl(u){
    try {
      var url = new URL(String(u));
      return url.protocol === "https:" ? url.href : null;
    } catch(e){ return null; }
  }
  function formatDate(d){
    if(!d) return null;
    var t = Date.parse(d);
    if(isNaN(t)) return String(d);
    return new Date(t).toLocaleDateString(undefined, {year:"numeric", month:"long", day:"numeric"});
  }
  function accountAgeText(created){
    if(!created) return null;
    var days = Math.floor((Date.now() - Date.parse(created)) / 86400000);
    if(isNaN(days) || days < 0) return null;
    if(days < 30) return days + (days === 1 ? " day old" : " days old") + " — very new";
    if(days < 365) return Math.floor(days/30) + " months old";
    var years = (days/365).toFixed(1).replace(/\.0$/,"");
    return years + (years === "1" ? " year old" : " years old");
  }

  function el(tag, cls, text){
    var n = document.createElement(tag);
    if(cls) n.className = cls;
    if(text != null) n.textContent = text;
    return n;
  }
  function metaGrid(d){
    var items = [];
    if(d.discord_id) items.push(["Discord ID", String(d.discord_id)]);
    if(d.account_created){
      items.push(["Account created", formatDate(d.account_created)]);
      var age = accountAgeText(d.account_created);
      if(age) items.push(["Account age", age]);
    }
    if(!items.length) return null;
    var grid = el("div","meta-grid");
    items.forEach(function(pair){
      var m = el("div","meta");
      m.appendChild(el("p","k",pair[0])); m.appendChild(el("p","v",pair[1]));
      grid.appendChild(m);
    });
    return grid;
  }
  function notesList(notes){
    if(!notes || !notes.length) return null;
    var ul = el("ul","notes");
    notes.forEach(function(n){ ul.appendChild(el("li",null,String(n))); });
    return ul;
  }
  function verdictBox(cls, icon, title, sub, role){
    var box = el("div","verdict "+cls); box.setAttribute("role", role || "status");
    var head = el("div","verdict-head");
    var ic = el("span","verdict-icon"); ic.appendChild(iconNode(icon));
    var wrap = el("div"); wrap.appendChild(el("h2",null,title));
    if(sub) wrap.appendChild(el("p","sub",sub));
    head.appendChild(ic); head.appendChild(wrap); box.appendChild(head);
    return box;
  }
  function iconNode(name){
    var paths = {
      flagged: [["path",{d:"M12 4L2.5 20h19L12 4z"}],["path",{d:"M12 10v4"}],["circle",{cx:"12",cy:"17.2",r:"0.6",fill:"currentColor"}]],
      ok: [["path",{d:"M4 12.5l5 5L20 6.5"}]],
      warn: [["circle",{cx:"12",cy:"12",r:"9"}],["path",{d:"M12 8v5"}],["circle",{cx:"12",cy:"16.4",r:"0.6",fill:"currentColor"}]],
      error: [["circle",{cx:"12",cy:"12",r:"9"}],["path",{d:"M9 9l6 6M15 9l-6 6"}]]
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
  function show(box){ out.textContent = ""; out.appendChild(box); }
  function render(d){
    var box, grid, notes;
    if(d.verdict === "flagged"){
      box = verdictBox("verdict-flagged","flagged","Flagged by a source",
        "A trusted source reported this exact account ID with evidence. Don\u2019t send money, codes, or personal info.");
      grid = metaGrid(d); if(grid) box.appendChild(grid);
      if(d.flags && d.flags.length){
        var ul = el("ul","flag-list");
        d.flags.forEach(function(f){
          var li = el("li","flag");
          li.appendChild(el("p","reason", f.reason || "Reported"));
          var src = el("p","src", "Source: " + (f.source || "Unknown") + (f.date ? " \u00b7 " + formatDate(f.date) : ""));
          var url = safeUrl(f.evidence_url);
          if(url){
            src.appendChild(document.createTextNode(" \u00b7 "));
            var a = el("a",null,"View evidence");
            a.href = url; a.target = "_blank"; a.rel = "noopener noreferrer";
            src.appendChild(a);
          }
          li.appendChild(src); ul.appendChild(li);
        });
        box.appendChild(ul);
      }
      notes = notesList(d.notes); if(notes) box.appendChild(notes);
      show(box);
    } else if(d.verdict === "unavailable"){
      renderError("The registry is unavailable. No account check was completed.");
    } else if(d.verdict === "need_id"){
      box = verdictBox("verdict-warn","warn","Need the user ID",
        "Usernames can be copied and changed, so VERIX searches by ID only.");
      var ol = el("ol","notes");
      ["In Discord: Settings \u2192 Advanced \u2192 Developer Mode ON.",
       "Right-click the user \u2192 Copy User ID.",
       "Paste the 17\u201319 digit ID above and check again."].forEach(function(t){ ol.appendChild(el("li",null,t)); });
      box.appendChild(ol);
      notes = notesList((d.notes||[]).filter(function(n){ return n.indexOf("Developer Mode")===-1 && n.indexOf("searches by")===-1; }));
      if(notes) box.appendChild(notes);
      show(box);
    } else if(d.verdict === "no_reports"){
      box = verdictBox("verdict-ok","ok","No reports found",
        "This exact account ID isn\u2019t in the sources VERIX checks.");
      grid = metaGrid(d); if(grid) box.appendChild(grid);
      var p = el("p","plain-note");
      p.appendChild(el("strong",null,"That is not a guarantee. "));
      p.appendChild(document.createTextNode("A scammer on a fresh account won\u2019t be listed yet. Still be careful with links, downloads, and \u201cfree Nitro\u201d offers."));
      box.appendChild(p);
      notes = notesList(d.notes); if(notes) box.appendChild(notes);
      show(box);
    } else {
      renderError("VERIX returned an unexpected result. Try again in a moment.");
    }
  }
  function renderLoading(){
    var box = verdictBox("verdict-neutral","warn","Checking\u2026","Looking up this ID in the registry.");
    box.querySelector(".verdict-icon").textContent = "";
    box.querySelector(".verdict-icon").className = "spinner";
    show(box);
  }
  function renderEmpty(){
    show(verdictBox("verdict-warn","warn","Paste a Discord user ID first",
      "It\u2019s a 17\u201319 digit number. Open \u201cHow to copy a user ID\u201d above if you need the steps."));
    input.focus();
  }
  function renderError(msg){
    show(verdictBox("verdict-flagged","error","Couldn\u2019t check right now", String(msg), "alert"));
  }

  form.addEventListener("submit", function(ev){
    ev.preventDefault();
    var q = input.value.trim();
    if(!q){ renderEmpty(); return; }
    if(!/^\d{17,19}$/.test(q)){ render({verdict:"need_id"}); return; }
    btn.disabled = true;
    renderLoading();
    fetch("/api/search?q=" + encodeURIComponent(q), { headers:{ "Accept":"application/json" } })
      .then(function(r){
        if(!r.ok) throw new Error("http-" + r.status);
        return r.json();
      })
      .then(function(d){
        if(!d || typeof d.verdict !== "string") throw new Error("bad-shape");
        render(d);
        var report = el("a","report-link","Report this ID for review →");
        report.href = "report.html#id=" + q;
        out.appendChild(report);
      })
      .catch(function(){
        renderError("VERIX couldn't reach the registry. Try again in a moment.");
      })
      .finally(function(){ btn.disabled = false; });
  });
})();
