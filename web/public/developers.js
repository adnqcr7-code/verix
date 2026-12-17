// VERIX developers page: theme (same contract as index/app.js) + copy buttons.
// All text moves through textContent only.

// Set theme before paint: saved choice wins, otherwise system preference.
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

  /* ---------- Copy buttons ---------- */
  function fallbackCopy(text){
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch(e) {}
    document.body.removeChild(ta);
    return ok;
  }
  function flash(btn, text){
    var span = btn.querySelector(".copy-label");
    if(!span) return;
    var original = span.textContent;
    span.textContent = text;
    window.setTimeout(function(){ span.textContent = original; }, 1600);
  }
  document.querySelectorAll("[data-copy-target]").forEach(function(btn){
    btn.addEventListener("click", function(){
      var target = document.getElementById(btn.getAttribute("data-copy-target"));
      if(!target) return;
      var text = target.textContent.trim();
      if(navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(text).then(
          function(){ flash(btn, "Copied"); },
          function(){ flash(btn, fallbackCopy(text) ? "Copied" : "Copy failed"); }
        );
      } else {
        flash(btn, fallbackCopy(text) ? "Copied" : "Copy failed");
      }
    });
  });
});
