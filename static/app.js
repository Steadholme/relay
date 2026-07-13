/* ============================================================================
   HOLDFAST · Relay — progressive-enhancement layer (Odyssey v2)
   ----------------------------------------------------------------------------
   PURELY ADDITIVE. Every surface still works with this file stripped: the
   original <form> POST routes stay wired, so a no-JS operator keeps full
   function. When JS is present we upgrade the high-frequency actions
   (channel toggle / test / delete, key revoke, redeem) to fetch() against the
   `*.json` sibling routes with an OPTIMISTIC, no-reload DOM update (roll back +
   toast on failure). Remote strings are only ever written via textContent.
   ============================================================================ */
(function () {
  "use strict";
  if (!window.fetch || !document.querySelectorAll) return; // no-JS / legacy => forms submit normally.

  // ---- tiny helpers --------------------------------------------------------
  function cookie(name) {
    var m = document.cookie.match("(?:^|; )" + name.replace(/([.*+?^${}()|[\]\\])/g, "\\$1") + "=([^;]*)");
    return m ? decodeURIComponent(m[1]) : "";
  }
  function csrfOf(form) {
    var i = form.querySelector('input[name="csrf_token"]');
    return (i && i.value) || cookie("__Host-csrf") || "";
  }
  function setBusy(el, busy) {
    if (!el) return;
    el.disabled = !!busy;
    if (busy) el.setAttribute("aria-busy", "true"); else el.removeAttribute("aria-busy");
    el.classList.toggle("is-busy", !!busy);
  }
  async function postJson(action, fields) {
    var body = new URLSearchParams(fields || {});
    var res, data = {};
    try {
      res = await fetch(action + ".json", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" },
        body: body.toString(),
        credentials: "same-origin",
      });
      try { data = await res.json(); } catch (e) { data = {}; }
    } catch (e) {
      return { ok: false, data: { error: "Network error — check your connection and retry." } };
    }
    return { ok: res.ok && data && data.ok === true, data: data };
  }

  // ---- toasts (aria-live feedback for every write) -------------------------
  function toast(message, kind) {
    var region = document.getElementById("relay-toasts");
    if (!region) return;
    var el = document.createElement("div");
    el.className = "toast " + (kind === "err" ? "toast--err" : "toast--ok");
    var ico = document.createElement("span");
    ico.className = "toast__ico";
    ico.setAttribute("aria-hidden", "true");
    ico.textContent = kind === "err" ? "!" : "✓";
    var txt = document.createElement("span");
    txt.textContent = message; // remote-safe
    el.appendChild(ico);
    el.appendChild(txt);
    region.appendChild(el);
    requestAnimationFrame(function () { el.classList.add("is-in"); });
    setTimeout(function () {
      el.classList.remove("is-in");
      setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 220);
    }, 3400);
  }
  function pulse(el) {
    if (!el) return;
    el.classList.remove("is-pulse");
    void el.offsetWidth; // restart the transition
    el.classList.add("is-pulse");
    setTimeout(function () { el.classList.remove("is-pulse"); }, 900);
  }

  // ---- copy-to-clipboard affordances --------------------------------------
  function copyText(text, btn) {
    var restore = btn.textContent;
    function done() {
      btn.textContent = "Copied";
      btn.classList.add("is-copied");
      setTimeout(function () { btn.textContent = restore; btn.classList.remove("is-copied"); }, 1200);
    }
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = text; ta.setAttribute("readonly", "");
      ta.style.position = "absolute"; ta.style.left = "-9999px";
      document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); done(); } catch (e) { /* give up quietly */ }
      document.body.removeChild(ta);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(fallback);
    } else { fallback(); }
  }
  function attachCopy() {
    document.querySelectorAll("[data-copy]").forEach(function (el) {
      if (el.dataset.copyBound) return; el.dataset.copyBound = "1";
      if (el.tagName === "BUTTON") {
        el.addEventListener("click", function () { copyText(el.getAttribute("data-copy") || el.textContent, el); });
        return;
      }
      var btn = document.createElement("button");
      btn.type = "button"; btn.className = "copy-btn"; btn.textContent = "Copy";
      btn.setAttribute("aria-label", "Copy to clipboard");
      btn.addEventListener("click", function () { copyText(el.getAttribute("data-copy") || el.textContent, btn); });
      el.insertAdjacentElement("afterend", btn);
    });
    document.querySelectorAll(".token-reveal").forEach(function (box) {
      if (box.dataset.copyBound) return; box.dataset.copyBound = "1";
      var val = box.querySelector(".token-reveal__value");
      if (!val) return;
      var btn = document.createElement("button");
      btn.type = "button"; btn.className = "btn btn-ghost btn-sm copy-reveal"; btn.textContent = "Copy";
      btn.addEventListener("click", function () {
        copyText(val.value !== undefined ? val.value : val.textContent, btn);
      });
      box.appendChild(btn);
    });
  }

  // ---- channels: status pill + health cell renderers -----------------------
  function renderChannelState(row, form, enabled, failures) {
    if (row) {
      var cell = row.querySelector("[data-channel-status]");
      if (cell) {
        var pill = cell.querySelector(".pill");
        if (pill) { pill.className = enabled ? "pill pill-ok" : "pill"; pill.textContent = enabled ? "enabled" : "disabled"; }
      }
      var f = row.querySelector("[data-channel-failures]");
      if (f && failures != null) f.textContent = String(failures);
    }
    var btn = form.querySelector("[data-toggle-btn]");
    if (btn) btn.textContent = enabled ? "Disable" : "Enable";
  }
  function renderHealth(row, passed, ms, error, checkedAt) {
    if (!row) return;
    var cell = row.querySelector("[data-channel-health]");
    if (!cell) return;
    cell.textContent = "";
    var pill = document.createElement("span");
    pill.className = passed ? "pill pill-ok" : "pill pill-down";
    pill.textContent = passed ? ("verified · " + ms + " ms") : ("fail · " + ms + " ms");
    if (!passed && error) pill.title = error; // remote-safe (title, not markup)
    cell.appendChild(pill);
    cell.appendChild(document.createElement("br"));
    var meta = document.createElement("span");
    meta.className = "key-item__meta";
    meta.textContent = "checked " + checkedAt;
    cell.appendChild(meta);
  }

  // Provider mutations also change aggregate readiness and KPI cards. Reload after a successful
  // enhanced action so the server remains the single source of truth for the entire workspace.
  function refreshProviderWorkspace() {
    window.setTimeout(function () { window.location.reload(); }, 180);
  }

  // ---- action handlers -----------------------------------------------------
  async function handleToggle(form) {
    var row = form.closest("[data-channel-row]");
    var btn = form.querySelector("[data-toggle-btn]") || form.querySelector("button");
    var wasEnabled = btn && btn.textContent.trim().toLowerCase() === "disable";
    var target = !wasEnabled;
    var fEl = row && row.querySelector("[data-channel-failures]");
    var prevFailures = fEl ? fEl.textContent : null;
    var action = form.action, csrf = csrfOf(form);
    setBusy(btn, true);
    renderChannelState(row, form, target, target ? 0 : prevFailures); // optimistic
    var r = await postJson(action, { csrf_token: csrf });
    setBusy(btn, false);
    if (r.ok) {
      renderChannelState(row, form, r.data.enabled, r.data.failures);
      toast(r.data.enabled ? "Provider enabled" : "Provider disabled", "ok");
      refreshProviderWorkspace();
    } else {
      renderChannelState(row, form, wasEnabled, prevFailures); // roll back
      toast(r.data.error || "Could not update the Provider.", "err");
    }
  }
  async function handleTest(form) {
    var row = form.closest("[data-channel-row]");
    var btn = form.querySelector("button");
    var label = btn ? btn.textContent : "Test";
    setBusy(btn, true); if (btn) btn.textContent = "Testing…";
    var r = await postJson(form.action, { csrf_token: csrfOf(form) });
    setBusy(btn, false); if (btn) btn.textContent = label;
    if (r.ok) {
      renderHealth(row, r.data.passed, r.data.ms, r.data.error, r.data.checked_at);
      toast(r.data.passed ? ("Provider verified · " + r.data.ms + " ms") : "Provider test failed", r.data.passed ? "ok" : "err");
      refreshProviderWorkspace();
    } else {
      toast(r.data.error || "Test could not run.", "err");
    }
  }
  async function handleDeleteChannel(form) {
    if (!window.confirm("Delete this Provider? Traffic will fail over to the remaining Providers.")) return;
    var row = form.closest("[data-channel-row]");
    var parent = row && row.parentNode, next = row && row.nextSibling;
    var action = form.action, csrf = csrfOf(form);
    if (row) row.remove(); // optimistic
    var r = await postJson(action, { csrf_token: csrf });
    if (r.ok) { toast("Provider deleted", "ok"); refreshProviderWorkspace(); }
    else { if (parent && row) parent.insertBefore(row, next); toast(r.data.error || "Could not delete the Provider.", "err"); }
  }
  async function handleRevoke(form) {
    if (!window.confirm("Revoke this key? Clients using it will immediately get 401.")) return;
    var item = form.closest("[data-key-row]");
    var head = form.closest(".key-item__head") || (item && item.querySelector(".key-item__head"));
    var snapshot = head ? head.innerHTML : null; // our own trusted prior markup
    var action = form.action, csrf = csrfOf(form);
    if (head) {
      var badge = head.querySelector(".state-badge,.pill");
      if (badge) { badge.className = "pill pill-down"; badge.textContent = "revoked"; }
    }
    form.remove(); // optimistic
    var r = await postJson(action, { csrf_token: csrf });
    if (r.ok) { toast("Key revoked", "ok"); }
    else { if (head && snapshot != null) head.innerHTML = snapshot; toast(r.data.error || "Could not revoke the key.", "err"); }
  }
  async function handleRedeem(form) {
    var input = form.querySelector('input[name="code"]');
    var code = input ? input.value.trim() : "";
    var btn = form.querySelector('button[type="submit"]') || form.querySelector("button");
    if (!code) { if (input) input.focus(); toast("Enter a redemption code.", "err"); return; }
    var action = form.action, csrf = csrfOf(form), label = btn ? btn.textContent : "Redeem";
    setBusy(btn, true); if (btn) btn.textContent = "Redeeming…";
    var r = await postJson(action, { csrf_token: csrf, code: code });
    setBusy(btn, false); if (btn) btn.textContent = label;
    if (r.ok) {
      if (input) input.value = "";
      var bal = document.querySelector("[data-redeem-balance]");
      if (bal) { bal.textContent = r.data.balance_usd; pulse(bal); toast("Code redeemed · " + r.data.balance_usd + " balance", "ok"); }
      else { toast("Code redeemed", "ok"); setTimeout(function () { location.reload(); }, 700); }
    } else {
      toast(r.data.error || "That code could not be redeemed.", "err");
      if (input) { input.focus(); input.select(); }
    }
  }

  // ---- playground ------------------------------------------------------------
  function pgMsg(role, content) {
    var msg = document.createElement("div");
    msg.className = "msg " + (role === "assistant" ? "msg--assistant" : "msg--user");
    var r = document.createElement("div");
    r.className = "msg__role";
    r.textContent = role === "assistant" ? "Assistant" : "You";
    var b = document.createElement("div");
    b.className = "msg__body";
    b.textContent = content || "";
    msg.appendChild(r);
    msg.appendChild(b);
    return { wrap: msg, body: b };
  }
  function pgTranscript(form) {
    var hidden = form.querySelector("#pg-transcript");
    try {
      var parsed = JSON.parse((hidden && hidden.value) || "[]");
      return Array.isArray(parsed) ? parsed : [];
    } catch (e) { return []; }
  }
  function pgSetTranscript(form, messages) {
    var hidden = form.querySelector("#pg-transcript");
    if (hidden) hidden.value = JSON.stringify(messages.slice(-40));
  }
  function pgMeta(msg, model, data) {
    var meta = document.createElement("div");
    meta.className = "msg__meta";
    var tokens = (Number(data.prompt_tokens || 0) + Number(data.completion_tokens || 0));
    meta.textContent = model + " · " + tokens + " tokens · $" + (Number(data.cost_micro || 0) / 1000000).toFixed(4) + " · " + Number(data.latency_ms || 0) + " ms";
    if (data.cached) {
      var pill = document.createElement("span");
      pill.className = "pill pill-info";
      pill.textContent = "cached";
      meta.appendChild(document.createTextNode(" "));
      meta.appendChild(pill);
    }
    msg.appendChild(meta);
  }
  async function handlePlayground(form) {
    var prompt = form.querySelector('textarea[name="prompt"]');
    var text = prompt ? prompt.value.trim() : "";
    if (!text) { if (prompt) prompt.focus(); return; }
    var box = document.getElementById("pg-msgs");
    if (!box) return;
    var empty = box.querySelector(".empty");
    if (empty) empty.remove();
    var user = pgMsg("user", text);
    box.appendChild(user.wrap);
    var assistant = pgMsg("assistant", "");
    box.appendChild(assistant.wrap);
    var btn = form.querySelector('button[type="submit"]');
    var label = btn ? btn.textContent : "Send";
    setBusy(btn, true); if (btn) btn.textContent = "Sending…";
    var fields = new URLSearchParams(new FormData(form));
    try {
      var res = await fetch("/playground/run.json", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json, text/event-stream" },
        body: fields.toString(),
        credentials: "same-origin",
      });
      var ct = res.headers.get("content-type") || "";
      if (ct.indexOf("text/event-stream") === -1) {
        var data = await res.json().catch(function () { return {}; });
        if (!res.ok || !data.ok) throw new Error(data.error || "Playground request failed.");
        assistant.body.textContent = data.content || "";
        pgMeta(assistant.wrap, fields.get("model") || "", data);
        if (data.transcript) {
          form.querySelector("#pg-transcript").value = data.transcript;
        } else {
          var t = pgTranscript(form); t.push({ role: "user", content: text }, { role: "assistant", content: data.content || "" }); pgSetTranscript(form, t);
        }
      } else {
        var reader = res.body && res.body.getReader ? res.body.getReader() : null;
        if (!reader) throw new Error("Streaming is not supported by this browser.");
        var decoder = new TextDecoder();
        var buf = "", full = "";
        while (true) {
          var chunk = await reader.read();
          if (chunk.done) break;
          buf += decoder.decode(chunk.value, { stream: true });
          var lines = buf.split("\n");
          buf = lines.pop() || "";
          lines.forEach(function (line) {
            if (line.indexOf("data: ") !== 0) return;
            var payload = line.slice(6).trim();
            if (!payload || payload === "[DONE]") return;
            try {
              var evt = JSON.parse(payload);
              var delta = evt.choices && evt.choices[0] && evt.choices[0].delta && evt.choices[0].delta.content;
              if (delta) { full += delta; assistant.body.textContent = full; }
            } catch (e) { /* ignore malformed upstream event */ }
          });
        }
        var transcript = pgTranscript(form);
        transcript.push({ role: "user", content: text }, { role: "assistant", content: full });
        pgSetTranscript(form, transcript);
      }
      if (prompt) prompt.value = "";
    } catch (e) {
      assistant.body.textContent = e.message || "Playground request failed.";
      toast(assistant.body.textContent, "err");
    } finally {
      setBusy(btn, false); if (btn) btn.textContent = label;
    }
  }

  // ---- model catalog filter ------------------------------------------------
  function applyCatalogFilter(bar) {
    if (!bar) return;
    var card = bar.closest(".card") || document;
    var input = bar.querySelector("[data-rl-model-filter]");
    var query = input ? input.value.trim().toLowerCase() : "";
    var format = bar.getAttribute("data-rl-format") || "all";
    var cards = card.querySelectorAll(".rl-modelcard");
    var shown = 0;
    cards.forEach(function (item) {
      var model = (item.getAttribute("data-rl-model") || "").toLowerCase();
      var formats = (item.getAttribute("data-rl-format") || "").toLowerCase();
      var okModel = !query || model.indexOf(query) !== -1;
      var okFormat = format === "all" || formats.indexOf(format) !== -1;
      var visible = okModel && okFormat;
      item.hidden = !visible;
      if (visible) shown += 1;
    });
    var count = card.querySelector("[data-rl-catalog-count]");
    if (count) count.textContent = shown + " models · from enabled channels";
    bar.querySelectorAll("[data-rl-format-filter]").forEach(function (btn) {
      var active = (btn.getAttribute("data-rl-format-filter") || "all") === format;
      btn.classList.toggle("chip--solid", active);
      btn.classList.toggle("chip--outline", !active);
    });
  }

  // ---- wire-up (event delegation so restored nodes stay live) --------------
  function init() {
    // Drop inline confirm()s on JS-enhanced forms so we don't double-prompt.
    document.querySelectorAll("[data-relay-delete],[data-relay-revoke]").forEach(function (f) {
      f.removeAttribute("onsubmit");
    });
    attachCopy();
    document.querySelectorAll('#pg-form input[type="range"][name="temperature"]').forEach(function (range) {
      var out = range.parentNode && range.parentNode.querySelector("output");
      if (!out || range.dataset.outputBound) return;
      range.dataset.outputBound = "1";
      range.addEventListener("input", function () { out.textContent = range.value; });
    });
    document.querySelectorAll(".rl-filterbar").forEach(applyCatalogFilter);
  }

  document.addEventListener("input", function (e) {
    var input = e.target && e.target.closest && e.target.closest("[data-rl-model-filter]");
    if (!input) return;
    applyCatalogFilter(input.closest(".rl-filterbar"));
  });

  document.addEventListener("click", function (e) {
    var btn = e.target && e.target.closest && e.target.closest("[data-rl-format-filter]");
    if (!btn) return;
    var bar = btn.closest(".rl-filterbar");
    if (!bar) return;
    bar.setAttribute("data-rl-format", btn.getAttribute("data-rl-format-filter") || "all");
    applyCatalogFilter(bar);
  });

  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (!form || !form.matches) return;
    if (form.matches("[data-relay-toggle]")) { e.preventDefault(); handleToggle(form); }
    else if (form.matches("[data-relay-test]")) { e.preventDefault(); handleTest(form); }
    else if (form.matches("[data-relay-delete]")) { e.preventDefault(); handleDeleteChannel(form); }
    else if (form.matches("[data-relay-revoke]")) { e.preventDefault(); handleRevoke(form); }
    else if (form.matches("[data-relay-redeem]")) { e.preventDefault(); handleRedeem(form); }
    else if (form.matches("#pg-form")) { e.preventDefault(); handlePlayground(form); }
  });

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
