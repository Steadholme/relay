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
    // A newer result supersedes earlier transient feedback. Keeping a failed preflight toast
    // beside a later passing result makes the control plane visually contradict itself.
    while (region.firstChild) region.removeChild(region.firstChild);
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

  // ---- Provider onboarding -------------------------------------------------
  // The server renders all four steps as one ordinary POST form. JavaScript only
  // adds step navigation and preflight gating; without it every field and the
  // Publish button remain available and the server performs the authoritative probe.
  function onboardingField(form, name) {
    if (!form || !form.elements) return null;
    return form.elements.namedItem(name);
  }
  function onboardingValue(form, name) {
    var field = onboardingField(form, name);
    if (!field) return "";
    if (typeof field.value === "string") return field.value.trim();
    return "";
  }
  function setOnboardingField(form, name, value) {
    var field = onboardingField(form, name);
    if (!field || typeof field.value !== "string") return;
    field.value = value || "";
  }
  function maskProviderCredential(value) {
    var secret = (value || "").trim();
    return secret ? "configured · hidden" : "not provided";
  }
  function setReviewValue(form, name, value) {
    var target = form.querySelector('[data-review="' + name + '"]');
    if (target) target.textContent = value || "—";
  }
  function updateProviderReview(form) {
    setReviewValue(form, "name", onboardingValue(form, "name"));
    setReviewValue(form, "format", onboardingValue(form, "format") || "openai");
    setReviewValue(form, "base_url", onboardingValue(form, "base_url"));
    setReviewValue(form, "models", onboardingValue(form, "models") || "Upstream default");
    setReviewValue(form, "group", onboardingValue(form, "group") || "Default pool");
    setReviewValue(form, "priority", onboardingValue(form, "priority") || "0");
    setReviewValue(form, "weight", onboardingValue(form, "weight") || "0");
    setReviewValue(form, "credential", maskProviderCredential(
      onboardingValue(form, "credential") || onboardingValue(form, "api_key")
    ));
  }
  function setPreflightStatus(form, state, message) {
    var status = form.querySelector("[data-provider-preflight-status]");
    if (!status) return;
    status.dataset.state = state;
    status.setAttribute("role", state === "error" ? "alert" : "status");
    status.setAttribute("aria-live", state === "error" ? "assertive" : "polite");
    status.textContent = message;
  }
  function setProviderPublishAllowed(form, allowed) {
    var publish = form.querySelector('button[type="submit"][data-provider-publish]');
    form.dataset.providerPreflightValid = allowed ? "true" : "false";
    if (!publish) return;
    publish.disabled = !allowed;
    publish.setAttribute("aria-disabled", allowed ? "false" : "true");
  }
  function invalidateProviderPreflight(form, announce) {
    form._providerPreflightRevision = (form._providerPreflightRevision || 0) + 1;
    setProviderPublishAllowed(form, false);
    var status = form.querySelector("[data-provider-preflight-status]");
    var completedOrBusy = status && ["busy", "ok", "error"].indexOf(status.dataset.state) !== -1;
    if (announce || completedOrBusy) {
      setPreflightStatus(form, "idle", "Configuration changed. Run preflight again before publishing.");
    }
  }
  function updateProviderTemplates(form) {
    var format = onboardingValue(form, "format");
    var baseUrl = onboardingValue(form, "base_url");
    form.querySelectorAll("[data-provider-template]").forEach(function (button) {
      var selected = button.getAttribute("data-format") === format &&
        button.getAttribute("data-base-url") === baseUrl;
      button.classList.toggle("is-selected", selected);
      button.setAttribute("aria-pressed", selected ? "true" : "false");
    });
  }
  function focusOnboardingStep(step) {
    if (!step) return;
    var target = step.querySelector("[data-onboarding-title],h2,h3,legend,input,select,textarea");
    if (!target) return;
    if (/^(H2|H3|LEGEND)$/.test(target.tagName)) target.setAttribute("tabindex", "-1");
    try { target.focus({ preventScroll: true }); } catch (e) { target.focus(); }
    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (target.scrollIntoView) target.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "nearest" });
  }
  function showOnboardingStep(form, number, focus) {
    var steps = Array.prototype.slice.call(form.querySelectorAll("[data-onboarding-step]"));
    if (!steps.length) return;
    var min = Number(steps[0].getAttribute("data-onboarding-step")) || 1;
    var max = Number(steps[steps.length - 1].getAttribute("data-onboarding-step")) || steps.length;
    var current = Math.max(min, Math.min(max, Number(number) || min));
    form.dataset.onboardingCurrent = String(current);
    steps.forEach(function (step) {
      var active = Number(step.getAttribute("data-onboarding-step")) === current;
      step.hidden = !active;
      step.setAttribute("aria-hidden", active ? "false" : "true");
      if (active) step.setAttribute("aria-current", "step");
      else step.removeAttribute("aria-current");
    });
    var shell = form.closest(".rl-onboarding") || form;
    shell.querySelectorAll("[data-onboarding-marker]").forEach(function (marker) {
      var markerStep = Number(marker.getAttribute("data-onboarding-marker"));
      marker.classList.toggle("is-complete", markerStep < current);
      if (markerStep === current) marker.setAttribute("aria-current", "step");
      else marker.removeAttribute("aria-current");
    });
    updateProviderReview(form);
    if (focus) focusOnboardingStep(form.querySelector('[data-onboarding-step="' + current + '"]'));
  }
  function validateOnboardingStep(form) {
    var current = form.querySelector('[data-onboarding-step="' + form.dataset.onboardingCurrent + '"]');
    if (!current) return true;
    var controls = current.querySelectorAll("input,select,textarea");
    for (var i = 0; i < controls.length; i += 1) {
      if (!controls[i].disabled && !controls[i].reportValidity()) return false;
    }
    return true;
  }
  function applyProviderTemplate(button) {
    var form = button.closest("[data-provider-onboarding]");
    if (!form) return;
    setOnboardingField(form, "format", button.getAttribute("data-format") || "openai");
    setOnboardingField(form, "base_url", button.getAttribute("data-base-url") || "");
    invalidateProviderPreflight(form, false);
    updateProviderTemplates(form);
    updateProviderReview(form);
  }
  async function runProviderPreflight(form, button) {
    if (!form.reportValidity()) return;
    var endpoint = form.getAttribute("data-preflight") || "/admin/providers/preflight.json";
    var revision = (form._providerPreflightRevision || 0) + 1;
    form._providerPreflightRevision = revision;
    setProviderPublishAllowed(form, false);
    setBusy(button, true);
    setPreflightStatus(form, "busy", "Testing credentials, endpoint, and model access…");
    var data = {}, response;
    try {
      response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" },
        body: new URLSearchParams(new FormData(form)).toString(),
        credentials: "same-origin",
      });
      try { data = await response.json(); } catch (e) { data = {}; }
    } catch (e) {
      if (form._providerPreflightRevision !== revision) return;
      setPreflightStatus(form, "error", "Preflight could not reach Relay. Check your connection and retry.");
      toast("Provider preflight could not run.", "err");
      return;
    } finally {
      setBusy(button, false);
    }
    if (form._providerPreflightRevision !== revision) return;
    var passed = response.ok && data && data.ok === true && data.passed === true;
    if (!passed) {
      setProviderPublishAllowed(form, false);
      var failure = data.detail || data.error || "Provider verification failed. Review the configuration and retry.";
      if (data.code && data.detail) failure += " · " + data.code;
      setPreflightStatus(form, "error", failure);
      toast(data.detail || data.error || "Provider verification failed.", "err");
      return;
    }
    var details = data.detail || "Provider verified. It is ready to publish.";
    if (!data.detail && data.ms != null) details = "Provider verified · " + data.ms + " ms. It is ready to publish.";
    var evidence = [];
    if (data.endpoint) evidence.push(data.endpoint);
    if (data.checked_at) evidence.push("checked " + data.checked_at);
    if (evidence.length) details += " · " + evidence.join(" · ");
    setProviderPublishAllowed(form, true);
    setPreflightStatus(form, "ok", details);
    updateProviderReview(form);
    toast("Provider preflight passed.", "ok");
  }
  function initProviderOnboarding(form) {
    if (form.dataset.onboardingBound) return;
    form.dataset.onboardingBound = "1";
    form.classList.add("is-enhanced");
    form._providerPreflightRevision = 0;
    setProviderPublishAllowed(form, false);
    var status = form.querySelector("[data-provider-preflight-status]");
    if (status && !status.textContent.trim()) {
      setPreflightStatus(form, "idle", "Run preflight to verify credentials and model access before publishing.");
    }
    updateProviderTemplates(form);
    updateProviderReview(form);
    showOnboardingStep(form, 1, false);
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
    document.querySelectorAll("[data-provider-onboarding]").forEach(initProviderOnboarding);
  }

  document.addEventListener("input", function (e) {
    var onboarding = e.target && e.target.closest && e.target.closest("[data-provider-onboarding]");
    if (onboarding && e.target.name !== "csrf_token") {
      invalidateProviderPreflight(onboarding, onboarding.dataset.providerPreflightValid === "true");
      updateProviderTemplates(onboarding);
      updateProviderReview(onboarding);
    }
    var input = e.target && e.target.closest && e.target.closest("[data-rl-model-filter]");
    if (!input) return;
    applyCatalogFilter(input.closest(".rl-filterbar"));
  });

  document.addEventListener("change", function (e) {
    var onboarding = e.target && e.target.closest && e.target.closest("[data-provider-onboarding]");
    if (!onboarding || e.target.name === "csrf_token") return;
    invalidateProviderPreflight(onboarding, onboarding.dataset.providerPreflightValid === "true");
    updateProviderTemplates(onboarding);
    updateProviderReview(onboarding);
  });

  document.addEventListener("click", function (e) {
    var template = e.target && e.target.closest && e.target.closest("[data-provider-template]");
    if (template) {
      e.preventDefault();
      applyProviderTemplate(template);
      return;
    }
    var next = e.target && e.target.closest && e.target.closest("[data-onboarding-next]");
    if (next) {
      e.preventDefault();
      var nextForm = next.closest("[data-provider-onboarding]");
      if (nextForm && validateOnboardingStep(nextForm)) {
        showOnboardingStep(nextForm, Number(nextForm.dataset.onboardingCurrent || 1) + 1, true);
      }
      return;
    }
    var back = e.target && e.target.closest && e.target.closest("[data-onboarding-back]");
    if (back) {
      e.preventDefault();
      var backForm = back.closest("[data-provider-onboarding]");
      if (backForm) showOnboardingStep(backForm, Number(backForm.dataset.onboardingCurrent || 1) - 1, true);
      return;
    }
    var preflight = e.target && e.target.closest && e.target.closest("[data-provider-preflight]");
    if (preflight) {
      e.preventDefault();
      var preflightForm = preflight.closest("[data-provider-onboarding]");
      if (preflightForm) runProviderPreflight(preflightForm, preflight);
      return;
    }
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
    if (form.matches("[data-provider-onboarding]")) {
      if (form.dataset.providerPreflightValid !== "true") {
        e.preventDefault();
        setPreflightStatus(form, "error", "Run a successful preflight before publishing this Provider.");
        toast("Provider preflight is required before publishing.", "err");
        var preflight = form.querySelector("[data-provider-preflight]");
        if (preflight) {
          var step = preflight.closest("[data-onboarding-step]");
          if (step) showOnboardingStep(form, step.getAttribute("data-onboarding-step"), false);
          preflight.focus();
        }
      }
    }
    else if (form.matches("[data-relay-toggle]")) { e.preventDefault(); handleToggle(form); }
    else if (form.matches("[data-relay-test]")) { e.preventDefault(); handleTest(form); }
    else if (form.matches("[data-relay-delete]")) { e.preventDefault(); handleDeleteChannel(form); }
    else if (form.matches("[data-relay-revoke]")) { e.preventDefault(); handleRevoke(form); }
    else if (form.matches("[data-relay-redeem]")) { e.preventDefault(); handleRedeem(form); }
    else if (form.matches("#pg-form")) { e.preventDefault(); handlePlayground(form); }
  });

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
