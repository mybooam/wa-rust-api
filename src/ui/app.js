"use strict";

/* wa-rust-api dashboard. Vanilla JS, no inline handlers (CSP: script-src 'self').
   Auth: HttpOnly session cookie + CSRF token kept in memory only. */

const state = {
  csrfToken: null,
  authenticated: false,
  accounts: [],
  webhooks: [],
  apiKeys: [],
  calls: [],
  chats: [],
  selectedChatJid: null,
  lastIncomingMessageId: null,
  demoAccountId: null,
  embedded: null,
  eventSource: null,
  refreshTimer: null,
  currentSection: "dashboard",
};

const $ = (id) => document.getElementById(id);

/* ---------------- small DOM helpers (textContent only: no HTML injection) ---- */

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function button(label, className, onClick) {
  const node = el("button", className || "button button-small", label);
  node.type = "button";
  node.addEventListener("click", onClick);
  return node;
}

function badge(text, kind) {
  const safe = String(text || "unknown").toLowerCase().replace(/[^a-z_]/g, "");
  return el("span", "badge badge-" + (kind || safe), text || "unknown");
}

function emptyNote(container, text) {
  container.replaceChildren(el("p", "empty", text));
}

function formatTime(unixSeconds) {
  if (!unixSeconds && unixSeconds !== 0) return "—";
  const date = new Date(Number(unixSeconds) * 1000);
  if (Number.isNaN(date.getTime())) return String(unixSeconds);
  return date.toLocaleString(undefined, {
    year: "numeric", month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit",
  });
}

function asArray(payload, keys) {
  if (Array.isArray(payload)) return payload;
  if (payload && typeof payload === "object") {
    for (const key of keys || []) {
      if (Array.isArray(payload[key])) return payload[key];
    }
    if (Array.isArray(payload.items)) return payload.items;
    if (Array.isArray(payload.data)) return payload.data;
  }
  return [];
}

function detailText(value) {
  if (value === null || value === undefined || value === "") return "";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

/* ---------------- toasts ---------------- */

function toast(title, body, kind) {
  const box = $("toasts");
  const node = el("div", "toast" + (kind ? " toast-" + kind : ""));
  node.append(el("div", "toast-title", title));
  if (body) node.append(el("div", "toast-body", body));
  box.append(node);
  while (box.children.length > 5) box.firstChild.remove();
  window.setTimeout(() => node.remove(), kind === "error" ? 9000 : 5500);
}

function toastError(error) {
  toast("Request failed", error && error.message ? error.message : String(error), "error");
}

/* ---------------- API client ---------------- */

async function api(path, options) {
  const opts = options || {};
  const method = (opts.method || "GET").toUpperCase();
  const headers = {};
  let body;
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  const response = await fetch(path, {
    method,
    headers,
    body,
    credentials: "same-origin",
  });
  const text = await response.text();
  let payload = null;
  if (text) {
    try { payload = JSON.parse(text); } catch (e) { payload = null; }
  }
  if (!response.ok) {
    if (response.status === 401 && state.authenticated && !opts.allow401) {
      showLogin("Your session has expired. Sign in again.");
    }
    const message =
      (payload && payload.error && payload.error.message) ||
      (payload && payload.message) ||
      ("HTTP " + response.status);
    const error = new Error(message);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  return payload;
}

async function withBusy(form, fn) {
  const submit = form ? form.querySelector('[type="submit"]') : null;
  if (submit) submit.disabled = true;
  try {
    return await fn();
  } finally {
    if (submit) submit.disabled = false;
  }
}

/* ---------------- auth ---------------- */

function showLogin(message) {
  state.authenticated = false;
  state.csrfToken = null;
  closeEvents();
  $("app-view").hidden = true;
  $("login-view").hidden = false;
  const errorBox = $("login-error");
  if (message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
  } else {
    errorBox.hidden = true;
  }
  $("login-password").focus();
}

async function showApp() {
  state.authenticated = true;
  $("login-view").hidden = true;
  $("app-view").hidden = false;
  connectEvents();
  await refreshAll();
}

async function checkSession() {
  try {
    const session = await api("/ui/session", { allow401: true });
    if (session && session.authenticated) {
      state.csrfToken = session.csrf_token || null;
      await showApp();
      return;
    }
  } catch (e) {
    /* 401 or network error: fall through to the login form. */
  }
  showLogin();
}

async function login(event) {
  event.preventDefault();
  const password = $("login-password").value;
  $("login-error").hidden = true;
  await withBusy($("login-form"), async () => {
    try {
      const result = await api("/ui/login", {
        method: "POST",
        body: { password },
        allow401: true,
      });
      state.csrfToken = (result && result.csrf_token) || null;
      $("login-password").value = "";
      await showApp();
      toast("Signed in", "Welcome to the wa-rust-api dashboard.", "success");
    } catch (error) {
      const errorBox = $("login-error");
      errorBox.textContent =
        error.status === 401 || error.status === 403
          ? "Incorrect password."
          : error.message;
      errorBox.hidden = false;
    }
  });
}

async function logout() {
  try {
    await api("/ui/logout", { method: "POST", body: {} });
  } catch (e) {
    /* Even if the call fails, drop local state. */
  }
  showLogin();
}

/* ---------------- navigation ---------------- */

function showSection(name) {
  state.currentSection = name;
  document.querySelectorAll(".section").forEach((section) => {
    const active = section.id === "section-" + name;
    section.hidden = !active;
    section.classList.toggle("is-active", active);
  });
  document.querySelectorAll(".nav-item").forEach((item) => {
    item.classList.toggle("is-active", item.dataset.section === name);
  });
  $("sidebar").classList.remove("is-open");
  $("nav-toggle").setAttribute("aria-expanded", "false");
  refreshSection(name).catch(toastError);
}

async function refreshSection(name) {
  if (name === "dashboard") await loadDashboard();
  else if (name === "accounts") await loadAccounts();
  else if (name === "chats") { await loadAccounts(); await loadChats(); }
  else if (name === "calls") { await loadAccounts(); await loadCalls(); }
  else if (name === "webhooks") await loadWebhooks();
  else if (name === "api-keys") await loadApiKeys();
  else if (name === "chatwoot") { await loadAccounts(); await loadChatwoot(); }
  else if (name === "audit") await loadAudit();
}

async function refreshAll() {
  await Promise.allSettled([
    loadDashboard(),
    loadAccounts(),
    loadWebhooks(),
    loadApiKeys(),
  ]);
  await refreshSection(state.currentSection).catch(() => {});
}

/* ---------------- dashboard ---------------- */

async function loadDashboard() {
  const [ready, accounts, webhooks, apiKeys, chatwoot] = await Promise.allSettled([
    api("/readyz"),
    api("/api/v1/accounts"),
    api("/api/v1/webhooks"),
    api("/api/v1/api-keys"),
    api("/api/v1/chatwoot/status"),
  ]);

  if (ready.status === "fulfilled") {
    $("stat-service").textContent = "Ready";
    $("stat-service-detail").textContent = detailText(
      (ready.value && (ready.value.status || ready.value.engine)) || "Health checks passing"
    );
  } else {
    $("stat-service").textContent = "Not ready";
    $("stat-service-detail").textContent = ready.reason.message;
  }

  if (accounts.status === "fulfilled") {
    state.accounts = asArray(accounts.value, ["accounts"]);
    const connected = state.accounts.filter((a) => a.status === "connected").length;
    $("stat-accounts").textContent = String(state.accounts.length);
    $("stat-accounts-detail").textContent = "Official Cloud API / demo accounts";
    $("stat-connected").textContent = String(connected);
    $("stat-connected-detail").textContent =
      state.accounts.length === 0
        ? "Create an account to get started"
        : "of " + state.accounts.length + " account(s)";
    renderDashboardAccounts();
    populateAccountSelects();
  }

  if (webhooks.status === "fulfilled") {
    state.webhooks = asArray(webhooks.value, ["webhooks"]);
    const enabled = state.webhooks.filter((w) => w.enabled !== false).length;
    $("stat-webhooks").textContent = String(state.webhooks.length);
    $("stat-webhooks-detail").textContent = enabled + " enabled";
  }

  if (apiKeys.status === "fulfilled") {
    state.apiKeys = asArray(apiKeys.value, ["api_keys", "keys"]);
    $("stat-api-keys").textContent = String(state.apiKeys.length);
  }

  if (chatwoot.status === "fulfilled") {
    const summary = chatwootSummary(chatwoot.value);
    $("stat-chatwoot").textContent = summary.label;
    $("stat-chatwoot-detail").textContent = summary.detail;
  } else {
    $("stat-chatwoot").textContent = "—";
    $("stat-chatwoot-detail").textContent = chatwoot.reason.message;
  }

  $("dashboard-updated").textContent =
    "Updated " + new Date().toLocaleTimeString();
  loadEmbeddedConfig().catch(() => {});
}

function chatwootSummary(status) {
  if (!status || typeof status !== "object") {
    return { label: "Unknown", detail: detailText(status) };
  }
  const configured =
    status.configured === true ||
    status.enabled === true ||
    (Array.isArray(status.accounts) && status.accounts.length > 0) ||
    Boolean(status.base_url);
  return {
    label: configured ? "Configured" : "Not configured",
    detail: detailText(status.base_url || status.detail || status.message ||
      (configured ? "Bridge is set up" : "No Chatwoot account configured yet")),
  };
}

function accountMeta(account) {
  const parts = [];
  if (account.phone) parts.push(account.phone);
  parts.push("ID: " + account.id);
  if (account.engine) parts.push("Engine: " + account.engine);
  return parts.join(" · ");
}

function renderDashboardAccounts() {
  const container = $("dashboard-accounts");
  if (state.accounts.length === 0) {
    emptyNote(container, "No accounts yet. Create one under Accounts.");
    return;
  }
  container.replaceChildren(...state.accounts.map((account) => {
    const row = el("div", "list-item");
    const main = el("div", "list-item-main");
    main.append(el("div", "list-item-title", account.name || account.id));
    main.append(el("div", "list-item-meta", accountMeta(account)));
    row.append(main, badge(account.status));
    if (account.engine === "mock") row.append(badge("demo", "demo"));
    if (account.engine === "cloud") row.append(badge("official", "official"));
    return row;
  }));
}

/* ---------------- accounts ---------------- */

function populateAccountSelects() {
  const selects = [$("chat-account"), $("call-account"), $("chatwoot-account"), $("cloud-account"), $("consent-account"), $("embedded-account"), $("otp-account")];
  for (const select of selects) {
    const previous = select.value;
    select.replaceChildren(...state.accounts.map((account) => {
      const option = el("option", null,
        (account.name || account.id) + " (" + account.status + ")");
      option.value = account.id;
      return option;
    }));
    if (previous && state.accounts.some((a) => a.id === previous)) {
      select.value = previous;
    }
  }
}

async function loadAccounts() {
  const payload = await api("/api/v1/accounts");
  state.accounts = asArray(payload, ["accounts"]);
  populateAccountSelects();
  renderDashboardAccounts();
  renderAccounts();
}

function renderAccounts() {
  const container = $("accounts-list");
  if (state.accounts.length === 0) {
    emptyNote(container, "No accounts yet. Create your first account on the left.");
    return;
  }
  container.replaceChildren(...state.accounts.map((account) => {
    const row = el("div", "list-item");
    const main = el("div", "list-item-main");
    main.append(el("div", "list-item-title", account.name || account.id));
    main.append(el("div", "list-item-meta",
      accountMeta(account) + " · Created " + formatTime(account.created_at)));
    row.append(main, badge(account.status));
    if (account.engine === "mock") row.append(badge("demo", "demo"));
    if (account.engine === "cloud") row.append(badge("official", "official"));

    const actions = el("div", "list-item-actions");
    if (account.status === "connected") {
      actions.append(button("Disconnect", "button button-small", () =>
        accountAction(account, "disconnect")));
    } else {
      actions.append(button("Connect", "button button-small button-primary", () =>
        accountAction(account, "connect")));
    }
    if (account.engine === "mock") actions.append(button("Demo tools", "button button-small", () => openDemo(account)));
    actions.append(button("Delete", "button button-small button-danger", () =>
      deleteAccount(account)));
    row.append(actions);
    return row;
  }));
}

async function accountAction(account, action) {
  try {
    await api("/api/v1/accounts/" + encodeURIComponent(account.id) + "/" + action,
      { method: "POST", body: {} });
    toast(action === "connect" ? "Connecting" : "Disconnected",
      (account.name || account.id) + ": " + action + " requested.", "success");
    await loadAccounts();
  } catch (error) {
    toastError(error);
  }
}

async function deleteAccount(account) {
  if (!window.confirm("Delete account \"" + (account.name || account.id) +
      "\"? Its local history and stored credentials will be removed.")) return;
  try {
    await api("/api/v1/accounts/" + encodeURIComponent(account.id), { method: "DELETE" });
    toast("Account deleted", account.name || account.id, "success");
    if (state.demoAccountId === account.id) closeDemo();
    await loadAccounts();
  } catch (error) {
    toastError(error);
  }
}

async function createAccount(event) {
  event.preventDefault();
  const body = { name: $("account-name").value.trim(), engine: $("account-engine").value };
  const id = $("account-id").value.trim();
  const phone = $("account-phone").value.trim();
  if (id) body.id = id;
  if (phone) body.phone = phone;
  await withBusy($("account-form"), async () => {
    try {
      const account = await api("/api/v1/accounts", { method: "POST", body });
      toast("Account created", (account && account.name) || body.name, "success");
      $("account-form").reset();
      await loadAccounts();
      if (account && account.id && account.engine === "mock") openDemo(account);
      if (account && account.engine === "cloud") {
        $("cloud-account").value = account.id;
        toast("Cloud account created", "Now save its Cloud API config below.", "success");
      }
    } catch (error) {
      toastError(error);
    }
  });
}

/* Demo panel (mock engine only) */

function openDemo(account) {
  state.demoAccountId = account.id;
  $("demo-panel").hidden = false;
  $("demo-title").textContent = "Demo tools: " + (account.name || account.id);
  $("demo-subtitle").textContent =
    "Status: " + account.status + " · Mock engine — nothing reaches WhatsApp.";
  $("demo-panel").scrollIntoView({ behavior: "smooth", block: "start" });
}

function closeDemo() {
  state.demoAccountId = null;
  $("demo-panel").hidden = true;
}

async function mockConnect() {
  if (!state.demoAccountId) return;
  try {
    await api("/api/v1/accounts/" + encodeURIComponent(state.demoAccountId) +
      "/mock/connect", { method: "POST", body: {} });
    toast("Demo connected", "The mock account should now be connected.", "success");
    await loadAccounts();
  } catch (error) {
    toastError(error);
  }
}

async function mockIncoming(event) {
  event.preventDefault();
  if (!state.demoAccountId) return;
  const body = {
    from: $("mock-from").value.trim(),
    text: $("mock-text").value,
  };
  await withBusy($("mock-incoming-form"), async () => {
    try {
      await api("/api/v1/accounts/" + encodeURIComponent(state.demoAccountId) +
        "/mock/incoming", { method: "POST", body });
      toast("Incoming message injected", body.from, "success");
      $("mock-text").value = "";
    } catch (error) {
      toastError(error);
    }
  });
}

/* Consents */

async function recordConsent(event) {
  event.preventDefault();
  const accountId = $("consent-account").value;
  if (!accountId) { toast("No account", "Create an account first.", "error"); return; }
  const body = {
    to: $("consent-to").value.trim(),
    status: $("consent-status").value,
    source: $("consent-source").value.trim() || undefined,
    note: $("consent-note").value.trim() || undefined,
  };
  await withBusy($("consent-form"), async () => {
    try {
      await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/consents",
        { method: "POST", body });
      toast("Consent recorded", body.to + " → " + body.status, "success");
      await loadConsents();
    } catch (error) { toastError(error); }
  });
}

async function loadConsents() {
  const accountId = $("consent-account").value;
  const container = $("consent-list");
  if (!accountId) { emptyNote(container, "Create an account first."); return; }
  const payload = await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/consents");
  const rows = asArray(payload, ["consents"]);
  if (rows.length === 0) { emptyNote(container, "No consent records yet."); return; }
  container.replaceChildren(...rows.map((c) => {
    const row = el("div", "list-item");
    const main = el("div", "list-item-main");
    main.append(el("div", "list-item-title", c.chat_jid));
    main.append(el("div", "list-item-meta",
      c.source + " · " + formatTime(c.updated_at) + (c.note ? " · " + c.note : "")));
    row.append(main, badge(c.status === "opted_in" ? "opted in" : "opted out",
      c.status === "opted_in" ? "official" : "demo"));
    return row;
  }));
}

/* Website OTP */

async function sendOtp(event) {
  event.preventDefault();
  const accountId = $("otp-account").value;
  if (!accountId) { toast("No account", "Create an account first.", "error"); return; }
  const body = {
    to: $("otp-to").value.trim(),
    purpose: $("otp-purpose").value.trim() || undefined,
  };
  await withBusy($("otp-send-form"), async () => {
    try {
      const out = await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/otp",
        { method: "POST", body });
      $("otp-challenge").value = out.challenge_id || "";
      $("otp-send-status").textContent =
        "Challenge " + out.challenge_id + " · expires " + formatTime(out.expires_at) +
        (out.demo_code ? " · DEMO code (mock only): " + out.demo_code : " · code sent to WhatsApp");
      toast("OTP sent", body.to, "success");
    } catch (error) { toastError(error); }
  });
}

async function verifyOtp(event) {
  event.preventDefault();
  const accountId = $("otp-account").value;
  if (!accountId) { toast("No account", "Create an account first.", "error"); return; }
  const body = {
    challenge_id: $("otp-challenge").value.trim() || undefined,
    to: $("otp-to").value.trim() || undefined,
    purpose: $("otp-purpose").value.trim() || undefined,
    code: $("otp-code").value.trim(),
  };
  await withBusy($("otp-verify-form"), async () => {
    try {
      const out = await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/otp/verify",
        { method: "POST", body });
      $("otp-verify-status").textContent =
        out.verified ? "Verified ✓ (" + out.purpose + ", " + out.phone + ")" : "Not verified";
      toast("OTP verified", out.phone || "", "success");
    } catch (error) {
      $("otp-verify-status").textContent = "Verification failed.";
      toastError(error);
    }
  });
}

/* Embedded Signup: the Facebook JS SDK is loaded only when the server
   reports WA_META_APP_ID + WA_META_CONFIG_ID configured. */

async function loadEmbeddedConfig() {
  try {
    const cfg = await api("/api/v1/embedded-signup/config");
    state.embedded = cfg;
    $("embedded-note").textContent = cfg.note || "";
    $("embedded-launch").disabled = !cfg.enabled;
  } catch (error) {
    $("embedded-note").textContent = "Embedded Signup status unavailable.";
  }
}

function loadFacebookSdk(appId, version) {
  return new Promise((resolve, reject) => {
    if (window.FB) { resolve(window.FB); return; }
    window.fbAsyncInit = function () {
      window.FB.init({ appId: appId, autoLogAppEvents: true, xfbml: false, version: version });
      resolve(window.FB);
    };
    const script = document.createElement("script");
    script.src = "https://connect.facebook.net/en_US/sdk.js";
    script.async = true;
    script.defer = true;
    script.crossOrigin = "anonymous";
    script.onerror = () => reject(new Error("Failed to load Facebook SDK"));
    document.head.append(script);
  });
}

async function launchEmbeddedSignup(event) {
  event.preventDefault();
  const cfg = state.embedded;
  const accountId = $("embedded-account").value;
  if (!cfg || !cfg.enabled || !accountId) return;
  const status = $("embedded-status");
  status.textContent = "Loading Meta signup…";
  try {
    const FB = await loadFacebookSdk(cfg.app_id, cfg.graph_version || "v27.0");
    let session = null;
    const listener = (ev) => {
      if (!String(ev.origin).endsWith("facebook.com")) return;
      try {
        const data = typeof ev.data === "string" ? JSON.parse(ev.data) : ev.data;
        if (data && data.type === "WA_EMBEDDED_SIGNUP" && data.data) session = data.data;
      } catch (_) { /* ignore non-JSON messages */ }
    };
    window.addEventListener("message", listener);
    const code = await new Promise((resolve, reject) => {
      FB.login((response) => {
        if (response && response.authResponse && response.authResponse.code) {
          resolve(response.authResponse.code);
        } else {
          reject(new Error("Embedded Signup was cancelled or returned no code"));
        }
      }, {
        config_id: cfg.config_id,
        response_type: "code",
        override_default_response_type: true,
        extras: { sessionInfoVersion: "3" },
      });
    });
    window.removeEventListener("message", listener);
    // Session info can arrive slightly after the code; wait briefly.
    for (let i = 0; i < 20 && !session; i++) {
      await new Promise((r) => setTimeout(r, 250));
    }
    if (!session || !session.waba_id || !session.phone_number_id) {
      throw new Error("Meta returned a code but no WABA/phone number IDs");
    }
    status.textContent = "Completing signup on the server…";
    const pin = $("embedded-pin").value.trim();
    const result = await api("/api/v1/embedded-signup/complete", {
      method: "POST",
      body: {
        account_id: accountId,
        code: code,
        waba_id: String(session.waba_id),
        phone_number_id: String(session.phone_number_id),
        pin: pin || undefined,
      },
    });
    status.textContent = "Connected. Webhook: " + location.origin + result.webhook_url_path +
      " · verify token: " + result.verify_token;
    toast("Embedded Signup complete", "Official account connected.", "success");
    await loadAccounts();
  } catch (error) {
    status.textContent = "";
    toastError(error);
  }
}

/* ---------------- chats ---------------- */

function chatAccountId() {
  return $("chat-account").value || null;
}

async function loadChats() {
  const container = $("chat-list");
  const accountId = chatAccountId();
  if (!accountId) {
    emptyNote(container, "Create an account first.");
    return;
  }
  const payload = await api(
    "/api/v1/accounts/" + encodeURIComponent(accountId) + "/chats");
  state.chats = asArray(payload, ["chats"]);
  if (state.chats.length === 0) {
    emptyNote(container, "No chats yet. Send a message to start one.");
    return;
  }
  container.replaceChildren(...state.chats.map((chat) => {
    const item = el("button",
      "chat-item" + (chat.chat_jid === state.selectedChatJid ? " is-active" : ""));
    item.type = "button";
    item.append(el("div", "chat-item-title", chat.chat_jid));
    const meta = [];
    if (chat.last_body) meta.push(chat.last_body);
    meta.push(formatTime(chat.last_at));
    if (chat.message_count !== undefined) meta.push(chat.message_count + " message(s)");
    if (chat.last_inbound_at) {
      meta.push(chat.window_open
        ? "24h window open until " + formatTime(chat.window_expires_at)
        : "24h window closed — template only");
    }
    item.append(el("div", "chat-item-meta", meta.join(" · ")));
    item.addEventListener("click", () => selectChat(chat.chat_jid));
    return item;
  }));
}

async function selectChat(jid) {
  state.selectedChatJid = jid;
  $("send-to").value = jid;
  $("thread-title").textContent = jid;
  $("thread-subtitle").textContent = "Conversation history for this chat.";
  await loadChats().catch(() => {});
  await loadThread();
}

async function loadThread() {
  const accountId = chatAccountId();
  const container = $("thread-messages");
  if (!accountId || !state.selectedChatJid) return;
  const payload = await api(
    "/api/v1/accounts/" + encodeURIComponent(accountId) +
    "/chats/" + encodeURIComponent(state.selectedChatJid) + "/messages");
  const messages = asArray(payload, ["messages"]);
  state.lastIncomingMessageId = null;
  if (messages.length === 0) {
    emptyNote(container, "No messages in this chat yet.");
    return;
  }
  container.replaceChildren(...messages.map((message) => {
    const outgoing = ["outgoing", "out", "sent"].includes(
      String(message.direction || "").toLowerCase());
    if (!outgoing && message.message_id) {
      state.lastIncomingMessageId = message.message_id;
    }
    const bubble = el("div",
      "message " + (outgoing ? "message-outgoing" : "message-incoming"));
    const body = message.body || message.caption ||
      (message.media_url ? "[" + (message.kind || "media") + "] " + message.media_url : "");
    bubble.append(el("p", "message-body", body || "[" + (message.kind || "message") + "]"));
    const meta = [formatTime(message.created_at)];
    if (message.kind && message.kind !== "text") meta.push(message.kind);
    if (message.status) meta.push(message.status);
    if (message.origin) meta.push("via " + message.origin);
    bubble.append(el("div", "message-meta", meta.join(" · ")));
    return bubble;
  }));
  container.scrollTop = container.scrollHeight;
}

async function sendMessage(event) {
  event.preventDefault();
  const accountId = chatAccountId();
  if (!accountId) {
    toast("No account selected", "Create and connect an account first.", "error");
    return;
  }
  const to = $("send-to").value.trim();
  const mediaUrl = $("send-media-url").value.trim();
  let body;
  if (mediaUrl) {
    body = { to, media_url: mediaUrl, kind: $("send-media-kind").value };
    const caption = $("send-caption").value.trim();
    if (caption) body.caption = caption;
  } else {
    const text = $("send-text").value;
    if (!text.trim()) {
      toast("Nothing to send", "Type a message or provide a media URL.", "error");
      return;
    }
    body = { to, text };
  }
  await withBusy($("send-form"), async () => {
    try {
      const message = await api(
        "/api/v1/accounts/" + encodeURIComponent(accountId) + "/messages",
        { method: "POST", body });
      toast("Message sent", "To " + to, "success");
      $("send-text").value = "";
      $("send-media-url").value = "";
      $("send-caption").value = "";
      if (message && message.chat_jid) {
        state.selectedChatJid = message.chat_jid;
        $("thread-title").textContent = message.chat_jid;
      }
      await loadChats().catch(() => {});
      await loadThread().catch(() => {});
    } catch (error) {
      toastError(error);
    }
  });
}

async function sendPresence(stateName) {
  const accountId = chatAccountId();
  const to = $("send-to").value.trim() || state.selectedChatJid;
  if (!accountId || !to) {
    toast("Select a chat first", "Presence needs a recipient.", "error");
    return;
  }
  try {
    await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/presence",
      { method: "POST", body: { to, state: stateName } });
    toast("Presence sent", stateName + " → " + to, "success");
  } catch (error) {
    toastError(error);
  }
}

async function markRead() {
  const accountId = chatAccountId();
  if (!accountId || !state.selectedChatJid) {
    toast("Select a chat first", "Read receipts need a chat.", "error");
    return;
  }
  const body = { chat_jid: state.selectedChatJid };
  if (state.lastIncomingMessageId) body.message_id = state.lastIncomingMessageId;
  try {
    await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/read",
      { method: "POST", body });
    toast("Marked as read", state.selectedChatJid, "success");
  } catch (error) {
    toastError(error);
  }
}

/* ---------------- official cloud ---------------- */

async function saveCloudConfig(event) {
  event.preventDefault();
  const accountId = $("cloud-account").value;
  if (!accountId) { toast("No account selected", "Create a cloud account first.", "error"); return; }
  const body = { phone_number_id: $("cloud-phone-number-id").value.trim() };
  const waba = $("cloud-waba-id").value.trim();
  if (waba) body.waba_id = waba;
  for (const [id, key] of [["cloud-access-token", "access_token"],
      ["cloud-app-secret", "app_secret"], ["cloud-verify-token", "verify_token"]]) {
    const v = $(id).value.trim();
    if (v) body[key] = v;
  }
  await withBusy($("cloud-form"), async () => {
    try {
      const view = await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/cloud",
        { method: "PUT", body });
      // Secrets are never rendered back; clear the password fields.
      $("cloud-access-token").value = "";
      $("cloud-app-secret").value = "";
      $("cloud-verify-token").value = "";
      $("cloud-status").textContent =
        "Configured: phone_number_id " + view.phone_number_id +
        ", token " + (view.access_token_last4 || "set") +
        ", app secret " + (view.app_secret_set ? "set" : "NOT set") +
        ", verify token " + (view.verify_token_set ? "set" : "NOT set") +
        ". Webhook: /webhooks/meta";
      toast("Cloud API config saved", accountId, "success");
      await loadAccounts();
    } catch (error) { toastError(error); }
  });
}

async function loadCloudConfig() {
  const accountId = $("cloud-account").value;
  if (!accountId) return;
  try {
    const view = await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/cloud");
    $("cloud-phone-number-id").value = view.phone_number_id || "";
    $("cloud-waba-id").value = view.waba_id || "";
    $("cloud-status").textContent =
      "Current: token " + (view.access_token_last4 || "set") +
      ", app secret " + (view.app_secret_set ? "set" : "NOT set") +
      ", verify token " + (view.verify_token_set ? "set" : "NOT set") + ".";
  } catch (error) {
    $("cloud-status").textContent = "No Cloud API config saved for this account yet.";
  }
}

async function sendTemplate(event) {
  event.preventDefault();
  const accountId = chatAccountId();
  const to = $("send-to").value.trim();
  if (!accountId || !to) {
    toast("Recipient needed", "Fill the recipient field above first.", "error");
    return;
  }
  const body = {
    to,
    name: $("template-name").value.trim(),
    language: $("template-language").value.trim(),
  };
  const raw = $("template-components").value.trim();
  if (raw) {
    try { body.components = JSON.parse(raw); }
    catch (e) { toast("Invalid components JSON", String(e), "error"); return; }
  }
  await withBusy($("template-form"), async () => {
    try {
      await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/messages/template",
        { method: "POST", body });
      toast("Template sent", body.name + " → " + to, "success");
      await loadChats().catch(() => {});
      await loadThread().catch(() => {});
    } catch (error) { toastError(error); }
  });
}

/* ---------------- calls ---------------- */

async function loadCalls() {
  const container = $("calls-list");
  const accountId = $("call-account").value;
  if (!accountId) {
    emptyNote(container, "Create an account first.");
    return;
  }
  const payload = await api(
    "/api/v1/accounts/" + encodeURIComponent(accountId) + "/calls");
  state.calls = asArray(payload, ["calls"]);
  if (state.calls.length === 0) {
    emptyNote(container, "No calls yet for this account.");
    return;
  }
  container.replaceChildren(...state.calls.map((call) => {
    const row = el("div", "list-item");
    const main = el("div", "list-item-main");
    main.append(el("div", "list-item-title", call.peer_jid || call.id));
    main.append(el("div", "list-item-meta",
      [call.direction, "Started " + formatTime(call.created_at),
       "Updated " + formatTime(call.updated_at)].filter(Boolean).join(" · ")));
    row.append(main, badge(call.state));
    const actions = el("div", "list-item-actions");
    if (call.state === "ringing" && call.direction === "incoming") {
      actions.append(button("Accept", "button button-small button-primary", () =>
        callAction(call, "accept")));
      actions.append(button("Reject", "button button-small button-danger", () =>
        callAction(call, "reject")));
    }
    if (call.state === "ringing" || call.state === "connected") {
      actions.append(button("End", "button button-small button-danger", () =>
        callAction(call, "end")));
    }
    row.append(actions);
    return row;
  }));
}

async function callAction(call, action) {
  try {
    await api("/api/v1/calls/" + encodeURIComponent(call.id) + "/" + action,
      { method: "POST", body: {} });
    toast("Call " + action, call.peer_jid || call.id, "success");
    await loadCalls();
  } catch (error) {
    toastError(error);
  }
}

async function startCall(event) {
  event.preventDefault();
  const accountId = $("call-account").value;
  if (!accountId) {
    toast("No account selected", "Create and connect an account first.", "error");
    return;
  }
  const to = $("call-to").value.trim();
  await withBusy($("call-form"), async () => {
    try {
      await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/calls",
        { method: "POST", body: { to } });
      toast("Call started", "Signaling " + to, "success");
      await loadCalls();
    } catch (error) {
      toastError(error);
    }
  });
}

/* ---------------- webhooks ---------------- */

async function loadWebhooks() {
  const payload = await api("/api/v1/webhooks");
  state.webhooks = asArray(payload, ["webhooks"]);
  const container = $("webhooks-list");
  if (state.webhooks.length === 0) {
    emptyNote(container, "No webhooks configured.");
    return;
  }
  container.replaceChildren(...state.webhooks.map((webhook) => {
    const row = el("div", "list-item");
    const main = el("div", "list-item-main");
    main.append(el("div", "list-item-title", webhook.url));
    main.append(el("div", "list-item-meta",
      "Events: " + (webhook.events || []).join(", ") +
      " · Created " + formatTime(webhook.created_at)));
    row.append(main, badge(webhook.enabled === false ? "disabled" : "enabled"));
    const actions = el("div", "list-item-actions");
    actions.append(button("Deliveries", "button button-small", () =>
      loadDeliveries(webhook)));
    actions.append(button("Delete", "button button-small button-danger", () =>
      deleteWebhook(webhook)));
    row.append(actions);
    return row;
  }));
}

async function createWebhook(event) {
  event.preventDefault();
  const events = Array.from(
    document.querySelectorAll('#webhook-events input[name="event"]:checked')
  ).map((input) => input.value);
  if (events.length === 0) {
    toast("Pick at least one event", "A webhook needs one or more events.", "error");
    return;
  }
  const body = { url: $("webhook-url").value.trim(), events };
  const secret = $("webhook-secret").value;
  if (secret) body.secret = secret;
  await withBusy($("webhook-form"), async () => {
    try {
      const webhook = await api("/api/v1/webhooks", { method: "POST", body });
      toast("Webhook created", body.url, "success");
      $("webhook-form").reset();
      const resultBox = $("webhook-secret-result");
      if (webhook && webhook.secret) {
        $("webhook-secret-value").textContent = webhook.secret;
        resultBox.hidden = false;
      } else {
        resultBox.hidden = true;
      }
      await loadWebhooks();
    } catch (error) {
      toastError(error);
    }
  });
}

async function deleteWebhook(webhook) {
  if (!window.confirm("Delete webhook " + webhook.url + "?")) return;
  try {
    await api("/api/v1/webhooks/" + encodeURIComponent(webhook.id),
      { method: "DELETE" });
    toast("Webhook deleted", webhook.url, "success");
    $("deliveries-panel").hidden = true;
    await loadWebhooks();
  } catch (error) {
    toastError(error);
  }
}

async function loadDeliveries(webhook) {
  $("deliveries-panel").hidden = false;
  $("deliveries-title").textContent = "Deliveries — " + webhook.url;
  const container = $("deliveries-list");
  emptyNote(container, "Loading deliveries…");
  try {
    const payload = await api(
      "/api/v1/webhooks/" + encodeURIComponent(webhook.id) + "/deliveries");
    const deliveries = asArray(payload, ["deliveries"]);
    if (deliveries.length === 0) {
      emptyNote(container, "No deliveries recorded yet.");
      return;
    }
    container.replaceChildren(...deliveries.map((delivery) => {
      const row = el("div", "list-item");
      const main = el("div", "list-item-main");
      main.append(el("div", "list-item-title",
        delivery.event || delivery.event_type || delivery.type || delivery.id));
      const meta = [];
      if (delivery.status !== undefined) meta.push("Status: " + delivery.status);
      if (delivery.status_code !== undefined) meta.push("HTTP " + delivery.status_code);
      if (delivery.attempts !== undefined) meta.push(delivery.attempts + " attempt(s)");
      if (delivery.error) meta.push(detailText(delivery.error));
      meta.push(formatTime(delivery.created_at));
      main.append(el("div", "list-item-meta", meta.join(" · ")));
      row.append(main);
      const ok = delivery.success === true ||
        (delivery.status_code >= 200 && delivery.status_code < 300) ||
        delivery.status === "delivered" || delivery.status === "success";
      row.append(badge(ok ? "delivered" : (delivery.status || "recorded"),
        ok ? "ok" : undefined));
      return row;
    }));
  } catch (error) {
    emptyNote(container, "Could not load deliveries: " + error.message);
  }
}

/* ---------------- API keys ---------------- */

async function loadApiKeys() {
  const payload = await api("/api/v1/api-keys");
  state.apiKeys = asArray(payload, ["api_keys", "keys"]);
  const container = $("api-keys-list");
  if (state.apiKeys.length === 0) {
    emptyNote(container, "No API keys yet.");
    return;
  }
  container.replaceChildren(...state.apiKeys.map((key) => {
    const row = el("div", "list-item");
    const main = el("div", "list-item-main");
    main.append(el("div", "list-item-title", key.name || key.id));
    const meta = [];
    if (key.prefix) meta.push("Prefix: " + key.prefix + "…");
    if (key.scopes) meta.push("Scopes: " + key.scopes.join(", "));
    if (key.created_at) meta.push("Created " + formatTime(key.created_at));
    if (key.expires_at) meta.push("Expires " + formatTime(key.expires_at));
    if (key.last_used_at) meta.push("Last used " + formatTime(key.last_used_at));
    main.append(el("div", "list-item-meta", meta.join(" · ")));
    row.append(main);
    const actions = el("div", "list-item-actions");
    actions.append(button("Revoke", "button button-small button-danger", () =>
      revokeApiKey(key)));
    row.append(actions);
    return row;
  }));
}

async function createApiKey(event) {
  event.preventDefault();
  const scopes = Array.from(
    document.querySelectorAll('#api-key-form input[name="scope"]:checked')
  ).map((input) => input.value);
  if (scopes.length === 0) {
    toast("Pick at least one scope", "An API key needs one or more scopes.", "error");
    return;
  }
  const body = { name: $("api-key-name").value.trim(), scopes };
  const expires = $("api-key-expires").value.trim();
  if (expires) body.expires_in_days = Number(expires);
  await withBusy($("api-key-form"), async () => {
    try {
      const key = await api("/api/v1/api-keys", { method: "POST", body });
      toast("API key created", body.name, "success");
      $("api-key-form").reset();
      const resultBox = $("api-key-result");
      if (key && key.key) {
        $("api-key-value").textContent = key.key;
        resultBox.hidden = false;
      } else {
        resultBox.hidden = true;
      }
      await loadApiKeys();
    } catch (error) {
      toastError(error);
    }
  });
}

async function revokeApiKey(key) {
  if (!window.confirm("Revoke API key \"" + (key.name || key.id) +
      "\"? Clients using it will stop working immediately.")) return;
  try {
    await api("/api/v1/api-keys/" + encodeURIComponent(key.id), { method: "DELETE" });
    toast("API key revoked", key.name || key.id, "success");
    await loadApiKeys();
  } catch (error) {
    toastError(error);
  }
}

/* ---------------- Chatwoot ---------------- */

async function loadChatwoot() {
  const container = $("chatwoot-status");
  try {
    const status = await api("/api/v1/chatwoot/status");
    const summary = chatwootSummary(status);
    const rows = [];
    const headline = el("div", "list-item");
    const main = el("div", "list-item-main");
    main.append(el("div", "list-item-title", summary.label));
    main.append(el("div", "list-item-meta", summary.detail));
    headline.append(main, badge(summary.label === "Configured" ? "enabled" : "disabled"));
    rows.push(headline);
    if (status && typeof status === "object") {
      for (const [key, value] of Object.entries(status)) {
        if (["configured", "enabled", "base_url"].includes(key)) continue;
        if (value === null || value === undefined || value === "") continue;
        const row = el("div", "list-item");
        const cell = el("div", "list-item-main");
        cell.append(el("div", "list-item-title", key));
        cell.append(el("div", "list-item-meta", detailText(value)));
        row.append(cell);
        rows.push(row);
      }
    }
    container.replaceChildren(...rows);
  } catch (error) {
    emptyNote(container, "Could not load Chatwoot status: " + error.message);
  }
}

function numericOrString(value) {
  const trimmed = value.trim();
  return /^\d+$/.test(trimmed) ? Number(trimmed) : trimmed;
}

async function saveChatwoot(event) {
  event.preventDefault();
  const accountId = $("chatwoot-account").value;
  if (!accountId) {
    toast("No account selected", "Create a WhatsApp account first.", "error");
    return;
  }
  const body = {
    base_url: $("chatwoot-base-url").value.trim(),
    chatwoot_account_id: numericOrString($("chatwoot-account-id").value),
    inbox_id: numericOrString($("chatwoot-inbox-id").value),
    api_token: $("chatwoot-api-token").value,
  };
  const secret = $("chatwoot-webhook-secret").value;
  if (secret) body.webhook_secret = secret;
  await withBusy($("chatwoot-form"), async () => {
    try {
      await api("/api/v1/accounts/" + encodeURIComponent(accountId) + "/chatwoot",
        { method: "PUT", body });
      toast("Chatwoot config saved", "Account " + accountId, "success");
      $("chatwoot-api-token").value = "";
      $("chatwoot-webhook-secret").value = "";
      await loadChatwoot();
    } catch (error) {
      toastError(error);
    }
  });
}

/* ---------------- audit ---------------- */

async function loadAudit() {
  const limit = $("audit-limit").value || "50";
  const payload = await api("/api/v1/audit?limit=" + encodeURIComponent(limit));
  const entries = asArray(payload, ["audit", "entries"]);
  const container = $("audit-list");
  if (entries.length === 0) {
    emptyNote(container, "No audit entries yet.");
    return;
  }
  container.replaceChildren(...entries.map((entry) => {
    const row = el("div", "list-item");
    const main = el("div", "list-item-main");
    main.append(el("div", "list-item-title", entry.action || "action"));
    const meta = [];
    if (entry.actor) meta.push("Actor: " + entry.actor);
    if (entry.detail) meta.push(detailText(entry.detail));
    meta.push(formatTime(entry.created_at));
    main.append(el("div", "list-item-meta", meta.join(" · ")));
    row.append(main);
    return row;
  }));
}

/* ---------------- live events (SSE) ---------------- */

function setLiveStatus(mode, text) {
  const node = $("live-status");
  node.classList.toggle("is-live", mode === "live");
  node.classList.toggle("is-down", mode === "down");
  $("live-status-text").textContent = text;
}

function connectEvents() {
  closeEvents();
  if (!("EventSource" in window)) {
    setLiveStatus("down", "Live updates unsupported");
    return;
  }
  setLiveStatus("connecting", "Connecting");
  const source = new EventSource("/api/v1/events");
  state.eventSource = source;
  source.onopen = () => setLiveStatus("live", "Live");
  source.onerror = () => {
    if (state.authenticated) setLiveStatus("down", "Reconnecting");
  };
  source.onmessage = (event) => handleLiveEvent(event.data);
  const named = [
    "message.received", "message.sent", "account.status",
    "call.ringing", "call.connected", "call.ended", "call.rejected",
  ];
  for (const name of named) {
    source.addEventListener(name, (event) => handleLiveEvent(event.data, name));
  }
}

function closeEvents() {
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }
}

function handleLiveEvent(raw, fallbackType) {
  let event = null;
  try { event = JSON.parse(raw); } catch (e) { return; }
  const type = event.type || fallbackType || "event";
  recordRecentEvent(type, event);

  if (type === "message.received") {
    const data = event.data || {};
    toast("Message received",
      detailText(data.body || data.text || data.from || event.account_id || ""));
  } else if (type === "call.ringing") {
    toast("Incoming call", detailText((event.data || {}).peer_jid || event.account_id || ""));
  } else if (type === "account.status") {
    const status = (event.data || {}).status;
    if (status) toast("Account " + status, detailText(event.account_id || ""));
  }

  scheduleLightRefresh(type, event);
}

function recordRecentEvent(type, event) {
  const container = $("recent-events");
  const placeholder = container.querySelector(".empty");
  if (placeholder) placeholder.remove();
  const row = el("div", "list-item");
  const main = el("div", "list-item-main");
  main.append(el("div", "list-item-title", type));
  const meta = [];
  if (event.account_id) meta.push("Account: " + event.account_id);
  if (event.data) meta.push(detailText(event.data).slice(0, 180));
  meta.push(formatTime(event.ts || Math.floor(Date.now() / 1000)));
  main.append(el("div", "list-item-meta", meta.join(" · ")));
  row.append(main);
  container.prepend(row);
  while (container.children.length > 20) container.lastChild.remove();
}

function scheduleLightRefresh(type, event) {
  if (state.refreshTimer) window.clearTimeout(state.refreshTimer);
  state.refreshTimer = window.setTimeout(() => {
    state.refreshTimer = null;
    if (!state.authenticated) return;
    const jobs = [loadDashboard().catch(() => {})];
    if (state.currentSection === "accounts") jobs.push(loadAccounts().catch(() => {}));
    if (state.currentSection === "calls") jobs.push(loadCalls().catch(() => {}));
    if (state.currentSection === "chats") {
      jobs.push(loadChats().catch(() => {}));
      const sameAccount = !event.account_id || event.account_id === chatAccountId();
      if (sameAccount && state.selectedChatJid &&
          (type === "message.received" || type === "message.sent")) {
        jobs.push(loadThread().catch(() => {}));
      }
    }
    Promise.allSettled(jobs);
  }, 400);
}

/* ---------------- copy helpers ---------------- */

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    toast(label + " copied", "Paste it into your secret manager now.", "success");
  } catch (e) {
    toast("Copy failed", "Select the value and copy it manually.", "error");
  }
}

/* ---------------- wiring ---------------- */

function init() {
  $("login-form").addEventListener("submit", login);
  $("logout-button").addEventListener("click", logout);
  $("refresh-button").addEventListener("click", () =>
    refreshAll().catch(toastError));
  $("nav-toggle").addEventListener("click", () => {
    const open = $("sidebar").classList.toggle("is-open");
    $("nav-toggle").setAttribute("aria-expanded", String(open));
  });

  document.querySelectorAll(".nav-item").forEach((item) => {
    item.addEventListener("click", () => showSection(item.dataset.section));
  });
  document.querySelectorAll("[data-goto]").forEach((node) => {
    node.addEventListener("click", () => showSection(node.dataset.goto));
  });
  document.querySelectorAll("[data-refresh]").forEach((node) => {
    node.addEventListener("click", () =>
      refreshSection(node.dataset.refresh).catch(toastError));
  });
  $("clear-events-button").addEventListener("click", () =>
    emptyNote($("recent-events"), "No live events received yet."));

  $("account-form").addEventListener("submit", createAccount);
  $("demo-close").addEventListener("click", closeDemo);
  $("mock-connect").addEventListener("click", () => mockConnect().catch(toastError));
  $("mock-incoming-form").addEventListener("submit", mockIncoming);
  $("consent-form").addEventListener("submit", recordConsent);
  $("consent-load").addEventListener("click", () => loadConsents().catch(toastError));
  $("embedded-form").addEventListener("submit", launchEmbeddedSignup);
  $("otp-send-form").addEventListener("submit", sendOtp);
  $("otp-verify-form").addEventListener("submit", verifyOtp);

  $("chat-account").addEventListener("change", () => {
    state.selectedChatJid = null;
    $("thread-title").textContent = "No chat selected";
    emptyNote($("thread-messages"), "Messages will appear here.");
    loadChats().catch(toastError);
  });
  $("chats-refresh").addEventListener("click", () => {
    loadChats().then(() => loadThread()).catch(toastError);
  });
  $("send-form").addEventListener("submit", sendMessage);
  $("template-form").addEventListener("submit", sendTemplate);
  $("cloud-form").addEventListener("submit", saveCloudConfig);
  $("cloud-load").addEventListener("click", () => loadCloudConfig().catch(toastError));
  $("presence-composing").addEventListener("click", () => sendPresence("composing"));
  $("presence-paused").addEventListener("click", () => sendPresence("paused"));
  $("mark-read").addEventListener("click", markRead);

  $("call-account").addEventListener("change", () => loadCalls().catch(toastError));
  $("call-form").addEventListener("submit", startCall);

  $("webhook-form").addEventListener("submit", createWebhook);
  $("deliveries-close").addEventListener("click", () => {
    $("deliveries-panel").hidden = true;
  });
  $("webhook-secret-copy").addEventListener("click", () =>
    copyText($("webhook-secret-value").textContent, "Webhook secret"));

  $("api-key-form").addEventListener("submit", createApiKey);
  $("api-key-copy").addEventListener("click", () =>
    copyText($("api-key-value").textContent, "API key"));

  $("chatwoot-form").addEventListener("submit", saveChatwoot);
  $("audit-limit").addEventListener("change", () => loadAudit().catch(toastError));

  checkSession();
}

document.addEventListener("DOMContentLoaded", init);
