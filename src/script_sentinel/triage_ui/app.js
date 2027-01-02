// The triage page. Everything goes through the REST API under /v1 with the key or token
// typed in the sign-in bar; this file holds no data and no rule the API doesn't.
// GET /v1/whoami says which roles the caller holds where, so the page offers only what
// the API would allow; the API still checks every change.
//
// Signing in through the identity provider (when GET triage/config offers it) is the
// authorization code flow with PKCE: the verifier, state and nonce wait in this tab's
// sessionStorage while the browser is at the provider, the code comes back in the query
// string and is taken out of the address at once, and POST triage/token exchanges it on
// this origin for a token the page then uses like a pasted one.
//
// When the server keeps sign-ins (sign_in.sessions), the sign-in also sets an HttpOnly
// cookie this file can't read. Before the token expires the page trades it for a new one
// (POST triage/session), a new tab or a reload starts the same way, and signing out ends
// the session (DELETE triage/session). The cookie's path keeps it to those two; the
// sign-in's request allows cookies only so the browser stores it, and /v1 calls carry
// the bearer alone.
//
// Rules this file keeps:
// * Data is hostile (a diff is a skimmer's code, a locator a URL an attacker picked), so
//   the DOM is built from elements and text nodes only, never from HTML strings, and no
//   locator becomes a link. The content security policy enforces the first part.
// * Every view load carries a generation number; a response that arrives after a newer
//   load started is dropped, so a slow answer never draws over a newer one.
"use strict";

(() => {
  const STORAGE_KEY = "script-sentinel.triage.token";
  const LOGIN_KEY = "script-sentinel.triage.login";
  const SEVERITIES = ["info", "low", "medium", "high", "critical"];
  const TABS = ["approvals", "findings", "inventory", "evidence"];
  const RANK = { reader: 0, operator: 1, admin: 2 };

  const state = {
    token: "",
    actor: "",
    sites: [],
    whoami: null, // GET v1/whoami, or null if the API doesn't answer it (then offer all)
    signIn: null, // GET triage/config's sign_in: where to send people to sign in, or null
    expiry: null, // the timer that signs out when the key or token expires
    session: null, // {expires_at, renew_at} while the server keeps this sign-in, or null
    site: null,
    tab: "approvals",
    script: null, // the selected pending script's id
    finding: null, // the selected finding's id
    evidence: null, // {site, json, markdown} of the last report built
  };
  const generations = new Map();

  // --- Small helpers -----------------------------------------------------------------------

  const $ = (id) => document.getElementById(id);

  /** Build an element. ``attrs`` sets properties (``class`` and ``data-*`` as attributes);
   * children are nodes or strings, and strings always become text nodes. */
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (name === "class") el.className = value;
      else if (name.startsWith("data-") || name.startsWith("aria-") || name === "role")
        el.setAttribute(name, String(value));
      else if (name.startsWith("on")) el.addEventListener(name.slice(2), value);
      else el[name] = value;
    }
    append(el, children);
    return el;
  }

  function append(el, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return el;
  }

  function fill(el, ...children) {
    el.replaceChildren();
    return append(el, children);
  }

  function when(value) {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }

  function short(hash, length = 16) {
    return hash ? `${hash.slice(0, length)}…` : "—";
  }

  function badge(text, kind) {
    return h("span", { class: `badge ${kind || text}` }, text);
  }

  function notify(message, kind = "info") {
    const notice = $("notice");
    notice.className = `notice ${kind}`;
    notice.textContent = message;
    notice.hidden = !message;
  }

  /** Start a load of ``view``; the returned function says whether it is still current. */
  function generation(view) {
    const next = (generations.get(view) || 0) + 1;
    generations.set(view, next);
    return () => generations.get(view) === next;
  }

  function readStored() {
    try {
      return window.sessionStorage.getItem(STORAGE_KEY) || "";
    } catch {
      return "";
    }
  }

  function store(token) {
    try {
      if (token) window.sessionStorage.setItem(STORAGE_KEY, token);
      else window.sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      // Storage can be unavailable (private modes, policies): the token stays in memory.
    }
  }

  // --- The API -----------------------------------------------------------------------------

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  }

  function describe(status, body) {
    const detail = body && body.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail))
      return detail
        .map((d) => `${(d.loc || []).filter((p) => p !== "body").join(".")}: ${d.msg}`)
        .join("; ");
    return `the API answered ${status}`;
  }

  /** Call the API. Paths are relative (``v1/...``), so a proxy prefix keeps working. */
  async function api(method, path, { body, query, text, cookie } = {}) {
    const url = new URL(path, document.baseURI);
    for (const [name, value] of Object.entries(query || {}))
      if (value !== null && value !== undefined && value !== "") url.searchParams.set(name, value);
    const headers = { Accept: text ? "text/markdown, application/json" : "application/json" };
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(url, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      // Cookies only for the session endpoints (and the sign-in, which sets one).
      credentials: cookie ? "same-origin" : "omit",
      cache: "no-store",
    });
    if (!response.ok) {
      let parsed = null;
      try {
        parsed = await response.json();
      } catch {
        // Not JSON (a proxy's error page): the status says enough.
      }
      let message = describe(response.status, parsed);
      const wait = response.headers.get("Retry-After");
      if (wait) message += ` (retry after ${wait} s)`;
      throw new ApiError(response.status, message);
    }
    if (response.status === 204) return null;
    return text ? response.text() : response.json();
  }

  /** The actor field for a change: sent only when typed, since with a key or a token the
   * API records who is calling and refuses a different name. */
  function withActor(fields) {
    return state.actor ? { ...fields, actor: state.actor } : fields;
  }

  // --- Roles --------------------------------------------------------------------------------

  /** The caller's role on ``site``: the highest grant naming it or every site. ``undefined``
   * when unknown (an API without /v1/whoami), ``null`` when there is none. */
  function roleOn(site) {
    if (!state.whoami) return undefined;
    let best = null;
    for (const grant of state.whoami.roles)
      if ((grant.site === null || grant.site === site) && (best === null || RANK[grant.role] > RANK[best]))
        best = grant.role;
    return best;
  }

  /** Whether the caller holds ``needed`` on the current site (true when unknown: the API
   * decides, and the page shows its answer). */
  function may(needed) {
    const role = roleOn(state.site);
    return role === undefined || (role !== null && RANK[role] >= RANK[needed]);
  }

  /** What to show instead of controls the caller's role doesn't allow. */
  function notAllowed(what, needed) {
    const role = roleOn(state.site);
    return h(
      "p",
      { class: "not-allowed" },
      `${what} needs the ${needed} role. You have ${role ? `the ${role} role` : "no role"} on ${state.site}.`,
    );
  }

  function describeRoles(roles) {
    if (!roles.length) return "no roles";
    return roles.map((g) => `${g.role} on ${g.site === null ? "every site" : g.site}`).join(", ");
  }

  function showWho() {
    const who = $("who");
    const w = state.whoami;
    if (!w) {
      who.hidden = true;
      return;
    }
    const kind = { api_key: "API key", person: "signed in", anonymous: "no authentication" }[w.kind];
    fill(
      who,
      w.actor ? h("strong", {}, w.actor) : null,
      w.actor ? ` (${kind}) · ` : `${kind} · `,
      describeRoles(w.roles),
      w.expires_at ? ` · until ${when(w.expires_at)}` : null,
    );
    who.hidden = false;
  }

  function failed(error, where) {
    if (error instanceof ApiError && error.status === 401) {
      notify(`Signed out: ${error.message}`, "error");
      showSignedOut();
      return;
    }
    const message = error instanceof ApiError ? error.message : String(error);
    if (where) fill(where, h("p", { class: "error" }, message));
    else notify(message, "error");
  }

  function loading(where) {
    fill(where, h("p", { class: "muted" }, "Loading…"));
  }

  // --- Signing in through the identity provider ------------------------------------------

  function b64url(bytes) {
    let text = "";
    for (const byte of bytes) text += String.fromCharCode(byte);
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function randomString(bytes) {
    return b64url(window.crypto.getRandomValues(new Uint8Array(bytes)));
  }

  async function loadSignIn() {
    try {
      const config = await api("GET", "triage/config");
      state.signIn = config.sign_in || null;
    } catch {
      state.signIn = null;
    }
    const idp = $("idp");
    if (state.signIn) idp.textContent = `Sign in with ${state.signIn.provider}`;
    idp.hidden = !state.signIn || $("signin").classList.contains("signed-in");
  }

  /** Send the browser to the provider, keeping what the way back needs in this tab. */
  async function startSignIn() {
    const c = state.signIn;
    if (!c) return;
    const verifier = randomString(32);
    const digest = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const pending = {
      state: randomString(16),
      verifier,
      nonce: c.nonce ? randomString(16) : null,
      redirect_uri: c.redirect_uri,
      hash: window.location.hash,
      remember: $("remember").checked,
    };
    try {
      window.sessionStorage.setItem(LOGIN_KEY, JSON.stringify(pending));
    } catch {
      notify(
        "This browser won't keep the sign-in across the provider's page (storage is off); paste a token instead.",
        "error",
      );
      return;
    }
    const url = new URL(c.authorization_endpoint);
    const query = {
      response_type: "code",
      client_id: c.client_id,
      redirect_uri: c.redirect_uri,
      scope: c.scope,
      state: pending.state,
      code_challenge: b64url(new Uint8Array(digest)),
      code_challenge_method: "S256",
    };
    if (pending.nonce) query.nonce = pending.nonce;
    for (const [name, value] of Object.entries(query)) url.searchParams.set(name, value);
    window.location.assign(url.href);
  }

  /** Back from the provider: check the state, exchange the code, connect. */
  async function finishSignIn(params) {
    let pending = null;
    try {
      pending = JSON.parse(window.sessionStorage.getItem(LOGIN_KEY) || "null");
      window.sessionStorage.removeItem(LOGIN_KEY);
    } catch {
      pending = null;
    }
    // The code is single-use, but it has no business in the address bar or the history.
    window.history.replaceState(null, "", window.location.pathname + ((pending && pending.hash) || ""));
    if (!pending || params.get("state") !== pending.state) {
      notify(
        "Couldn't sign in: that answer is not for a sign-in this tab started. Start again.",
        "error",
      );
      return;
    }
    if (params.get("error")) {
      const said = params.get("error_description");
      notify(
        `Couldn't sign in: the identity provider answered ${params.get("error")}` +
          (said ? ` (${said})` : "") +
          ".",
        "error",
      );
      return;
    }
    notify("Signing in…");
    let answer;
    try {
      // With the cookie allowed, so a kept sign-in's cookie is stored.
      answer = await api("POST", "triage/token", {
        cookie: true,
        body: {
          code: params.get("code") || "",
          code_verifier: pending.verifier,
          redirect_uri: pending.redirect_uri,
          ...(pending.nonce ? { nonce: pending.nonce } : {}),
        },
      });
    } catch (error) {
      notify(`Couldn't sign in: ${error instanceof ApiError ? error.message : error}`, "error");
      return;
    }
    $("remember").checked = Boolean(pending.remember);
    state.session = answer.session || null;
    connect(answer.token);
  }

  /** Trade the session cookie for a current token; null when there is no session. */
  async function resume() {
    if (!state.signIn || !state.signIn.sessions) return null;
    try {
      return await api("POST", "triage/session", { body: {}, cookie: true });
    } catch {
      return null;
    }
  }

  /** Renew before the token expires. A session that ended signs out; a provider that
   * can't be reached is tried again until the current token runs out. */
  async function renew() {
    let answer;
    try {
      answer = await api("POST", "triage/session", { body: {}, cookie: true });
    } catch (error) {
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
        state.session = null;
        signOut();
        notify(`Your session ended: ${error.message}`, "info");
        return;
      }
      const at = state.whoami && state.whoami.expires_at && Date.parse(state.whoami.expires_at);
      if (at && Date.now() >= at - 5000) {
        signOut();
        notify("Your sign-in expired and couldn't be renewed. Sign in again.", "info");
        return;
      }
      const wait = at ? Math.min(30000, Math.max(1000, at - 5000 - Date.now())) : 30000;
      window.clearTimeout(state.expiry);
      state.expiry = window.setTimeout(renew, wait);
      return;
    }
    state.token = answer.token;
    state.session = answer.session;
    if (state.whoami) state.whoami.expires_at = answer.expires_at;
    store($("remember").checked ? answer.token : "");
    showWho();
    watchExpiry();
  }

  // --- Signing in, sites and tabs -----------------------------------------------------------

  function showSignedOut() {
    $("signin").classList.remove("signed-in");
    $("main").hidden = true;
    $("signout").hidden = true;
    $("who").hidden = true;
    $("connect").hidden = false;
    $("idp").hidden = !state.signIn;
    $("token").disabled = false;
  }

  /** Sign out when the key or token stops working, rather than on the next click; with a
   * session, renew instead. */
  function watchExpiry() {
    window.clearTimeout(state.expiry);
    state.expiry = null;
    if (state.session) {
      const due = Math.max(1000, Date.parse(state.session.renew_at) - Date.now());
      if (due <= 2 ** 31 - 1) state.expiry = window.setTimeout(renew, due);
      return;
    }
    const at = state.whoami && state.whoami.expires_at && Date.parse(state.whoami.expires_at);
    if (!at) return;
    const left = Math.max(0, at - Date.now());
    if (left > 2 ** 31 - 1) return; // over 24 days: setTimeout can't wait that long
    state.expiry = window.setTimeout(() => {
      signOut();
      notify("Your sign-in expired. Sign in again.", "info");
    }, left);
  }

  async function connect(token) {
    state.token = token;
    state.actor = $("actor").value.trim();
    const current = generation("connect");
    notify("Connecting…");
    let listed;
    try {
      listed = await api("GET", "v1/sites");
      state.whoami = await api("GET", "v1/whoami").catch((error) => {
        if (error instanceof ApiError && error.status === 404) return null; // an older API
        throw error;
      });
    } catch (error) {
      if (!current()) return;
      state.token = "";
      notify(
        error instanceof ApiError ? `Couldn't sign in: ${error.message}` : String(error),
        "error",
      );
      showSignedOut();
      return;
    }
    if (!current()) return;
    store($("remember").checked ? token : "");
    state.sites = listed.sites;
    showWho();
    watchExpiry();
    $("idp").hidden = true;
    $("token").value = "";
    $("token").disabled = true;
    $("signin").classList.add("signed-in");
    $("connect").hidden = true;
    $("signout").hidden = false;
    if (!state.sites.length) {
      notify("Connected, but this key reaches no sites yet.", "info");
      $("main").hidden = true;
      return;
    }
    notify("");
    const select = $("site");
    fill(
      select,
      state.sites.map((s) => h("option", { value: s.name }, s.name)),
    );
    $("main").hidden = false;
    const wanted = fromHash();
    const site = state.sites.some((s) => s.name === wanted.site) ? wanted.site : state.sites[0].name;
    select.value = site;
    state.finding = wanted.finding;
    selectSite(site, TABS.includes(wanted.tab) ? wanted.tab : "approvals");
  }

  function signOut() {
    if (state.session) {
      // Ends it on the server and at the provider; the page is signed out either way.
      api("DELETE", "triage/session", { cookie: true }).catch(() => {});
    }
    state.session = null;
    state.token = "";
    state.whoami = null;
    window.clearTimeout(state.expiry);
    state.site = null;
    state.evidence = null;
    store("");
    for (const view of generations.keys()) generation(view);
    showSignedOut();
    notify("Signed out.");
  }

  function fromHash() {
    const [site, tab, finding] = decodeURIComponent(window.location.hash.replace(/^#\/?/, ""))
      .split("/")
      .map((part) => part || null);
    return { site, tab, finding };
  }

  function toHash() {
    const parts = [state.site, state.tab];
    if (state.tab === "findings" && state.finding) parts.push(state.finding);
    const hash = `#/${parts.map(encodeURIComponent).join("/")}`;
    if (window.location.hash !== hash) window.history.replaceState(null, "", hash);
  }

  function selectSite(name, tab) {
    state.site = name;
    state.script = null;
    if (tab !== "findings") state.finding = null;
    state.evidence = null;
    fill($("evidence"));
    $("evidence-json").disabled = true;
    $("evidence-md").disabled = true;
    loadCounts();
    showTab(tab || state.tab);
  }

  function showTab(tab) {
    state.tab = tab;
    for (const name of TABS) {
      $(`tab-${name}`).hidden = name !== tab;
      const button = document.querySelector(`[data-tab="${name}"]`);
      button.setAttribute("aria-selected", String(name === tab));
    }
    toHash();
    if (tab === "approvals") loadApprovals();
    else if (tab === "findings") loadFindings();
    else if (tab === "inventory") loadInventory();
  }

  /** The two counts on the tabs. Loaded on their own, so a slow count never holds up the
   * view the reviewer is working in. */
  async function loadCounts() {
    const current = generation("counts");
    const site = state.site;
    try {
      const [scripts, open] = await Promise.all([
        api("GET", `v1/sites/${encodeURIComponent(site)}/scripts`),
        api("GET", `v1/sites/${encodeURIComponent(site)}/findings`, {
          query: { status: "open", limit: 500 },
        }),
      ]);
      if (!current()) return;
      const pending = scripts.scripts.filter((s) => s.status === "pending").length;
      $("count-approvals").textContent = pending ? String(pending) : "";
      $("count-findings").textContent = open.findings.length
        ? open.findings.length === 500
          ? "500+"
          : String(open.findings.length)
        : "";
    } catch {
      // The views show errors themselves; counts are a convenience.
    }
  }

  function refresh() {
    loadCounts();
    showTab(state.tab);
  }

  // --- Approvals ----------------------------------------------------------------------------

  async function loadApprovals() {
    const list = $("approvals-list");
    const current = generation("approvals");
    loading(list);
    let scripts;
    try {
      scripts = (await api("GET", `v1/sites/${encodeURIComponent(state.site)}/scripts`)).scripts;
    } catch (error) {
      if (current()) failed(error, list);
      return;
    }
    if (!current()) return;
    const pending = scripts.filter((s) => s.status === "pending");
    if (!pending.length) {
      fill(list, h("p", { class: "empty" }, "Nothing waits for a decision on this site."));
      fill($("approvals-detail"));
      return;
    }
    fill(
      list,
      pending.map((s) =>
        h(
          "button",
          {
            type: "button",
            class: `row${s.id === state.script ? " selected" : ""}`,
            "data-script": s.id,
            onclick: () => selectScript(s.id, pending),
          },
          h("span", { class: "locator" }, s.locator),
          h(
            "span",
            { class: "meta" },
            `${s.kind} · ${s.version_count} version${s.version_count === 1 ? "" : "s"} · `,
            `first seen ${when(s.first_seen_at)}`,
          ),
        ),
      ),
    );
    const keep = pending.find((s) => s.id === state.script);
    selectScript(keep ? keep.id : pending[0].id, pending);
  }

  function selectScript(id, pending) {
    state.script = id;
    for (const row of $("approvals-list").querySelectorAll(".row"))
      row.classList.toggle("selected", row.dataset.script === id);
    showScript(pending.find((s) => s.id === id));
  }

  function showScript(script) {
    const detail = $("approvals-detail");
    const site = state.site;
    const inspection = h("div", { class: "inspection" });
    const related = h("div", { class: "related" });
    const justification = h("textarea", {
      rows: 3,
      maxLength: 2000,
      placeholder: "Why the page needs this script (PCI DSS 6.4.3)",
      "aria-label": "Justification",
    });
    const scope = h(
      "select",
      { "aria-label": "Approval scope" },
      h("option", { value: "pinned" }, "Pinned: the bodies served now"),
      h("option", { value: "any_version" }, "Any version: the vendor ships updates"),
    );
    const reason = h("textarea", {
      rows: 2,
      maxLength: 2000,
      placeholder: "Why it must not run",
      "aria-label": "Reason for rejecting",
    });
    const result = h("p", { class: "result", role: "status" });
    const decide = async (button, action, body) => {
      button.disabled = true;
      try {
        const decided = await api(
          "POST",
          `v1/sites/${encodeURIComponent(site)}/scripts/${script.id}/${action}`,
          { body: withActor(body) },
        );
        notify(
          `${decided.status === "approved" ? "Approved" : "Rejected"} ${decided.locator}` +
            (decided.decided_by ? ` as ${decided.decided_by}` : "") +
            ". Recorded in the audit trail.",
          "ok",
        );
        state.script = null;
        loadCounts();
        if (state.site === site) loadApprovals();
      } catch (error) {
        button.disabled = false;
        failed(error, result);
      }
    };
    const approve = h("button", {
      type: "button",
      class: "primary",
      textContent: "Approve",
      onclick: () => {
        const text = justification.value.trim();
        if (!text) return fill(result, h("span", { class: "error" }, "A justification is required."));
        decide(approve, "approve", { justification: text, scope: scope.value });
      },
    });
    const reject = h("button", {
      type: "button",
      class: "danger",
      textContent: "Reject",
      onclick: () => {
        const text = reason.value.trim();
        if (!text) return fill(result, h("span", { class: "error" }, "A reason is required."));
        decide(reject, "reject", { reason: text });
      },
    });
    const version = script.current_version;
    fill(
      detail,
      h("h2", { class: "locator" }, script.locator),
      h(
        "dl",
        {},
        field("Kind", script.kind),
        field("Status", badge(script.status), script.status_reason ? ` ${script.status_reason}` : ""),
        field("First seen", when(script.first_seen_at)),
        field("Last seen", when(script.last_seen_at)),
        version && field("SHA-384", h("code", {}, version.sha384)),
        version && field("SRI", h("code", {}, version.sri)),
        version && field("Size", `${version.size_bytes.toLocaleString()} bytes`),
      ),
      related,
      inspection,
      may("admin")
        ? h(
            "div",
            { class: "decision" },
            h("h3", {}, "Approve"),
            justification,
            scope,
            approve,
            h("h3", {}, "Reject"),
            reason,
            reject,
            result,
          )
        : notAllowed("Approving or rejecting a script", "admin"),
    );
    loadInspection(script, inspection);
    loadRelated(script, related);
  }

  function field(name, ...value) {
    return [h("dt", {}, name), h("dd", {}, ...value)];
  }

  async function loadInspection(script, where) {
    const site = state.site;
    const current = generation("inspection");
    fill(where, h("p", { class: "muted" }, "Checking the body with the skimmer heuristics…"));
    try {
      const found = await api(
        "GET",
        `v1/sites/${encodeURIComponent(site)}/scripts/${script.id}/inspect`,
      );
      if (!current()) return;
      fill(
        where,
        h("h3", {}, "What the body does"),
        found.verdicts.length
          ? verdicts(found.verdicts)
          : h("p", { class: "muted" }, "No skimmer verdicts."),
        found.signals.length ? signals(found.signals) : null,
        found.hidden_hosts.length
          ? h("p", {}, "Hosts hidden in the code: ", found.hidden_hosts.join(", "))
          : null,
      );
    } catch (error) {
      if (current()) failed(error, where);
    }
  }

  async function loadRelated(script, where) {
    const site = state.site;
    const current = generation("related");
    try {
      const listed = await api("GET", `v1/sites/${encodeURIComponent(site)}/findings`, {
        query: { script_id: script.id, limit: 20 },
      });
      if (!current()) return;
      const active = listed.findings.filter((f) => f.status !== "resolved");
      if (!active.length) return;
      fill(
        where,
        h("h3", {}, "Unresolved findings for this script"),
        h(
          "ul",
          {},
          active.map((f) =>
            h(
              "li",
              {},
              badge(f.severity),
              " ",
              h(
                "button",
                {
                  type: "button",
                  class: "link",
                  onclick: () => {
                    state.finding = f.id;
                    showTab("findings");
                  },
                },
                f.title,
              ),
            ),
          ),
        ),
      );
    } catch {
      // Context only: the decision form works without it.
    }
  }

  function verdicts(list) {
    return h(
      "ul",
      { class: "verdicts" },
      list.map((v) => h("li", {}, badge(v.severity), " ", h("strong", {}, v.rule), ": ", v.reason)),
    );
  }

  function signals(list) {
    return h(
      "details",
      {},
      h("summary", {}, `${list.length} signal${list.length === 1 ? "" : "s"}`),
      h(
        "ul",
        { class: "signals" },
        list.map((s) =>
          h(
            "li",
            {},
            h("strong", {}, s.rule),
            ` (${s.category}, ×${s.count})`,
            s.host ? ` → ${s.host}` : "",
            h("pre", {}, s.evidence),
          ),
        ),
      ),
    );
  }

  // --- Findings -----------------------------------------------------------------------------

  async function loadFindings() {
    const list = $("findings-list");
    const current = generation("findings");
    const site = encodeURIComponent(state.site);
    const wanted = $("finding-status").value;
    const severity = $("finding-severity").value;
    loading(list);
    let found;
    try {
      const statuses = wanted === "active" ? ["open", "acknowledged"] : [wanted];
      const pages = await Promise.all(
        statuses.map((status) =>
          api("GET", `v1/sites/${site}/findings`, {
            query: { status, min_severity: severity, limit: 500 },
          }),
        ),
      );
      found = pages.flatMap((p) => p.findings);
    } catch (error) {
      if (current()) failed(error, list);
      return;
    }
    if (!current()) return;
    // Worst first, then newest: the order a person should work them in.
    found.sort(
      (a, b) =>
        SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity) ||
        b.created_at.localeCompare(a.created_at),
    );
    if (!found.length) {
      fill(list, h("p", { class: "empty" }, "No findings match."));
    } else {
      fill(
        list,
        found.map((f) =>
          h(
            "button",
            {
              type: "button",
              class: `row${f.id === state.finding ? " selected" : ""}`,
              "data-finding": f.id,
              onclick: () => selectFinding(f.id),
            },
            h("span", {}, badge(f.severity), " ", f.title),
            h("span", { class: "meta" }, `${f.kind} · ${f.status} · ${when(f.created_at)}`),
          ),
        ),
      );
    }
    // A finding named in the address is shown even when the filters hide it.
    if (state.finding) selectFinding(state.finding);
    else if (found.length) selectFinding(found[0].id);
    else fill($("findings-detail"));
  }

  function selectFinding(id) {
    state.finding = id;
    toHash();
    for (const row of $("findings-list").querySelectorAll(".row"))
      row.classList.toggle("selected", row.dataset.finding === id);
    loadFinding(id);
  }

  async function loadFinding(id) {
    const where = $("findings-detail");
    const current = generation("finding");
    loading(where);
    let finding;
    try {
      finding = await api("GET", `v1/findings/${encodeURIComponent(id)}`);
    } catch (error) {
      if (current()) failed(error, where);
      return;
    }
    if (!current()) return;
    showFinding(finding, where);
  }

  function showFinding(f, where) {
    const d = f.detail || {};
    const note = h("textarea", {
      rows: 2,
      maxLength: 2000,
      placeholder: "What was done or decided (required to resolve)",
      "aria-label": "Note",
    });
    const result = h("p", { class: "result", role: "status" });
    const explanation = h("div", { class: "explanation" });
    const act = async (button, action) => {
      const text = note.value.trim();
      if (action === "resolve" && !text)
        return fill(result, h("span", { class: "error" }, "Say what was done to resolve it."));
      button.disabled = true;
      try {
        const changed = await api("POST", `v1/findings/${f.id}/${action}`, {
          body: withActor(text ? { note: text } : {}),
        });
        notify(`Finding ${changed.status}. Recorded in the audit trail.`, "ok");
        loadCounts();
        loadFindings();
      } catch (error) {
        button.disabled = false;
        failed(error, result);
      }
    };
    const actions = [];
    const operate = may("operator");
    if (operate && f.status === "open")
      actions.push(button("Acknowledge", "", (b) => act(b, "acknowledge")));
    if (operate && f.status !== "resolved")
      actions.push(button("Resolve", "primary", (b) => act(b, "resolve")));
    else if (operate) actions.push(button("Reopen", "", (b) => act(b, "reopen")));
    actions.push(button("Explain", "quiet", (b) => explain(f, b, explanation)));
    fill(
      where,
      h("h2", {}, badge(f.severity), " ", f.title),
      h(
        "dl",
        {},
        field("Kind", f.kind),
        field("Status", badge(f.status)),
        f.locator && field("Script", h("span", { class: "locator" }, f.locator)),
        field("Raised", when(f.created_at)),
        f.status_changed_by &&
          field("Last change", `${f.status_changed_by}, ${when(f.status_changed_at)}`),
        f.status_note && field("Note", f.status_note),
        Array.isArray(d.pages) && d.pages.length && field("Pages", d.pages.join(", ")),
        d.url && field("URL", h("span", { class: "locator" }, d.url)),
      ),
      Array.isArray(d.reasons) && d.reasons.length
        ? [h("h3", {}, "Why this severity"), h("ul", {}, d.reasons.map((r) => h("li", {}, r)))]
        : null,
      Array.isArray(d.verdicts) && d.verdicts.length
        ? [h("h3", {}, "Skimmer verdicts"), verdicts(d.verdicts)]
        : null,
      change(d),
      h(
        "div",
        { class: "decision" },
        operate ? note : notAllowed("Changing a finding's status", "operator"),
        h("div", { class: "actions" }, actions),
        result,
      ),
      explanation,
    );
  }

  function button(text, kind, onclick) {
    const b = h("button", { type: "button", class: kind, textContent: text });
    b.addEventListener("click", () => onclick(b));
    return b;
  }

  /** The change a finding records: new hosts and URLs, what the new code does, sizes, and
   * the token diff. Every piece is text in a <pre>, never markup. */
  function change(d) {
    if (!Array.isArray(d.hunks)) return null;
    const parts = [h("h3", {}, "The change")];
    const facts = [];
    if (d.size) facts.push(`size ${d.size.old} → ${d.size.new} bytes`);
    if (d.entropy) facts.push(`entropy ${d.entropy.old.toFixed(2)} → ${d.entropy.new.toFixed(2)}`);
    if (d.tokens) facts.push(`similarity ${(d.tokens.similarity * 100).toFixed(1)}%`);
    if (facts.length) parts.push(h("p", { class: "muted" }, facts.join(" · ")));
    if (d.hosts_added && d.hosts_added.length)
      parts.push(h("p", {}, h("strong", {}, "New hosts: "), d.hosts_added.join(", ")));
    if (d.urls_added && d.urls_added.length)
      parts.push(h("p", {}, h("strong", {}, "New URLs: "), d.urls_added.join(", ")));
    if (d.signals_added && d.signals_added.length) {
      parts.push(h("p", {}, h("strong", {}, "What the new body does that the old didn't:")));
      parts.push(signals(d.signals_added));
    }
    const shown = d.hunks.length;
    const total = d.hunk_count ?? shown;
    parts.push(
      h(
        "p",
        { class: "muted" },
        `${total} hunk${total === 1 ? "" : "s"}${total > shown ? `, first ${shown} shown` : ""}` +
          (d.coarse ? " (compared statement by statement)" : ""),
      ),
    );
    parts.push(
      h(
        "div",
        { class: "diff" },
        d.hunks.map((hunk) =>
          h(
            "div",
            { class: "hunk" },
            h("div", { class: "where" }, `line ${hunk.old_line} → ${hunk.new_line}`),
            hunk.before ? h("pre", { class: "context" }, hunk.before) : null,
            hunk.removed ? h("pre", { class: "removed" }, hunk.removed) : null,
            hunk.added ? h("pre", { class: "added" }, hunk.added) : null,
            hunk.after ? h("pre", { class: "context" }, hunk.after) : null,
            hunk.truncated ? h("div", { class: "muted" }, "(truncated)") : null,
          ),
        ),
      ),
    );
    return parts;
  }

  async function explain(f, buttonEl, where) {
    buttonEl.disabled = true;
    const current = generation("explain");
    fill(where, h("p", { class: "muted" }, "Explaining…"));
    try {
      const e = await api("POST", `v1/findings/${f.id}/explain`);
      if (!current()) return;
      fill(
        where,
        h("h3", {}, "In plain language"),
        h("p", {}, e.summary),
        e.details.length ? h("ul", {}, e.details.map((x) => h("li", {}, x))) : null,
        h("p", {}, h("strong", {}, "Recommendation: "), e.recommendation),
        h(
          "p",
          { class: "muted" },
          `From ${e.explainer}${e.model ? ` (${e.model})` : ""}` +
            (e.fallback ? `; the configured explainer failed: ${e.fallback}` : ""),
        ),
      );
    } catch (error) {
      if (current()) failed(error, where);
    } finally {
      buttonEl.disabled = false;
    }
  }

  // --- Inventory ----------------------------------------------------------------------------

  async function loadInventory() {
    const where = $("inventory");
    const current = generation("inventory");
    loading(where);
    let scripts;
    try {
      scripts = (await api("GET", `v1/sites/${encodeURIComponent(state.site)}/scripts`)).scripts;
    } catch (error) {
      if (current()) failed(error, where);
      return;
    }
    if (!current()) return;
    if (!scripts.length) {
      fill(where, h("p", { class: "empty" }, "No scripts yet: run a scan first."));
      return;
    }
    const counts = {};
    for (const s of scripts) counts[s.status] = (counts[s.status] || 0) + 1;
    fill(
      where,
      h(
        "p",
        { class: "muted" },
        `${scripts.length} script${scripts.length === 1 ? "" : "s"}: ` +
          ["pending", "approved", "rejected"]
            .filter((status) => counts[status])
            .map((status) => `${counts[status]} ${status}`)
            .join(", "),
      ),
      h(
        "table",
        {},
        h(
          "thead",
          {},
          h(
            "tr",
            {},
            ["Script", "Status", "Justification or reason", "Decided by", "Versions", "SRI", "Last seen"].map(
              (c) => h("th", {}, c),
            ),
          ),
        ),
        h(
          "tbody",
          {},
          scripts.map((s) =>
            h(
              "tr",
              {},
              h("td", { class: "locator" }, s.locator, h("div", { class: "muted" }, s.kind)),
              h("td", {}, badge(s.status), s.status_reason ? h("div", { class: "muted" }, s.status_reason) : null),
              h("td", {}, s.justification || "—"),
              h("td", {}, s.decided_by || (s.policy_id ? "policy" : "—")),
              h("td", {}, String(s.version_count)),
              h("td", {}, s.current_version ? h("code", {}, short(s.current_version.sri, 24)) : "—"),
              h("td", {}, when(s.last_seen_at)),
            ),
          ),
        ),
      ),
    );
  }

  // --- Evidence -----------------------------------------------------------------------------

  async function loadEvidence() {
    const where = $("evidence");
    const current = generation("evidence");
    const site = state.site;
    const days = $("evidence-days").value || "90";
    $("evidence-json").disabled = true;
    $("evidence-md").disabled = true;
    fill(where, h("p", { class: "muted" }, "Building the report…"));
    let json;
    try {
      // The JSON exactly as served, so a downloaded copy still verifies byte for byte.
      json = await api("GET", `v1/sites/${encodeURIComponent(site)}/evidence`, {
        query: { days },
        text: true,
      });
    } catch (error) {
      if (current()) failed(error, where);
      return;
    }
    if (!current()) return;
    const doc = JSON.parse(json);
    state.evidence = { site, days, json, stamp: doc.period.until.slice(0, 10) };
    $("evidence-json").disabled = false;
    $("evidence-md").disabled = false;
    const chain = doc.audit && doc.audit.chain;
    fill(
      where,
      h(
        "p",
        {},
        `${when(doc.period.since)} to ${when(doc.period.until)}: `,
        badge(`${doc.result.pass} pass`, "pass"),
        " ",
        badge(`${doc.result.warn} warn`, "warn"),
        " ",
        badge(`${doc.result.fail} fail`, "fail"),
      ),
      h(
        "dl",
        {},
        field("Digest", h("code", {}, `${doc.digest.algorithm}:${doc.digest.value}`)),
        field(
          "Signature",
          doc.signature ? `Ed25519, key ${doc.signature.key_id}` : "not signed",
        ),
        chain &&
          field(
            "Audit trail",
            chain.ok ? `intact, ${chain.events} events` : "BROKEN: verify it with the CLI",
          ),
      ),
      h(
        "ul",
        { class: "checks" },
        doc.checks.map((c) =>
          h(
            "li",
            { class: c.status },
            badge(c.status),
            " ",
            h("strong", {}, `${c.requirement === "general" ? "" : `${c.requirement} `}${c.title}`),
            h("div", {}, c.detail),
            c.items.length ? h("ul", {}, c.items.map((i) => h("li", {}, i))) : null,
          ),
        ),
      ),
    );
  }

  function download(name, type, body) {
    const url = URL.createObjectURL(new Blob([body], { type }));
    const link = h("a", { href: url, download: name });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function downloadMarkdown() {
    const e = state.evidence;
    if (!e) return;
    try {
      const body = await api("GET", `v1/sites/${encodeURIComponent(e.site)}/evidence`, {
        query: { days: e.days, format: "markdown" },
        text: true,
      });
      download(`evidence-${e.site}-${e.stamp}.md`, "text/markdown", body);
    } catch (error) {
      failed(error);
    }
  }

  // --- Wiring -------------------------------------------------------------------------------

  document.addEventListener("DOMContentLoaded", () => {
    $("signin").addEventListener("submit", (event) => {
      event.preventDefault();
      state.session = null; // a pasted key or token isn't kept by the server
      connect($("token").value.trim());
    });
    $("signout").addEventListener("click", signOut);
    $("site").addEventListener("change", (event) => selectSite(event.target.value, state.tab));
    for (const tab of document.querySelectorAll("[data-tab]"))
      tab.addEventListener("click", () => showTab(tab.dataset.tab));
    $("refresh").addEventListener("click", refresh);
    $("finding-status").addEventListener("change", () => {
      state.finding = null;
      loadFindings();
    });
    $("finding-severity").addEventListener("change", () => {
      state.finding = null;
      loadFindings();
    });
    $("evidence-load").addEventListener("click", loadEvidence);
    $("evidence-json").addEventListener("click", () => {
      const e = state.evidence;
      if (e) download(`evidence-${e.site}-${e.stamp}.json`, "application/json", e.json);
    });
    $("evidence-md").addEventListener("click", downloadMarkdown);
    $("idp").addEventListener("click", startSignIn);
    start();
  });

  async function start() {
    await loadSignIn();
    const params = new URLSearchParams(window.location.search);
    if (params.has("code") || params.has("error")) return finishSignIn(params);
    // A kept sign-in (a new tab, a reload): no trip to the provider.
    const resumed = await resume();
    if (resumed) {
      state.session = resumed.session;
      $("remember").checked = Boolean(readStored());
      return connect(resumed.token);
    }
    const stored = readStored();
    if (stored) {
      $("remember").checked = true;
      return connect(stored);
    }
    // With SENTINEL_AUTH_MODE=off no key is needed: try once without one.
    try {
      await api("GET", "v1/sites");
    } catch {
      const provider = state.signIn ? `, or sign in with ${state.signIn.provider}` : "";
      notify(`Paste an API key (or your provider's token) to start${provider}.`);
      return;
    }
    connect("");
  }
})();
