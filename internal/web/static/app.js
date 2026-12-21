// Blade Control web UI. Plain JavaScript, no dependencies, no inline handlers
// (the portal's Content-Security-Policy forbids them). All dynamic text is
// inserted with textContent, never innerHTML.
"use strict";

const app = document.getElementById("app");
let csrf = "";
let me = null;
let timer = null;

// ---- tiny DOM helper -------------------------------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v;
    else if (k === "style") el.style.cssText = v; // CSSOM assignment is allowed by the CSP; the style attribute is not
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
// fill replaces an element's children, skipping null/false placeholders (the
// native replaceChildren would render them as the text "null"/"false").
function fill(el, ...nodes) { el.replaceChildren(...nodes.flat().filter(n => n != null && n !== false)); }
function mount(...nodes) { fill(app, ...nodes); }

// ---- API -------------------------------------------------------------------
async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: "same-origin" };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  if (method !== "GET") opt.headers["X-CSRF-Token"] = csrf;
  let res;
  try { res = await fetch(path, opt); }
  catch (e) { throw new Error("Cannot reach the portal. Check your network connection."); }
  let data = null;
  try { data = await res.json(); } catch (_) { /* empty body */ }
  if (res.status === 401 && me) { me = null; route(); }
  if (!res.ok) {
    const err = new Error((data && data.error && data.error.message) || ("Request failed (" + res.status + ")"));
    err.status = res.status; err.code = data && data.error && data.error.code;
    throw err;
  }
  return data;
}

// ---- formatting ------------------------------------------------------------
function bytes(n) {
  if (n == null) return "–";
  const u = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]; let i = 0, v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return v.toFixed(i === 0 ? 0 : 1) + " " + u[i];
}
function dur(sec) {
  sec = Math.max(0, Math.floor(sec));
  const d = Math.floor(sec / 86400), hh = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  if (d) return d + "d " + hh + "h";
  if (hh) return hh + "h " + m + "m";
  if (m) return m + "m";
  return sec + "s";
}
function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  return s < 5 ? "just now" : dur(s) + " ago";
}
function when(iso) { return iso ? new Date(iso).toLocaleString() : "–"; }
function pct(used, total) { return total ? Math.min(100, Math.round(used / total * 100)) : 0; }

function meter(p) {
  const cls = p >= 90 ? "meter crit" : p >= 75 ? "meter hi" : "meter";
  return h("div", { class: cls, role: "progressbar", "aria-valuenow": p, "aria-valuemin": 0, "aria-valuemax": 100 },
    h("span", { style: "width:" + p + "%" }));
}
function badge(kind, text) { return h("span", { class: "badge " + kind }, text || kind); }
function connBadge(d) {
  return badge(d.connection, d.connection === "connected" ? "Connected" : d.connection === "revoked" ? "Revoked" : "Offline");
}

// ---- auth screens ----------------------------------------------------------
function authCard(title, intro, form) {
  return h("div", { class: "center" }, h("div", { class: "card" },
    h("div", { class: "brand" }, h("img", { src: "favicon.svg", alt: "" }),
      h("div", {}, "Blade Control", h("small", {}, "by Fading Blade"))),
    h("h2", {}, title), intro && h("p", { class: "hint" }, intro), form));
}

function field(id, label, type, extra) {
  return [h("label", { for: id }, label), h("input", Object.assign({ id, name: id, type: type || "text", required: true }, extra || {}))];
}

function setupScreen() {
  const err = h("p", { class: "error", role: "alert" });
  const form = h("form", { class: "form", onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    const v = (id) => form.querySelector("#" + id).value;
    if (v("pw") !== v("pw2")) { err.textContent = "The passwords do not match."; return; }
    try {
      const r = await api("POST", "/api/v1/setup", { setup_token: v("tok"), username: v("user"), password: v("pw") });
      csrf = r.csrf_token; me = r.user; location.hash = "#/overview"; route();
    } catch (ex) { err.textContent = ex.message; }
  } },
    field("tok", "Setup token", "password", { autocomplete: "off" }),
    h("p", { class: "hint" }, "Printed in the portal's log on first start, and stored in the data directory as ", h("code", {}, "setup-token"), "."),
    field("user", "Owner username", "text", { autocomplete: "username" }),
    field("pw", "Password (12+ characters)", "password", { autocomplete: "new-password", minlength: 12 }),
    field("pw2", "Repeat password", "password", { autocomplete: "new-password" }),
    err, h("button", { class: "primary", type: "submit" }, "Create owner account"));
  mount(authCard("Set up your portal", "Create the first owner account. Nothing is sent to Fading Blade or any external service.", form));
}

function loginScreen() {
  const err = h("p", { class: "error", role: "alert" });
  const form = h("form", { class: "form", onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try {
      const r = await api("POST", "/api/v1/login", { username: form.querySelector("#user").value, password: form.querySelector("#pw").value });
      csrf = r.csrf_token; me = r.user; route();
    } catch (ex) { err.textContent = ex.message; }
  } },
    field("user", "Username", "text", { autocomplete: "username" }),
    field("pw", "Password", "password", { autocomplete: "current-password" }),
    err, h("button", { class: "primary", type: "submit" }, "Sign in"));
  mount(authCard("Sign in", null, form));
}

// ---- shell -----------------------------------------------------------------
function shell(active, ...content) {
  const link = (href, text, key) => h("a", { class: "item", href, "aria-current": active === key ? "page" : false }, text);
  return h("div", { class: "shell" },
    h("nav", { class: "side", "aria-label": "Main" },
      h("div", { class: "brand" }, h("img", { src: "favicon.svg", alt: "" }), h("div", {}, "Blade Control", h("small", {}, "by Fading Blade"))),
      link("#/overview", "Overview", "overview"), link("#/devices", "Devices", "devices"), link("#/audit", "Audit log", "audit"),
      h("div", { class: "spacer" }),
      h("div", { class: "user" }, me.username, " (", me.role, ")"),
      h("button", { onclick: async () => { try { await api("POST", "/api/v1/logout", {}); } catch (_) {} me = null; csrf = ""; route(); } }, "Sign out")),
    h("main", {}, ...content));
}

// ---- overview --------------------------------------------------------------
async function overviewPage() {
  const body = h("div", {});
  mount(shell("overview", h("div", { class: "bar" }, h("h1", {}, "Overview"),
    h("button", { class: "primary", onclick: addDeviceDialog }, "Add device")), body));
  async function load() {
    const r = await api("GET", "/api/v1/devices");
    const ds = r.devices;
    const c = (f) => ds.filter(f).length;
    fill(body, 
      h("div", { class: "grid" },
        stat("Devices", ds.length), stat("Connected", c(d => d.connection === "connected")),
        stat("Offline", c(d => d.connection === "offline")), stat("Revoked", c(d => d.connection === "revoked"))),
      ds.length === 0
        ? h("div", { class: "card empty" }, h("h2", {}, "No devices yet"),
            h("p", {}, "Add a device to generate a one-time enrollment token and install command."),
            h("button", { class: "primary", onclick: addDeviceDialog }, "Add device"))
        : h("div", { class: "card" }, h("h2", {}, "Devices"), deviceTable(ds)));
  }
  await load(); poll(load);
}
function stat(label, v) { return h("div", { class: "card stat" }, h("div", { class: "v" }, v), h("div", { class: "l" }, label)); }

function deviceTable(ds) {
  return h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Name", "Status", "Platform", "Last seen", "CPU", "Memory"].map(t => h("th", {}, t)))),
    h("tbody", {}, ds.map(d => {
      const m = d.metrics, stale = d.metrics_stale;
      const go = () => { location.hash = "#/devices/" + d.id; };
      return h("tr", { class: "click", tabindex: 0, onclick: go, onkeydown: (e) => { if (e.key === "Enter") go(); } },
        h("td", {}, h("strong", {}, d.name), h("div", { class: "hint" }, d.hostname || "")),
        h("td", {}, connBadge(d)),
        h("td", {}, [d.platform || d.os || "–", d.arch].filter(Boolean).join(" · ")),
        h("td", {}, ago(d.last_seen)),
        h("td", {}, m && m.cpu_percent != null ? h("span", { class: stale ? "badge stale" : "" }, m.cpu_percent.toFixed(0) + "%" + (stale ? " (stale)" : "")) : "–"),
        h("td", {}, m && m.memory_total_bytes ? h("span", { class: stale ? "badge stale" : "" }, pct(m.memory_used_bytes, m.memory_total_bytes) + "%" + (stale ? " (stale)" : "")) : "–"));
    }))));
}

async function devicesPage() {
  const body = h("div", {});
  mount(shell("devices", h("div", { class: "bar" }, h("h1", {}, "Devices"),
    h("button", { class: "primary", onclick: addDeviceDialog }, "Add device")), body));
  async function load() {
    const r = await api("GET", "/api/v1/devices");
    fill(body, r.devices.length ? h("div", { class: "card" }, deviceTable(r.devices))
      : h("div", { class: "card empty" }, "No devices have been enrolled."));
  }
  await load(); poll(load);
}

// ---- device detail ---------------------------------------------------------
function sparkline(points, key, max) {
  const w = 300, hgt = 64, vals = points.map(p => p[key]).filter(v => v != null);
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${hgt}`); svg.setAttribute("class", "spark"); svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("role", "img");
  const base = document.createElementNS(svgNS, "path"); base.setAttribute("class", "bg"); base.setAttribute("d", `M0 ${hgt - .5}H${w}`); svg.append(base);
  if (vals.length < 2) return h("div", { class: "hint" }, "Not enough samples yet.");
  const t0 = new Date(points[0].at).getTime(), t1 = new Date(points[points.length - 1].at).getTime() || t0 + 1;
  let d = "";
  points.forEach((p, i) => {
    if (p[key] == null) return;
    const x = (new Date(p.at).getTime() - t0) / Math.max(1, t1 - t0) * w;
    const y = hgt - 2 - Math.min(1, p[key] / max) * (hgt - 4);
    d += (d ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
  });
  const path = document.createElementNS(svgNS, "path"); path.setAttribute("d", d); svg.append(path);
  return svg;
}

async function devicePage(id) {
  const body = h("div", {});
  mount(shell("devices", h("p", {}, h("a", { href: "#/devices" }, "← All devices")), body));
  async function load() {
    const [d, mr] = await Promise.all([api("GET", "/api/v1/devices/" + id), api("GET", "/api/v1/devices/" + id + "/metrics?minutes=60")]);
    const m = d.metrics, inv = d.inventory || {}, pts = mr.points.map(p => ({
      at: p.at, cpu: p.cpu_percent, mem: p.memory_total_bytes ? p.memory_used_bytes / p.memory_total_bytes * 100 : null }));
    const staleNote = m && d.metrics_stale
      ? h("p", { class: "stale-note" }, "These readings are stale (" + (d.connection === "connected" ? "no recent heartbeat" : "device is " + d.connection) + "). Last sample " + ago(d.metrics_at) + ".") : null;
    fill(body, 
      h("div", { class: "bar" }, h("div", {}, h("h1", {}, d.name), h("div", {}, connBadge(d), " ", h("span", { class: "hint" }, "last seen " + ago(d.last_seen)))),
        d.state === "enrolled" && h("button", { class: "danger", onclick: () => revokeDialog(d) }, "Revoke device")),
      d.state === "revoked" && h("div", { class: "card" }, h("strong", {}, "This device is revoked."),
        h("p", { class: "hint" }, "It cannot connect. Revoked " + when(d.revoked_at) + ". To manage this machine again, enroll it with a new token.")),
      h("div", { class: "grid" },
        h("div", { class: "card" }, h("h3", {}, "CPU"), m && m.cpu_percent != null ? [h("div", { class: "v" }, m.cpu_percent.toFixed(1) + "%"), meter(Math.round(m.cpu_percent))] : h("p", { class: "hint" }, "Not available"), sparkline(pts, "cpu", 100)),
        h("div", { class: "card" }, h("h3", {}, "Memory"), m && m.memory_total_bytes ? [h("div", { class: "v" }, bytes(m.memory_used_bytes) + " / " + bytes(m.memory_total_bytes)), meter(pct(m.memory_used_bytes, m.memory_total_bytes))] : h("p", { class: "hint" }, "Not available"), sparkline(pts, "mem", 100)),
        h("div", { class: "card" }, h("h3", {}, "Uptime & load"), h("dl", { class: "kv" },
          h("dt", {}, "Uptime"), h("dd", {}, m && m.uptime_seconds ? dur(m.uptime_seconds) : "–"),
          h("dt", {}, "Load 1/5/15"), h("dd", {}, m && m.load_1 != null ? [m.load_1, m.load_5, m.load_15].map(x => x.toFixed(2)).join(" / ") : "not available on this platform")))),
      staleNote,
      m && m.disks && m.disks.length ? h("div", { class: "card" }, h("h2", {}, "Storage"), h("div", { class: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Mount", "Type", "Used", "Total", ""].map(t => h("th", {}, t)))),
        h("tbody", {}, m.disks.map(k => h("tr", {}, h("td", { class: "mono" }, k.mount), h("td", {}, k.filesystem || "–"), h("td", {}, bytes(k.used_bytes)),
          h("td", {}, bytes(k.total_bytes)), h("td", { style: "min-width:140px" }, meter(pct(k.used_bytes, k.total_bytes))))))))) : null,
      h("div", { class: "grid" },
        h("div", { class: "card" }, h("h2", {}, "System"), h("dl", { class: "kv" },
          kv("Hostname", inv.hostname), kv("OS", [inv.platform, inv.platform_version].filter(Boolean).join(" ") || inv.os),
          kv("Kernel", inv.kernel_version), kv("Architecture", inv.arch), kv("CPU", inv.cpu_model && (inv.cpu_model + " ×" + inv.cpu_cores)),
          kv("Memory", inv.memory_total_bytes && bytes(inv.memory_total_bytes)), kv("Booted", inv.boot_time && when(inv.boot_time)))),
        h("div", { class: "card" }, h("h2", {}, "Identity"), h("dl", { class: "kv" },
          kv("Device ID", d.id), kv("Integration", d.integration), kv("Client version", d.client_version), kv("Enrolled", when(d.enrolled_at)),
          kv("Certificate expires", when(d.cert_expires_at)), kv("Certificate fingerprint", d.cert_fingerprint))),
        h("div", { class: "card" }, h("h2", {}, "Capabilities"),
          d.capabilities.length ? h("p", {}, d.capabilities.map(c => h("span", { class: "badge" }, c)).flatMap(x => [x, " "])) : h("p", { class: "hint" }, "None reported yet."),
          h("p", { class: "hint" }, "Remote actions are not available in this version. Only reported capabilities are listed."))),
      inv.interfaces && inv.interfaces.length ? h("div", { class: "card" }, h("h2", {}, "Network interfaces"), h("div", { class: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Name", "MAC", "Addresses", "Rx", "Tx"].map(t => h("th", {}, t)))),
        h("tbody", {}, inv.interfaces.map(n => { const io = ((m && m.network) || []).find(x => x.name === n.name);
          return h("tr", {}, h("td", {}, n.name), h("td", { class: "mono" }, n.mac || "–"), h("td", { class: "mono" }, (n.addresses || []).join(", ") || "–"),
            h("td", {}, io ? bytes(io.rx_bytes) : "–"), h("td", {}, io ? bytes(io.tx_bytes) : "–")); }))))) : null);
  }
  function kv(k, v) { return [h("dt", {}, k), h("dd", {}, v || v === 0 ? v : "–")]; }
  try { await load(); } catch (e) { fill(body, h("div", { class: "card" }, h("p", { class: "error" }, e.message))); return; }
  poll(load);
}

function revokeDialog(d) {
  const err = h("p", { class: "error", role: "alert" });
  const dlg = h("dialog", {}, h("h2", {}, "Revoke " + d.name + "?"),
    h("p", {}, "The device is disconnected immediately and can never authenticate again. This cannot be undone; to manage the machine again it must be re-enrolled with a new token."),
    err, h("div", { class: "bar" }, h("button", { onclick: () => dlg.close() }, "Cancel"),
      h("button", { class: "danger solid", onclick: async (e) => {
        e.target.disabled = true;
        try { await api("POST", "/api/v1/devices/" + d.id + "/revoke", { confirm: true }); dlg.close(); route(); }
        catch (ex) { err.textContent = ex.message; e.target.disabled = false; }
      } }, "Revoke device")));
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg); dlg.showModal();
}

// ---- add device ------------------------------------------------------------
function copyBox(text) {
  const pre = h("pre", {}, text);
  const btn = h("button", { onclick: async () => {
    try { await navigator.clipboard.writeText(text); btn.textContent = "Copied"; }
    catch (_) { const r = document.createRange(); r.selectNodeContents(pre); const s = getSelection(); s.removeAllRanges(); s.addRange(r); btn.textContent = "Selected – press Ctrl+C"; }
    setTimeout(() => { btn.textContent = "Copy"; }, 2000);
  } }, "Copy");
  return h("div", { class: "copy" }, pre, btn);
}

function addDeviceDialog() {
  const out = h("div", {}), err = h("p", { class: "error", role: "alert" });
  const label = h("input", { id: "lbl", maxlength: 100, placeholder: "e.g. Home server" });
  const ttl = h("select", { id: "ttl" }, [["15", "15 minutes"], ["60", "1 hour"], ["240", "4 hours"], ["1440", "24 hours"]].map(([v, t]) => h("option", { value: v, selected: v === "60" }, t)));
  const go = h("button", { class: "primary", onclick: async () => {
    go.disabled = true; err.textContent = "";
    try {
      const r = await api("POST", "/api/v1/enrollment-tokens", { label: label.value, ttl_minutes: Number(ttl.value) });
      const portal = location.origin, fp = r.portal_ca;
      const lin = `blade-client enroll --portal ${portal} --token ${r.token} --fingerprint ${fp}`;
      const win = `.\\blade-client.exe enroll --portal ${portal} --token ${r.token} --fingerprint ${fp}`;
      fill(out, 
        h("hr", {}), h("h3", {}, "1. Run on the device you want to add"),
        h("p", { class: "hint" }, "Linux (use the blade-client binary for your platform):"), copyBox(lin),
        h("p", { class: "hint" }, "Windows (PowerShell):"), copyBox(win),
        h("h3", {}, "2. Then start the client"), copyBox("blade-client run"),
        h("p", { class: "hint" }, "The token is single-use and expires " + when(r.token_info.expires_at) + ". It is shown only now. The fingerprint pins this portal's identity, so the client refuses to talk to anything else."),
        h("p", { class: "hint" }, "Portal fingerprint: ", h("span", { class: "mono" }, fp)));
      go.remove(); label.disabled = ttl.disabled = true;
    } catch (ex) { err.textContent = ex.message; go.disabled = false; }
  } }, "Generate token");
  const dlg = h("dialog", {}, h("h2", {}, "Add device"),
    h("p", { class: "hint" }, "Creates a single-use enrollment token. The portal address in the command is the one you are using in this browser; if devices reach the portal by a different name, edit --portal accordingly (it must be a name or IP listed in the portal certificate)."),
    h("label", { for: "lbl" }, "Label (optional)"), label, h("label", { for: "ttl" }, "Token valid for"), ttl, err, out,
    h("div", { class: "bar" }, h("button", { onclick: () => dlg.close() }, "Close"), go));
  dlg.addEventListener("close", () => { dlg.remove(); route(); });
  document.body.append(dlg); dlg.showModal(); label.focus();
}

// ---- audit -----------------------------------------------------------------
async function auditPage() {
  const body = h("div", {});
  mount(shell("audit", h("div", { class: "bar" }, h("h1", {}, "Audit log")), body));
  async function load() {
    const r = await api("GET", "/api/v1/audit?limit=300");
    fill(body, h("div", { class: "card scroll" }, r.events.length ? h("table", {},
      h("thead", {}, h("tr", {}, ["Time", "Actor", "Action", "Target", "Outcome", "Detail", "Request"].map(t => h("th", {}, t)))),
      h("tbody", {}, r.events.map(e => h("tr", {}, h("td", {}, when(e.time)), h("td", { class: "mono" }, e.actor), h("td", { class: "mono" }, e.action),
        h("td", { class: "mono" }, e.target || "–"), h("td", {}, h("span", { class: "badge " + (e.outcome === "success" ? "active" : "revoked") }, e.outcome)),
        h("td", {}, e.detail || ""), h("td", { class: "mono" }, e.correlation_id || "–"))))) : h("p", { class: "empty" }, "No events yet.")));
  }
  await load(); poll(load);
}

// ---- routing ---------------------------------------------------------------
function poll(fn) {
  clearInterval(timer);
  timer = setInterval(() => { if (!document.hidden && !document.querySelector("dialog[open]")) fn().catch(() => {}); }, 5000);
}

async function route() {
  clearInterval(timer);
  document.querySelectorAll("dialog").forEach(d => d.remove());
  try {
    if (!me) {
      let st;
      try { const s = await fetch("/api/v1/session", { credentials: "same-origin" }); if (s.ok) { const j = await s.json(); me = j.user; csrf = j.csrf_token; } } catch (_) {}
      if (!me) {
        st = await api("GET", "/api/v1/status");
        return st.setup_required ? setupScreen() : loginScreen();
      }
    }
    const parts = (location.hash || "#/overview").slice(2).split("/");
    if (parts[0] === "devices" && parts[1]) return await devicePage(decodeURIComponent(parts[1]));
    if (parts[0] === "devices") return await devicesPage();
    if (parts[0] === "audit") return await auditPage();
    return await overviewPage();
  } catch (e) {
    mount(h("div", { class: "center" }, h("div", { class: "card" }, h("h2", {}, "Something went wrong"), h("p", { class: "error" }, e.message),
      h("button", { onclick: () => route() }, "Retry"))));
  }
}
window.addEventListener("hashchange", route);
route();
