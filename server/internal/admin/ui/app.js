// Tailnet Proxy admin — vanilla JS, no build step.
"use strict";
const $ = (s, r = document) => r.querySelector(s);
const h = (tag, attrs, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (k === "html") e.innerHTML = v;
    else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat(Infinity)) if (k != null && k !== false) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
};
// replaceChildren that skips empty (null/false) parts
const fill = (el, ...kids) => el.replaceChildren(...kids.flat().filter((k) => k != null && k !== false));
async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-TP": "1" }, body: JSON.stringify(body) };
  const r = await fetch("/api/" + path, opt);
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "login") { boot(); throw new Error("Please sign in"); }
  if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
  return j;
}
function toast(t) { const e = h("div", { class: "toast" }, t); document.body.append(e); setTimeout(() => e.remove(), 2600); }
const ago = (t) => { if (!t) return "never"; const s = Math.round(Date.now() / 1000 - t); return s < 60 ? "just now" : s < 3600 ? Math.round(s / 60) + " min ago" : s < 172800 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " days ago"; };
const date = (t) => new Date(t * 1000).toLocaleDateString();
const pill = (t, k) => h("span", { class: "pill " + (k || "") }, t);
async function copy(t) { try { await navigator.clipboard.writeText(t); toast("Copied"); } catch (_) { toast("Select it and copy"); } }

// ---------------------------------------------------------------- shell
const PAGES = [["overview", "Overview"], ["guide", "Setup guide"], ["logins", "Logins"], ["routes", "Routes"], ["tailscale", "Tailscale"], ["tunnels", "Tunnels"], ["settings", "Settings"]];
let STATE = {}, TIMER = 0;
const bytes = (n) => (n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : n < 1073741824 ? (n / 1048576).toFixed(1) + " MB" : (n / 1073741824).toFixed(2) + " GB");
function shell(active) {
  const app = $("#app");
  app.replaceChildren(h("div", { class: "shell" },
    h("aside", {},
      h("div", { class: "brand" }, h("div", { class: "logo" }), h("div", {}, h("b", {}, "Tailnet Proxy"), h("small", {}, "server " + (STATE.version || "")))),
      h("nav", {}, PAGES.map(([id, t]) => h("a", { href: "#" + id, class: id === active ? "on" : "" }, t)),
        h("div", { class: "foot" }, h("button", { class: "btn sm", onclick: async () => { await api("logout", {}); boot(); } }, "Sign out")))),
    h("main", { id: "main" }, h("p", { class: "sub" }, "Loading…"))));
  return $("#main");
}
async function boot() {
  STATE = await api("state");
  if (!STATE.has_admin) return setupScreen();
  if (!STATE.logged_in) return loginScreen();
  route();
}
window.addEventListener("hashchange", () => STATE.logged_in && route());
function route() {
  const id = (location.hash || "").slice(1) || (STATE.guide_done ? "overview" : "guide");
  clearInterval(TIMER);
  const m = shell(id);
  ({ overview, guide, logins, routes, tailscale, tunnels, settings }[id] || overview)(m).catch((e) => m.replaceChildren(h("p", { class: "msg bad" }, e.message)));
}

// ---------------------------------------------------------------- auth
function authCard(title, sub, btnText, onSubmit, extra) {
  const pw = h("input", { type: "password", autocomplete: title.includes("Create") ? "new-password" : "current-password", placeholder: "Admin password" });
  const msg = h("div", { class: "msg bad" });
  const form = h("form", { onsubmit: async (e) => { e.preventDefault(); msg.textContent = ""; try { await onSubmit(pw.value); boot(); } catch (x) { msg.textContent = x.message; } } },
    h("label", {}, "Password"), pw, extra, h("div", { style: "margin-top:16px" }, h("button", { class: "btn primary", type: "submit" }, btnText)), msg);
  $("#app").replaceChildren(h("div", { class: "center" }, h("div", { class: "card auth" },
    h("div", { class: "brand" }, h("div", { class: "logo" }), h("div", {}, h("b", {}, "Tailnet Proxy"), h("small", {}, "server admin"))),
    h("h1", {}, title), h("p", { class: "lead" }, sub), form)));
  setTimeout(() => pw.focus(), 50);
}
function setupScreen() {
  authCard("Create the admin password", "Welcome! This page only answers your LAN and tailnet. Choose a password (10+ characters) for managing this server.", "Create and continue", (p) => api("setup", { password: p }));
}
function loginScreen() { authCard("Sign in", "Manage your Tailnet Proxy server.", "Sign in", (p) => api("login", { password: p })); }

// ---------------------------------------------------------------- overview
async function overview(m) {
  const s = await api("status");
  const ts = s.tailscale || {}, c = s.cert || {}, px = s.proxy || {};
  const tsPill = !ts.available ? pill("not connected", "warn") : ts.state === "Running" ? pill("connected", "ok") : pill(ts.state || "unknown", "bad");
  const certPill = c.until ? pill("valid until " + date(c.until), c.until * 1000 - Date.now() > 14 * 864e5 ? "ok" : "warn") : pill(c.error || "not issued yet", "warn");
  fill(m,
    h("h1", {}, "Overview"), h("p", { class: "lead" }, s.hostname ? "Browsers connect to " : "Not set up yet — ", s.hostname ? h("b", { class: "mono" }, s.hostname + (s.public_port === 443 ? "" : ":" + s.public_port)) : h("a", { href: "#guide" }, "open the setup guide")),
    h("div", { class: "grid" },
      h("div", { class: "card" }, h("h3", {}, "Proxy"), h("div", { class: "row" }, pill("running", "ok"), pill(px.active + " open connection" + (px.active === 1 ? "" : "s"))),
        h("p", { class: "sub" }, "Up since " + new Date(px.started * 1000).toLocaleString() + " · " + px.sessions + " remembered browser address" + (px.sessions === 1 ? "" : "es"))),
      h("div", { class: "card" }, h("h3", {}, "Tailscale"), h("div", { class: "row" }, tsPill),
        h("p", { class: "sub" }, ts.available ? [ts.name, ts.ip, ts.tailnet].filter(Boolean).join(" · ") + " — " + ts.online + " of " + ts.peers + " devices online" : ["Not on a tailnet yet — ", h("a", { href: "#tailscale" }, "turn on the built-in node")])),
      h("div", { class: "card" }, h("h3", {}, "Certificate"), h("div", { class: "row" }, certPill),
        h("p", { class: "sub" }, s.tls === "acme" ? "Let's Encrypt, renewed automatically." : "Your own certificate files.")),
      h("div", { class: "card" }, h("h3", {}, "Usage"), h("div", { class: "stat" }, s.logins + " login" + (s.logins === 1 ? "" : "s")),
        h("p", { class: "sub" }, s.routes + " routed website" + (s.routes === 1 ? "" : "s") + (s.suffix ? " · tailnet " + s.suffix : "")))),
    (px.blocked || []).length ? h("div", { class: "card" }, h("h3", {}, "Blocked addresses"), h("p", { class: "sub" }, "Too many wrong logins: " + px.blocked.join(", ")),
      h("button", { class: "btn sm", onclick: async () => { await api("unblock", {}); toast("Unblocked"); route(); } }, "Unblock all")) : null);
}

// ---------------------------------------------------------------- guide
async function guide(m) {
  const [st, cfg, us] = await Promise.all([api("status"), api("settings"), api("users")]);
  const done1 = !!cfg.hostname, done2 = !!(st.cert || {}).until, done3 = (us.users || []).length > 0;
  const host = h("input", { value: cfg.hostname || "", placeholder: "proxy.example.com" });
  const port = h("input", { type: "number", value: cfg.public_port || 443 });
  const chkOut = h("div", {});
  const nameIn = h("input", { placeholder: "e.g. Work laptop" });
  const codeOut = h("div", {});
  const step = (n, done, title, ...body) => h("div", { class: "step" + (done ? " done" : "") }, h("div", { class: "num" }, done ? "✓" : n), h("div", { class: "body" }, h("h3", { style: "margin:4px 0 6px" }, title), ...body));
  m.replaceChildren(
    h("h1", {}, "Setup guide"), h("p", { class: "lead" }, "Four steps from a fresh container to a browser on your tailnet."),
    h("div", { class: "card steps" },
      step(1, done1, "Choose the public name",
        h("p", { class: "sub" }, "The name browsers will connect to, e.g. proxy.yourdomain.com. Create a DNS A record for it pointing at your home's public IP, and forward TCP ", h("b", {}, "443"), " (or the port below) on your router to this machine."),
        h("div", { class: "two" }, h("div", {}, h("label", {}, "Hostname"), host), h("div", {}, h("label", {}, "Public port"), port)),
        h("div", { class: "row", style: "margin-top:12px" }, h("button", { class: "btn primary", onclick: async () => {
          try { await api("settings", Object.assign({}, cfg, { hostname: host.value, public_port: +port.value })); toast("Saved"); route(); } catch (e) { toast(e.message); }
        } }, "Save"))),
      step(2, done2, "Check DNS, port forwarding and the certificate",
        h("p", { class: "sub" }, "Tests the name from the internet's point of view: does it point here, does a connection reach this proxy, and does it get a valid certificate (Let's Encrypt issues it on the first connection)."),
        h("button", { class: "btn", disabled: !done1, onclick: async (e) => {
          e.target.disabled = true; chkOut.replaceChildren(h("p", { class: "sub" }, "Checking… (up to 20 s)"));
          try {
            const r = await api("check", {});
            const d = r.dns || {}, x = r.reach || {};
            chkOut.replaceChildren(
              h("div", { class: "check" }, pill(d.ok ? "DNS ok" : "DNS", d.ok ? "ok" : "bad"), h("span", { class: "sub" }, d.error || ((d.addresses || []).join(", ") + (d.public_ip ? " — this network's public IP: " + d.public_ip : "")))),
              h("div", { class: "check" }, pill(x.ok ? "reachable" : "not reachable", x.ok ? "ok" : "bad"), h("span", { class: "sub" }, x.ok ? "certificate valid until " + date(x.cert_until) + (x.issuer ? " (" + x.issuer.join(", ") + ")" : "") : (x.error || "") + " — check the port forward; some routers can't reach their own public IP from inside (then test from a phone on mobile data).")));
            if (x.ok) setTimeout(route, 1500);
          } catch (er) { chkOut.replaceChildren(h("p", { class: "msg bad" }, er.message)); }
          e.target.disabled = false;
        } }, "Run the check"), chkOut),
      step(3, done3, "Create a login for each browser",
        h("p", { class: "sub" }, "Each browser gets its own token. The setup code is shown once."),
        h("div", { class: "row" }, h("div", { style: "flex:1;min-width:200px" }, nameIn), h("button", { class: "btn primary", disabled: !done1, onclick: async () => {
          try { const r = await api("users", { name: nameIn.value, routes: true }); nameIn.value = ""; codeOut.replaceChildren(codeBlock(r.code)); } catch (e) { toast(e.message); }
        } }, "Create login")), codeOut),
      step(4, false, "Add it to Chrome",
        h("ol", { class: "sub", style: "padding-left:18px;margin:4px 0" },
          h("li", {}, "Install the ", h("a", { href: "https://chromewebstore.google.com/detail/tailnet-proxy/gphomjcnhgpdohodmebeghaofaanefan", target: "_blank", rel: "noopener" }, "Tailnet Proxy extension"), " from the Chrome Web Store."),
          h("li", {}, "Click it → Settings → paste the setup code → Save."),
          h("li", {}, "Open a tailnet device, e.g. ", h("span", { class: "mono" }, "http://homeserver"), ". The pill at the top shows the round trip to this server.")),
        h("button", { class: "btn", onclick: async () => { await api("guide-done", {}); STATE.guide_done = true; location.hash = "#overview"; } }, "Finish — go to the overview"))));
}
function codeBlock(code) {
  return h("div", {}, h("div", { class: "codebox" }, code),
    h("div", { class: "row" }, h("button", { class: "btn primary sm", onclick: () => copy(code) }, "Copy setup code"), h("span", { class: "sub" }, "Shown once — paste it into the extension now.")));
}

// ---------------------------------------------------------------- logins
async function logins(m) {
  const { users } = await api("users");
  const nameIn = h("input", { placeholder: "e.g. Work laptop" });
  const rt = h("input", { type: "checkbox", checked: true });
  const out = h("div", {});
  m.replaceChildren(
    h("h1", {}, "Logins"), h("p", { class: "lead" }, "One per browser. Removing a login cuts that browser off at once."),
    h("div", { class: "card" }, h("h3", {}, "New login"),
      h("div", { class: "row" }, h("div", { style: "flex:1;min-width:200px" }, nameIn),
        h("label", { class: "check", style: "margin:0" }, rt, h("span", {}, "may use routed websites")),
        h("button", { class: "btn primary", onclick: async () => {
          try { const r = await api("users", { name: nameIn.value, routes: rt.checked }); nameIn.value = ""; out.replaceChildren(codeBlock(r.code)); refresh(); } catch (e) { toast(e.message); }
        } }, "Create")), out),
    h("div", { class: "card" }, h("h3", {}, users.length + " login" + (users.length === 1 ? "" : "s")), h("div", { class: "list", id: "ulist" })));
  const refresh = async () => {
    const { users } = await api("users");
    $("#ulist").replaceChildren(...(users.length ? users.map((u) => h("div", { class: "item" },
      h("div", { class: "grow" }, h("b", {}, u.name), h("div", { class: "sub" }, "added " + ago(u.created) + " · " + (u.last_used ? "last used " + ago(u.last_used) + " from " + u.last_ip : "not used yet"))),
      h("label", { class: "check", style: "margin:0" }, h("input", { type: "checkbox", checked: u.routes, onchange: async (e) => { await api("users/routes", { name: u.name, routes: e.target.checked }); toast("Saved"); } }), h("span", { class: "sub" }, "routes")),
      h("button", { class: "btn sm danger", onclick: async () => { if (confirm("Remove " + u.name + "? That browser loses access straight away.")) { await api("users/delete", { name: u.name }); refresh(); } } }, "Remove"))) : [h("p", { class: "sub" }, "No logins yet.")]));
  };
  refresh();
}

// ---------------------------------------------------------------- routes
async function routes(m) {
  const [cfg, tu, ts] = await Promise.all([api("settings"), api("tunnels"), api("tailscale")]);
  let list = cfg.routes || [], via = cfg.via || {};
  const tuns = (tu.tunnels || []).map((t) => t.name);
  const nodeOn = ts.embedded && (ts.node || {}).state === "Running";
  const exits = (ts.exit_nodes || []).map((x) => x.name);
  for (const v of Object.values(via)) if (v.startsWith("exit:") && !exits.includes(v.slice(5))) exits.push(v.slice(5)); // keep a saved choice visible
  const viaOpts = () => [h("option", { value: "" }, "This server's internet"), tuns.map((n) => h("option", { value: n }, "Tunnel: " + n)),
    exits.map((n) => h("option", { value: "exit:" + n }, "Exit node: " + n))];
  const add = h("input", { placeholder: "e.g. bbc.co.uk" });
  const addVia = h("select", {}, viaOpts());
  const bulk = h("textarea", { placeholder: "one domain per line" });
  const box = h("div", { class: "list" });
  const save = async (next, nextVia) => {
    try { const r = await api("routes", { routes: next, via: nextVia || via }); list = r.routes || []; via = r.via || {}; draw(); toast("Saved"); } catch (e) { toast(e.message); }
  };
  const draw = () => box.replaceChildren(...(list.length ? list.map((d) => {
    const sel = h("select", { style: "width:auto;min-width:200px", onchange: (e) => save(list, Object.assign({}, via, { [d]: e.target.value })) }, viaOpts());
    sel.value = via[d] || "";
    return h("div", { class: "item" }, h("div", { class: "grow mono" }, d), sel,
      h("button", { class: "btn sm danger", title: "Remove", onclick: () => save(list.filter((x) => x !== d)) }, "Remove"));
  }) : [h("p", { class: "sub" }, "No routed websites — only your tailnet goes through the proxy.")]));
  draw();
  m.replaceChildren(
    h("h1", {}, "Routes"), h("p", { class: "lead" }, "Websites that go through this server for logins allowed to use routes — out of its own internet connection, or through one of its WireGuard tunnels (DNS too). A domain covers its subdomains. Everything else stays direct."),
    h("div", { class: "card" }, h("h3", {}, "Add a website"),
      h("div", { class: "row" }, h("div", { style: "flex:1;min-width:220px" }, add), h("div", {}, addVia),
        h("button", { class: "btn primary", onclick: () => {
          const d = add.value.trim(); if (!d) return;
          const nv = Object.assign({}, via); if (addVia.value) nv[d] = addVia.value; // the server normalises the domain
          save([...list, d], nv); add.value = "";
        } }, "Add")),
      h("p", { class: "sub" }, nodeOn
        ? (exits.length ? "Exit node: the website leaves through that tailnet device's internet (e.g. your router at home). One exit node at a time. " : "No device on your tailnet offers to be an exit node yet. ")
        : ["Exit nodes (e.g. your router at home) need the ", h("a", { href: "#tailscale" }, "built-in Tailscale node"), ". "],
        tuns.length ? "" : ["Add a WireGuard tunnel (", h("a", { href: "#tunnels" }, "Tunnels"), ") to send websites through a VPN."]),
      ts.exit_error ? h("p", { class: "msg bad" }, ts.exit_error) : null),
    h("div", { class: "card" }, h("h3", {}, "Routed websites"), box),
    h("details", { class: "card" }, h("summary", { style: "cursor:pointer;font-weight:650" }, "Paste many at once"),
      h("p", { class: "sub" }, "One domain per line (URLs are fine; they're trimmed to the domain). Replaces the list; tunnel choices are kept for domains still in it."), bulk,
      h("div", { style: "margin-top:10px" }, h("button", { class: "btn", onclick: () => save(bulk.value.split(/\s+/).filter(Boolean)) }, "Replace the list"))));
  bulk.value = list.join("\n");
}

// ---------------------------------------------------------------- tailscale
async function tailscale(m) {
  let t = await api("tailscale");
  const name = h("input", { value: t.hostname || "", placeholder: "tailnet-proxy" });
  const key = h("input", { type: "password", autocomplete: "off", placeholder: t.has_key ? "(saved — paste a new one to replace)" : "tskey-auth-… (optional: or sign in with a link)" });
  const ctl = h("input", { value: t.control_url || "", placeholder: "default: Tailscale (or your Headscale URL)" });
  const mode = h("select", {}, h("option", { value: "embedded" }, "Built-in node — this container joins the tailnet itself"),
    h("option", { value: "host" }, t.socket ? "The host's Tailscale (shared tailscaled socket)" : "Off — no tailnet access"));
  mode.value = t.embedded ? "embedded" : "host";
  const statusBox = h("div", {});
  const drawStatus = () => {
    const n = t.node || {}, st = t.status || {};
    if (t.embedded) {
      const ok = n.state === "Running";
      fill(statusBox,
        h("div", { class: "row" }, pill(ok ? "connected" : n.state === "NeedsLogin" ? "needs sign-in" : n.state || "starting", ok ? "ok" : n.state === "NeedsLogin" ? "warn" : ""),
          ok ? h("span", { class: "sub" }, [n.dns_name || n.name, n.ip, n.tailnet].filter(Boolean).join(" · ")) : null),
        n.error ? h("p", { class: "msg bad" }, n.error) : null,
        n.auth_url ? h("div", { style: "margin-top:12px" }, h("p", { class: "sub" }, "Open this link and sign in to add this server to your tailnet (or paste an auth key above and save):"),
          h("div", { class: "row" }, h("a", { class: "btn primary", href: n.auth_url, target: "_blank", rel: "noopener" }, "Sign in to Tailscale"), h("button", { class: "btn sm", onclick: () => copy(n.auth_url) }, "Copy link"))) : null,
        ok ? h("p", { class: "sub" }, st.online + " of " + st.peers + " devices online. ", t.admin_port ? ["This page is also on your tailnet at ", h("span", { class: "mono" }, "http://" + (n.name || "tailnet-proxy") + ":" + t.admin_port), "."] : "") : null,
        ok && t.exit_node ? h("p", { class: "sub" }, "Exit node for routed websites: ", h("b", {}, t.exit_node), t.exit_error ? h("span", { class: "msg bad" }, " — " + t.exit_error) : " (only those websites use it).") : null,
        ok ? h("p", { class: "sub" }, "Subnet routes from your tailnet are accepted; to reach those networks add them under Settings → Extra networks. In the Tailscale admin console you can turn off key expiry for this machine.") : null,
        h("div", { class: "row", style: "margin-top:12px" }, h("button", { class: "btn sm danger", onclick: async () => {
          if (!confirm("Log this server out of the tailnet? It forgets its identity; you'll need to sign in again.")) return;
          try { t = await api("tailscale/logout", {}); drawStatus(); toast("Logged out"); } catch (e) { toast(e.message); }
        } }, "Log out / switch tailnet")));
    } else if (st.available) {
      fill(statusBox, h("div", { class: "row" }, pill(st.state === "Running" ? "connected" : st.state, st.state === "Running" ? "ok" : "warn"), h("span", { class: "sub" }, [st.name, st.ip, st.tailnet].filter(Boolean).join(" · "))),
        h("p", { class: "sub" }, "Using the host's tailscaled through its socket. " + st.online + " of " + st.peers + " devices online."));
    } else {
      fill(statusBox, h("p", { class: "sub" }, "Not on a tailnet. Choose the built-in node above."));
    }
  };
  drawStatus();
  TIMER = setInterval(async () => { if (!t.embedded) return; try { t = Object.assign(t, await api("tailscale")); drawStatus(); } catch (_) {} }, 4000);
  m.replaceChildren(
    h("h1", {}, "Tailscale"), h("p", { class: "lead" }, "How this server reaches your tailnet. The built-in node needs no tailscaled, no extra container and no special permissions — it shows up as its own machine in your tailnet."),
    h("div", { class: "card" }, h("h3", {}, "Status"), statusBox),
    h("div", { class: "card" }, h("h3", {}, "Connection"),
      h("label", {}, "Mode"), mode,
      h("div", { id: "embf" },
        h("div", { class: "two" }, h("div", {}, h("label", {}, "Auth key ", h("span", { class: "hint" }, "from the admin console → Settings → Keys")), key), h("div", {}, h("label", {}, "Machine name"), name)),
        h("details", {}, h("summary", { class: "sub", style: "cursor:pointer;margin-top:12px" }, "Advanced"), h("label", {}, "Control server"), ctl)),
      h("div", { class: "row", style: "margin-top:14px" }, h("button", { class: "btn primary", onclick: async () => {
        try { t = await api("tailscale", { embedded: mode.value === "embedded", hostname: name.value, authkey: key.value, control_url: ctl.value }); key.value = ""; drawStatus(); toast("Saved"); } catch (e) { toast(e.message); }
      } }, "Save"))));
  const sync = () => ($("#embf").style.display = mode.value === "embedded" ? "" : "none");
  mode.onchange = sync; sync();
}

// ---------------------------------------------------------------- tunnels
async function tunnels(m) {
  const name = h("input", { placeholder: "e.g. uk" });
  const conf = h("textarea", { placeholder: "[Interface]\nPrivateKey = …\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = …\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com:51820" });
  const file = h("input", { type: "file", accept: ".conf,text/plain", onchange: async (e) => {
    const f = e.target.files[0]; if (!f) return; conf.value = await f.text();
    if (!name.value) name.value = f.name.replace(/\.conf$/i, "").slice(0, 32);
  } });
  const box = h("div", { class: "list" });
  const draw = (l) => box.replaceChildren(...(l.length ? l.map((t) => {
    const x = t.stats || {}, fresh = x.last_handshake && Date.now() / 1000 - x.last_handshake < 180;
    const p = !t.enabled ? pill("off") : x.error ? pill("error", "bad") : !x.up ? pill("starting") : fresh ? pill("connected", "ok") : pill("waiting for handshake", "warn");
    return h("div", { class: "item", style: "flex-wrap:wrap" },
      h("div", { class: "grow" }, h("div", { class: "row" }, h("b", {}, t.name), p),
        h("div", { class: "sub" }, [t.endpoint && "server " + t.endpoint, t.address && "address " + t.address, t.dns && "DNS " + t.dns].filter(Boolean).join(" · ")),
        x.error ? h("div", { class: "msg bad", style: "margin-top:2px" }, x.error) : null,
        t.enabled && x.up ? h("div", { class: "sub" }, "last handshake " + ago(x.last_handshake) + " · ↓ " + bytes(x.rx) + " ↑ " + bytes(x.tx)) : null,
        h("div", { class: "sub" }, (t.domains || []).length ? "Used by " + t.domains.join(", ") : "No websites use it yet — pick it on the Routes page.")),
      h("label", { class: "check", style: "margin:0" }, h("input", { type: "checkbox", checked: t.enabled, onchange: async (e) => { draw((await api("tunnels/toggle", { name: t.name, enabled: e.target.checked })).tunnels); } }), h("span", { class: "sub" }, "on")),
      h("button", { class: "btn sm", onclick: async () => {
        const nn = prompt("New name for " + t.name, t.name); if (!nn || nn === t.name) return;
        try { draw((await api("tunnels", { old: t.name, name: nn })).tunnels); } catch (e) { toast(e.message); }
      } }, "Rename"),
      h("button", { class: "btn sm", onclick: () => { name.value = t.name; name.dataset.old = t.name; conf.value = ""; conf.placeholder = "Paste the new config for " + t.name; name.scrollIntoView({ behavior: "smooth" }); conf.focus(); } }, "Replace config"),
      h("button", { class: "btn sm danger", onclick: async () => {
        if (!confirm("Delete tunnel " + t.name + "? Websites using it go back to this server's internet.")) return;
        draw((await api("tunnels/delete", { name: t.name })).tunnels);
      } }, "Delete"));
  }) : [h("p", { class: "sub" }, "No tunnels yet.")]));
  const refresh = async () => draw((await api("tunnels")).tunnels || []);
  m.replaceChildren(
    h("h1", {}, "Tunnels"), h("p", { class: "lead" }, "WireGuard tunnels this server can send routed websites through — e.g. a VPN provider's server in another country, or another site. They run inside the container (no kernel module or special permissions). Only the websites you pick on the Routes page use them; DNS for those goes through the tunnel too."),
    h("div", { class: "card" }, h("h3", {}, "Your tunnels"), box),
    h("div", { class: "card" }, h("h3", {}, "Add a tunnel"),
      h("p", { class: "sub" }, "Upload or paste a WireGuard config (.conf) — the kind VPN providers let you download, or one for another WireGuard server you run."),
      h("div", { class: "two" }, h("div", {}, h("label", {}, "Config file"), file), h("div", {}, h("label", {}, "Name"), name)),
      h("label", {}, "Config"), conf,
      h("div", { class: "row", style: "margin-top:12px" }, h("button", { class: "btn primary", onclick: async () => {
        try {
          const old = name.dataset.old || "";
          draw((await api("tunnels", { name: name.value, old, conf: conf.value })).tunnels);
          name.value = conf.value = ""; delete name.dataset.old; file.value = ""; toast(old ? "Updated" : "Tunnel added");
        } catch (e) { toast(e.message); }
      } }, "Save tunnel"), h("span", { class: "sub" }, "The private key stays on this server; it is never shown again."))));
  await refresh();
  TIMER = setInterval(() => refresh().catch(() => {}), 5000);
}

// ---------------------------------------------------------------- settings
async function settings(m) {
  const c = await api("settings");
  const f = {
    hostname: h("input", { value: c.hostname || "", placeholder: "proxy.example.com" }),
    public_port: h("input", { type: "number", value: c.public_port || 443 }),
    tls: h("select", {}, h("option", { value: "acme" }, "Let's Encrypt (automatic)"), h("option", { value: "files" }, "My own certificate files")),
    acme_email: h("input", { value: c.acme_email || "", placeholder: "you@example.com (optional)" }),
    cert_file: h("input", { value: c.cert_file || "", placeholder: "/data/cert.pem" }),
    key_file: h("input", { value: c.key_file || "", placeholder: "/data/key.pem" }),
    allow: h("input", { value: (c.allow || []).join(", "), placeholder: "e.g. 192.168.1.0/24" }),
    suffix: h("input", { value: c.suffix || "", placeholder: "auto (e.g. tail1234.ts.net)" }),
    dns: h("input", { value: c.dns || "", placeholder: "system (e.g. 100.100.100.100)" }),
    trust_ip: h("input", { type: "checkbox", checked: c.trust_ip }),
    addr: h("input", { type: "checkbox", checked: !c.no_address_signin }),
  };
  f.tls.value = c.tls || "acme";
  const files = h("div", {}, h("div", { class: "two" }, h("div", {}, h("label", {}, "Certificate file"), f.cert_file), h("div", {}, h("label", {}, "Key file"), f.key_file)));
  const syncTLS = () => (files.style.display = f.tls.value === "files" ? "" : "none");
  f.tls.onchange = syncTLS; syncTLS();
  const oldpw = h("input", { type: "password", autocomplete: "current-password" }), newpw = h("input", { type: "password", autocomplete: "new-password" });
  m.replaceChildren(
    h("h1", {}, "Settings"), h("p", { class: "lead" }, "Changes apply straight away for new connections."),
    h("div", { class: "card" }, h("h3", {}, "Public address"),
      h("div", { class: "two" }, h("div", {}, h("label", {}, "Hostname ", h("span", { class: "hint" }, "what browsers connect to")), f.hostname), h("div", {}, h("label", {}, "Public port"), f.public_port)),
      h("p", { class: "sub" }, "The port forwarded on your router. Inside the container the proxy listens on TP_LISTEN (default 8443). Existing setup codes keep the old name/port — after changing them, create new codes (or the extension picks up the port by itself)."),
      h("label", {}, "Certificate"), f.tls, files,
      h("label", {}, "Let's Encrypt email"), f.acme_email),
    h("div", { class: "card" }, h("h3", {}, "What the proxy may reach"),
      h("p", { class: "sub" }, "Always: your tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48), plus routed websites (Routes)."),
      h("label", {}, "Extra networks ", h("span", { class: "hint" }, "comma-separated, e.g. your LAN")), f.allow,
      h("div", { class: "two" }, h("div", {}, h("label", {}, "Tailnet DNS suffix ", h("span", { class: "hint" }, "for short names")), f.suffix), h("div", {}, h("label", {}, "DNS server"), f.dns))),
    h("div", { class: "card" }, h("h3", {}, "Logins"),
      h("label", { class: "check" }, f.addr, h("span", {}, "Allow sign-in by address", h("div", { class: "sub" }, "Extensions 2.2–2.3 (and 2.4 without secure login) sign their browser's public address in, and anyone else behind that address can then use the proxy. Turn this off once every browser uses secure login (extension 2.4+: Settings → Use secure login); then each connection must carry its login."))),
      h("label", { class: "check" }, f.trust_ip, h("span", {}, "Also remember an address after a password-prompt login (12 h)", h("div", { class: "sub" }, "The extension (2.2+) signs its browser's address in by itself, so this only matters for older extensions or manual proxy logins. Either way, others behind the same public IP could use the proxy while you're active — only for your tailnet and routes.")))),
    h("div", { class: "row" }, h("button", { class: "btn primary", onclick: async () => {
      try {
        await api("settings", { hostname: f.hostname.value, public_port: +f.public_port.value, tls: f.tls.value, acme_email: f.acme_email.value, cert_file: f.cert_file.value, key_file: f.key_file.value,
          allow: f.allow.value.split(/[ ,]+/).filter(Boolean), suffix: f.suffix.value, dns: f.dns.value, trust_ip: f.trust_ip.checked, no_address_signin: !f.addr.checked });
        toast("Saved");
      } catch (e) { toast(e.message); }
    } }, "Save settings")),
    h("div", { class: "card", style: "margin-top:18px" }, h("h3", {}, "Admin password"),
      h("div", { class: "two" }, h("div", {}, h("label", {}, "Current"), oldpw), h("div", {}, h("label", {}, "New (10+)"), newpw)),
      h("div", { style: "margin-top:10px" }, h("button", { class: "btn", onclick: async () => { try { await api("password", { old: oldpw.value, new: newpw.value }); oldpw.value = newpw.value = ""; toast("Password changed"); } catch (e) { toast(e.message); } } }, "Change password"))));
}

boot().catch((e) => { $("#app").textContent = e.message; });
