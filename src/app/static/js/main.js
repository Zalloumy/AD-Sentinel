// Application shell: navigation rail, search, account menu and the hash router.
import { h, mount } from "./dom.js";
import { api, setCsrf } from "./api.js";
import { getTheme, setTheme } from "./theme.js";
import { icon, brandMark } from "./icons.js";
import { avatar, seg, closeSheet, sheetOpen, sevTag, toast, errorState } from "./ui.js";
import * as overview from "./views/overview.js";
import * as queue from "./views/queue.js";
import * as identities from "./views/identities.js";
import * as findings from "./views/findings.js";
import * as analyst from "./views/analyst.js";
import * as reports from "./views/reports.js";
import * as caseView from "./views/case.js";
import * as settings from "./views/settings.js";

const VIEWS = { overview, queue, identities, findings, analyst, reports, case: caseView, settings };
const NAV = [
  { key: "overview", label: "Overview", glyph: "overview" },
  { key: "queue", label: "Work queue", glyph: "queue", count: "queue" },
  { key: "identities", label: "Identities", glyph: "identities" },
  { key: "findings", label: "Findings", glyph: "findings", count: "findings" },
  { key: "analyst", label: "AI Analyst", glyph: "analyst" },
  { key: "reports", label: "Reports", glyph: "reports" },
];
const TITLES = { overview: "Overview", queue: "Work queue", identities: "Identities", findings: "Security findings", analyst: "AI Analyst",
  reports: "Reports", case: "Investigation", settings: "Settings" };
const AI_TEXT = { ready: "Local AI ready", off: "Rule-based answers", unavailable: "Local AI not running", missing_model: "AI model not installed", blocked: "Local AI blocked" };

const app = document.getElementById("app");
const ctx = { session: null, counts: {}, aiStatus: null, navigate, refreshCounts, refreshAiStatus, reload: () => { current.handle = null; route(); } };
let current = { name: null, handle: null, token: 0 };
let main, navLinks = {}, countEls = {}, aiPill, rail;

function navigate(hash) {
  if (window.location.hash === hash) route(); else window.location.hash = hash;
}

async function refreshCounts() {
  try {
    const data = await api("/api/overview");
    ctx.counts = { queue: data.queue.open, findings: Object.values(data.severity).reduce((a, b) => a + b, 0), cases: data.cases };
    for (const [key, el] of Object.entries(countEls)) el.textContent = ctx.counts[key] ? String(ctx.counts[key]) : "";
  } catch (err) { /* counts are a convenience; the views report real errors */ }
}

async function refreshAiStatus() {
  try { ctx.aiStatus = await api("/api/ai/status"); } catch (err) { ctx.aiStatus = { state: "off", model: "", detail: "" }; }
  if (aiPill) {
    aiPill.className = `aipill ai-${ctx.aiStatus.state}`;
    mount(aiPill, h("i", { "aria-hidden": "true" }), h("span", null, AI_TEXT[ctx.aiStatus.state] || "Rule-based answers"));
    aiPill.title = ctx.aiStatus.detail || "";
  }
  return ctx.aiStatus;
}

// ---------------------------------------------------------------- search
function buildSearch() {
  const input = h("input", { type: "search", id: "global-search", placeholder: "Search people, findings and tasks", autocomplete: "off", spellcheck: "false",
    role: "combobox", "aria-expanded": "false", "aria-controls": "search-results", "aria-label": "Search people, findings and tasks" });
  const results = h("div", { class: "results", id: "search-results", role: "listbox", hidden: true });
  const box = h("div", { class: "search" }, icon("search", 16), input, h("kbd", { "aria-hidden": "true" }, "/"), results);
  let timer = 0, seq = 0, options = [], active = -1;

  const close = () => { results.hidden = true; input.setAttribute("aria-expanded", "false"); active = -1; };
  const setActive = (index) => {
    options.forEach((el, i) => el.classList.toggle("active", i === index));
    active = index;
    if (options[index]) { options[index].scrollIntoView({ block: "nearest" }); input.setAttribute("aria-activedescendant", options[index].id); }
  };
  const group = (title, items, draw) => items.length ? [h("p", { class: "results-title" }, title), ...items.slice(0, 5).map(draw)] : [];
  const option = (href, primary, secondary, lead) => h("a", { class: "result", role: "option", href, id: `sr-${Math.random().toString(36).slice(2, 8)}`,
    onclick: () => { close(); input.value = ""; input.blur(); } }, lead || null, h("span", { class: "r-main" }, primary), h("span", { class: "r-sub" }, secondary));

  async function run(term) {
    const mine = ++seq;
    if (term.length < 2) { close(); return; }
    let data;
    try { data = await api(`/api/search?q=${encodeURIComponent(term)}`); } catch (err) { return; }
    if (mine !== seq) return;
    const nodes = [
      ...group("People and accounts", data.identities || [], (p) => option(`#/identities/${encodeURIComponent(p.sam)}`, p.display_name || p.sam, [p.sam, p.title].filter(Boolean).join(", "), avatar(p.display_name || p.sam, "sm"))),
      ...group("Findings", data.findings || [], (f) => option(`#/findings/${f.id}`, f.title, `${f.finding_id}, ${f.target}`, sevTag(f.severity))),
      ...group("Tasks", data.tasks || [], (t) => option(`#/queue/${t.id}`, t.title, [t.status, t.assignee || "Unassigned"].join(", "), icon("queue", 16))),
      ...group("Investigations", data.cases || [], (c) => option(`#/case/${c.id}`, c.title, c.case_key, icon("findings", 16))),
    ];
    mount(results, nodes.length ? nodes : h("p", { class: "results-empty" }, `Nothing matches "${term}".`));
    options = [...results.querySelectorAll(".result")];
    results.hidden = false;
    input.setAttribute("aria-expanded", "true");
    active = -1;
  }

  input.addEventListener("input", () => { clearTimeout(timer); const term = input.value.trim(); timer = setTimeout(() => run(term), 140); });
  input.addEventListener("keydown", (event) => {
    if (event.key === "Escape") { close(); input.blur(); }
    else if (event.key === "ArrowDown" && options.length) { event.preventDefault(); setActive((active + 1) % options.length); }
    else if (event.key === "ArrowUp" && options.length) { event.preventDefault(); setActive((active - 1 + options.length) % options.length); }
    else if (event.key === "Enter" && !results.hidden) { event.preventDefault(); (options[active] || options[0])?.click(); }
  });
  input.addEventListener("focus", () => { if (input.value.trim().length >= 2) run(input.value.trim()); });
  document.addEventListener("pointerdown", (event) => { if (!box.contains(event.target)) close(); });
  document.addEventListener("keydown", (event) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || "") || document.activeElement?.isContentEditable;
    if (event.key === "/" && !typing && !sheetOpen() && !event.ctrlKey && !event.metaKey) { event.preventDefault(); input.focus(); }
  });
  return box;
}

// ---------------------------------------------------------------- account menu
function buildAccount() {
  const s = ctx.session;
  const role = s.role === "Admin" ? "Administrator" : "Auditor, read-only";
  const appearance = seg([{ value: "light", label: "Light" }, { value: "dark", label: "Dark" }, { value: "system", label: "System" }], getTheme(), setTheme, "Appearance");
  appearance.dataset.sentinelTheme = "";
  const menu = h("div", { class: "menu", role: "dialog", "aria-label": "Account", hidden: true },
    h("div", { class: "menu-who" }, avatar(s.user, "md", "brand"), h("div", null, h("strong", null, s.user), h("span", null, role))),
    h("div", { class: "menu-row" }, h("span", { id: "theme-label" }, "Appearance"), appearance),
    h("a", { class: "menu-item", href: "#/settings", onclick: () => toggle(false) }, icon("settings", 16), "Settings and system status"),
    h("button", { type: "button", class: "menu-item", id: "sign-out", onclick: signOut }, icon("signout", 16), "Sign out"));
  const button = h("button", { type: "button", class: "account", "aria-haspopup": "dialog", "aria-expanded": "false", onclick: () => toggle(menu.hidden) },
    avatar(s.user, "sm", "brand"), h("span", { class: "account-text" }, h("strong", null, s.user), h("span", null, role)), icon("chevronDown", 14));
  function toggle(open) {
    menu.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
    if (open) {
      // The rail is scrollable. Render the popover outside it so no part is clipped.
      const rect = button.getBoundingClientRect();
      const w = menu.offsetWidth;
      const h = menu.offsetHeight;
      menu.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - w - 8))}px`;
      menu.style.top = `${Math.max(8, Math.min(rect.top - h - 6, window.innerHeight - h - 8))}px`;
      menu.querySelector("button, a")?.focus({ preventScroll: true });
    }
  }
  const wrap = h("div", { class: "account-wrap" }, button);
  document.body.append(menu);
  document.addEventListener("pointerdown", (event) => {
    if (!wrap.contains(event.target) && !menu.contains(event.target)) toggle(false);
  });
  document.addEventListener("keydown", (event) => { if (event.key === "Escape" && !menu.hidden) { toggle(false); button.focus(); } });
  window.addEventListener("resize", () => { if (!menu.hidden) toggle(false); });
  return wrap;
}

async function signOut() {
  try { await api("/api/logout", { method: "POST", body: {} }); } catch (err) { /* the session may already be gone */ }
  window.location.assign("/login");
}

// ---------------------------------------------------------------- shell
function buildShell() {
  const s = ctx.session;
  const links = NAV.map((item) => {
    const count = item.count ? h("span", { class: "navcount", "aria-label": "open items" }) : null;
    if (count) countEls[item.count] = count;
    const link = h("a", { href: `#/${item.key}` }, icon(item.glyph, 18), h("span", null, item.label), count);
    navLinks[item.key] = link;
    return h("li", null, link);
  });
  navLinks.settings = h("a", { href: "#/settings" }, icon("settings", 18), h("span", null, "Settings"));
  aiPill = h("a", { class: "aipill ai-off", href: "#/settings/ai" });
  const closeRail = () => document.body.classList.remove("rail-open");
  rail = h("aside", { class: "rail", id: "rail", "aria-label": "Main navigation" },
    h("a", { class: "brand", href: "#/overview", "aria-label": "AD-Sentinel, overview" }, brandMark(28),
      h("span", { class: "brand-name" }, "AD-Sentinel"), h("span", { class: "brand-sub" }, "Identity security")),
    h("nav", { "aria-label": "Sections" }, h("ul", { class: "nav" }, links)),
    h("div", { class: "rail-foot" }, h("ul", { class: "nav" }, h("li", null, navLinks.settings)), aiPill, buildAccount()));
  rail.addEventListener("click", (event) => { if (event.target.closest("a")) closeRail(); });
  main = h("main", { id: "main", tabindex: "-1" });
  const demoTag = s.synthetic || s.demo
    ? h("span", { class: "datatag", title: "Every person, account and finding in this copy is made up for demonstration." }, h("i", { "aria-hidden": "true" }), "Synthetic demo data")
    : null;
  const topbar = h("header", { class: "topbar" },
    h("button", { type: "button", class: "iconbtn railbtn", "aria-label": "Open navigation", "aria-controls": "rail", onclick: () => document.body.classList.toggle("rail-open") }, icon("menu", 20)),
    buildSearch(), h("div", { class: "topbar-end" }, demoTag, s.can_edit ? null : h("span", { class: "datatag plain" }, icon("lock", 14), "Read-only")));
  mount(app, h("a", { class: "skip", href: "#main" }, "Skip to content"), rail,
    h("div", { class: "railscrim", onclick: closeRail }), h("div", { class: "frame" }, topbar, main));
  document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeRail(); });
}

// ---------------------------------------------------------------- router
function parseHash() {
  const segments = window.location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map((part) => {
    try { return decodeURIComponent(part); } catch (err) { return part; }
  });
  const name = VIEWS[segments[0]] ? segments[0] : "overview";
  return { name, params: VIEWS[segments[0]] ? segments.slice(1) : [] };
}

function route() {
  const { name, params } = parseHash();
  const navKey = name === "case" ? "queue" : name;
  for (const [key, link] of Object.entries(navLinks)) {
    if (key === navKey) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  }
  if (current.name === name && current.handle && current.handle.update && current.handle.update(params) !== false) return;
  closeSheet(true);
  if (current.handle && current.handle.destroy) current.handle.destroy();
  const token = ++current.token;
  current.name = name;
  current.handle = null;
  document.title = `${TITLES[name]} - AD-Sentinel`;
  mount(main);
  main.className = `view-${name}`;
  main.scrollTop = 0;
  window.scrollTo(0, 0);
  try {
    current.handle = VIEWS[name].render(main, ctx, params, () => current.token === token) || null;
  } catch (err) {
    mount(main, h("div", { class: "page" }, errorState(err.message || "This screen could not be shown.", route)));
  }
}

async function start() {
  try {
    ctx.session = await api("/api/session");
  } catch (err) {
    if (err.status !== 401) mount(app, h("div", { class: "boot" }, errorState(err.message, () => window.location.reload())));
    return;
  }
  setCsrf(ctx.session.csrf);
  ctx.canEdit = ctx.session.can_edit;
  buildShell();
  window.addEventListener("hashchange", route);
  route();
  refreshCounts();
  refreshAiStatus();
}

window.addEventListener("unhandledrejection", (event) => {
  if (event.reason && event.reason.status === 401) return;
  toast((event.reason && event.reason.message) || "Something went wrong.", "error");
});

start();
