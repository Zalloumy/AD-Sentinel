// Shared interface pieces: formatting, marks, controls, panels, feedback.
import { h, mount, append } from "./dom.js";
import { icon, stateGlyph } from "./icons.js";

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export const STATE_LABELS = {
  verified: "Verified", observed: "Observed by scan", unverified: "Not verified", missing: "No evidence on file",
  conflict: "Conflicting", not_verified: "Not confirmed", unknown: "Not checked",
};
export const STATE_HELP = {
  verified: "A person or a record confirmed it, and the basis is on file.",
  observed: "The directory scan saw it directly.",
  unverified: "Someone reported it, but nothing on file confirms it.",
  not_verified: "It was checked and could not be confirmed.",
  missing: "No evidence has been collected yet.",
  conflict: "The evidence contradicts what should have happened.",
  unknown: "Nobody has checked yet.",
};
export const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const SEV_TONE = { Critical: "crit", High: "high", Medium: "med", Low: "low" };
const SEV_LEVEL = { Critical: 4, High: 3, Medium: 2, Low: 1 };
const PRIO_LEVEL = { Urgent: 4, High: 3, Normal: 2, Low: 1 };
const PRIO_TONE = { Urgent: "crit", High: "high", Normal: "quiet", Low: "quiet" };

// ---------------------------------------------------------------- formatting
function parts(value) {
  const match = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2}))?/.exec(String(value || ""));
  return match ? { y: +match[1], m: +match[2], d: +match[3], hh: match[4], mm: match[5] } : null;
}

export function fmtDate(value) {
  const p = parts(value);
  return p ? `${MONTHS[p.m - 1]} ${p.d}, ${p.y}` : (value ? String(value) : "Not recorded");
}

export function fmtDay(value) {
  const p = parts(value);
  return p ? `${MONTHS[p.m - 1]} ${p.d}` : (value ? String(value) : "Not recorded");
}

export function fmtDateTime(value) {
  const p = parts(value);
  if (!p) return value ? String(value) : "Not recorded";
  return p.hh ? `${MONTHS[p.m - 1]} ${p.d}, ${p.y} at ${p.hh}:${p.mm}` : fmtDate(value);
}

function utcDay(value) {
  const p = parts(value);
  return p ? Date.UTC(p.y, p.m - 1, p.d) : null;
}

export function dayDiff(from, to) {
  const a = utcDay(from), b = utcDay(to);
  return a === null || b === null ? null : Math.round((b - a) / 86400000);
}

export function todayIso() {
  const now = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
}

export function daysFromToday(value) {
  return dayDiff(todayIso(), value);
}

export function plural(count, one, many) {
  return `${count} ${count === 1 ? one : (many || `${one}s`)}`;
}

export function dueInfo(task) {
  if (!task.due_date) return { text: "No due date", tone: "quiet" };
  if (task.status === "Done") return { text: fmtDay(task.due_date), tone: "quiet" };
  const days = daysFromToday(task.due_date);
  if (days < 0) return { text: `${plural(-days, "day")} overdue`, tone: "late" };
  if (days === 0) return { text: "Due today", tone: "soon" };
  if (days === 1) return { text: "Due tomorrow", tone: "" };
  return { text: `Due ${fmtDay(task.due_date)}`, tone: "" };
}

export function initials(name) {
  const words = String(name || "?").replace(/\(.*?\)/g, " ").trim().split(/[\s._-]+/).filter(Boolean);
  if (!words.length) return "?";
  return (words.length === 1 ? words[0].slice(0, 2) : words[0][0] + words[words.length - 1][0]).toUpperCase();
}

export function shortName(name) {
  return String(name || "").replace(/\s*\(.*?\)\s*/g, "").trim();
}

// ---------------------------------------------------------------- marks
export function tag(text, tone = "neutral") {
  return h("span", { class: `tag t-${tone}` }, text);
}

export function levelMark(level, tone) {
  return h("svg:svg", { class: `level l-${tone}`, viewBox: "0 0 14 12", width: 14, height: 12, "aria-hidden": "true", focusable: "false" },
    [0, 1, 2, 3].map((i) => h("svg:rect", { x: i * 3.6, y: 9 - i * 3, width: 2.4, height: 3 + i * 3, rx: 0.8, class: i < level ? "on" : "off" })));
}

export function sevTag(severity) {
  return h("span", { class: `lvl s-${SEV_TONE[severity] || "low"}` }, levelMark(SEV_LEVEL[severity] || 1, SEV_TONE[severity] || "low"), severity);
}

export function prioTag(priority) {
  return h("span", { class: `lvl s-${PRIO_TONE[priority] || "quiet"}` }, levelMark(PRIO_LEVEL[priority] || 2, PRIO_TONE[priority] || "quiet"), priority);
}

export function stateMark(state, { label = true, text } = {}) {
  const name = text || STATE_LABELS[state] || "Not checked";
  return h("span", { class: `state st-${state}`, title: STATE_HELP[state] || "" }, stateGlyph(state),
    label ? h("span", null, name) : h("span", { class: "sr-only" }, name));
}

export function stateLegend(states = ["verified", "observed", "unverified", "not_verified", "missing", "conflict"]) {
  return h("dl", { class: "legend" }, states.map((s) => h("div", null, h("dt", null, stateMark(s)), h("dd", null, STATE_HELP[s]))));
}

export function cite(ref, onPick) {
  return onPick
    ? h("button", { type: "button", class: "cite", title: `Show evidence ${ref}`, "aria-label": `Evidence ${ref}`, onclick: () => onPick(ref) }, ref)
    : h("span", { class: "cite" }, ref);
}

export function avatar(name, size = "md", tone = "") {
  return h("span", { class: `avatar a-${size} ${tone}`.trim(), "aria-hidden": "true" }, initials(name));
}

const STATUS_TONE = { Open: "neutral", "In progress": "brand", "In review": "brand", Waiting: "med", Done: "ok", Resolved: "ok", "Accepted risk": "neutral" };
export function statusTag(status) {
  return tag(status, STATUS_TONE[status] || "neutral");
}

// ---------------------------------------------------------------- controls
export function btn(label, { kind = "default", glyph, onclick, type = "button", disabled, title, small, href, download, target, cls } = {}) {
  const attrs = { class: `btn ${kind}${small ? " sm" : ""}${cls ? ` ${cls}` : ""}`, title, onclick };
  const kids = [glyph ? icon(glyph, 16) : null, h("span", null, label)];
  if (href) return h("a", { ...attrs, href, download, target, rel: target ? "noopener" : null }, kids);
  return h("button", { ...attrs, type, disabled }, kids);
}

export function iconBtn(glyph, label, onclick, cls = "") {
  return h("button", { type: "button", class: `iconbtn ${cls}`.trim(), "aria-label": label, title: label, onclick }, icon(glyph, 18));
}

// Segmented control. items: [{ value, label, count }]
export function seg(items, value, onChange, label) {
  const root = h("div", { class: "seg", role: "group", "aria-label": label });
  const draw = (current) => mount(root, items.map((item) => h("button", {
    type: "button", "aria-pressed": String(item.value === current), dataset: { value: item.value },
    onclick: () => { if (item.value !== root.value) { root.value = item.value; draw(item.value); onChange(item.value); } },
  }, item.label, item.count === undefined ? null : h("span", { class: "n" }, item.count))));
  root.value = value;
  root.set = (next) => { root.value = next; draw(next); };
  draw(value);
  return root;
}

export function selectBox(items, value, onChange, label, { disabled } = {}) {
  const el = h("select", { class: "select", "aria-label": label, disabled, onchange: () => onChange(el.value) },
    items.map((item) => {
      const [val, text] = Array.isArray(item) ? item : [item, item];
      return h("option", { value: val, selected: String(val) === String(value ?? "") }, text);
    }));
  return el;
}

export function searchField(placeholder, onInput, label) {
  const input = h("input", { type: "search", class: "input", placeholder, "aria-label": label || placeholder, autocomplete: "off", spellcheck: "false",
    oninput: () => onInput(input.value.trim()) });
  const wrap = h("label", { class: "searchfield" }, icon("search", 16), input);
  wrap.input = input;
  return wrap;
}

export function field(label, control, { hint, name } = {}) {
  const id = control.id || `f-${Math.random().toString(36).slice(2, 9)}`;
  control.id = id;
  return h("div", { class: "field", dataset: name ? { field: name } : null }, h("label", { for: id }, label), control,
    hint ? h("p", { class: "hint" }, hint) : null, h("p", { class: "err", role: "alert" }));
}

export function showFieldErrors(form, fields, fallback) {
  let shown = false;
  form.querySelectorAll(".field .err").forEach((el) => { el.textContent = ""; });
  for (const [name, message] of Object.entries(fields || {})) {
    const slot = form.querySelector(`[data-field="${name}"] .err`);
    if (slot) { slot.textContent = message; shown = true; }
  }
  const general = form.querySelector(".formerr");
  if (general) general.textContent = shown ? "" : (fallback || "");
}

// ---------------------------------------------------------------- layout helpers
export function pageHead(title, sub, actions) {
  return h("header", { class: "page-head" },
    h("div", null, h("h1", { class: "page-title", tabindex: "-1" }, title), sub ? h("p", { class: "page-sub" }, sub) : null),
    actions ? h("div", { class: "page-actions" }, actions) : null);
}

export function section(title, { count, action, cls, id } = {}, ...children) {
  return h("section", { class: `section ${cls || ""}`.trim(), id },
    h("div", { class: "section-head" },
      h("h2", null, title, count === undefined ? null : h("span", { class: "n" }, count)), action || null),
    children);
}

export function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.filter(Boolean).map(([label, value]) =>
    h("div", null, h("dt", null, label), h("dd", null, value === null || value === undefined || value === "" ? h("span", { class: "quiet" }, "Not recorded") : value))));
}

export function backLink(label, href) {
  return h("a", { class: "back", href }, icon("chevronLeft", 14), label);
}

// ---------------------------------------------------------------- states
export function emptyState(title, text, action) {
  return h("div", { class: "empty" }, h("p", { class: "empty-title" }, title), text ? h("p", null, text) : null, action || null);
}

export function loading(label = "Loading") {
  return h("div", { class: "loading", role: "status" }, h("span", { class: "sr-only" }, label),
    h("span", { class: "sk w40" }), h("span", { class: "sk w70" }), h("span", { class: "sk w55" }));
}

export function errorState(message, retry) {
  return h("div", { class: "empty error", role: "alert" }, h("p", { class: "empty-title" }, "This could not be loaded"),
    h("p", null, message), retry ? btn("Try again", { glyph: "refresh", onclick: retry }) : null);
}

export async function loadInto(root, alive, fetcher, draw) {
  mount(root, loading());
  try {
    const data = await fetcher();
    if (!alive()) return;
    mount(root);
    draw(data);
  } catch (err) {
    if (!alive() || err.status === 401) return;
    mount(root, errorState(err.message || "Something went wrong.", () => loadInto(root, alive, fetcher, draw)));
  }
}

export function banner(tone, title, text, action) {
  return h("div", { class: `banner b-${tone}`, role: tone === "crit" ? "alert" : "status" }, icon(tone === "info" ? "info" : "alert", 18),
    h("div", null, h("strong", null, title), text ? h("span", null, " ", text) : null), action || null);
}

// ---------------------------------------------------------------- feedback
let toastHost;
export function toast(text, tone = "ok") {
  if (!toastHost) { toastHost = h("div", { class: "toasts", "aria-live": "polite" }); document.body.append(toastHost); }
  const el = h("div", { class: `toast ${tone}` }, icon(tone === "error" ? "alert" : "check", 16), h("span", null, text));
  toastHost.append(el);
  setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 220); }, tone === "error" ? 5200 : 2800);
}

// ---------------------------------------------------------------- side sheet (modal panel)
let sheetState = null;
const FOCUSABLE = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])";

export function openSheet({ title, kicker, body, footer, onClose, wide = false, label }) {
  closeSheet(true);
  const previous = document.activeElement;
  const heading = h("h2", { id: "sheet-title" }, title);
  const panel = h("aside", { class: `sheet${wide ? " wide" : ""}`, role: "dialog", "aria-modal": "true", "aria-labelledby": "sheet-title", "aria-label": label || null },
    h("header", { class: "sheet-head" },
      h("div", null, kicker ? h("p", { class: "kicker" }, kicker) : null, heading),
      iconBtn("close", "Close", () => closeSheet())),
    h("div", { class: "sheet-body" }, body), footer ? h("footer", { class: "sheet-foot" }, footer) : null);
  const scrim = h("div", { class: "scrim", onclick: () => closeSheet() });
  const onKey = (event) => {
    if (event.key === "Escape") { event.preventDefault(); closeSheet(); return; }
    if (event.key !== "Tab") return;
    const items = [...panel.querySelectorAll(FOCUSABLE)].filter((el) => el.offsetParent !== null);
    if (!items.length) return;
    const first = items[0], last = items[items.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  };
  document.addEventListener("keydown", onKey, true);
  document.body.append(scrim, panel);
  document.body.classList.add("has-sheet");
  sheetState = { panel, scrim, onKey, onClose, previous };
  requestAnimationFrame(() => { panel.classList.add("in"); scrim.classList.add("in"); });
  const target = panel.querySelector(".sheet-body input:not([type=hidden]), .sheet-body textarea, .sheet-body select") || panel.querySelector(".iconbtn");
  if (target) target.focus({ preventScroll: true });
  return panel;
}

export function closeSheet(silent = false) {
  if (!sheetState) return;
  const { panel, scrim, onKey, onClose, previous } = sheetState;
  sheetState = null;
  document.removeEventListener("keydown", onKey, true);
  document.body.classList.remove("has-sheet");
  panel.remove();
  scrim.remove();
  if (!silent) {
    if (previous && document.contains(previous)) previous.focus({ preventScroll: true });
    if (onClose) onClose();
  }
}

export function sheetOpen() { return Boolean(sheetState); }

// ---------------------------------------------------------------- timeline
const KIND_LABELS = { account: "Account", hr: "HR", access: "Access", asset: "Equipment", signin: "Sign-in", finding: "Scan", case: "Investigation", training: "Training" };

export function timeline(events, { marker } = {}) {
  const list = h("ol", { class: "timeline" });
  let placed = !marker;
  for (const event of events) {
    if (!placed && String(event.occurred_at).slice(0, 10) >= marker.date) {
      list.append(h("li", { class: "tl-marker" }, h("span", null, marker.label)));
      placed = true;
    }
    list.append(h("li", { class: `tl-item${event.verified ? "" : " unverified"}${marker && placed ? " after" : ""}` },
      h("time", { datetime: event.occurred_at }, fmtDay(event.occurred_at), h("span", null, String(event.occurred_at).slice(0, 4))),
      h("span", { class: "tl-dot" }, stateGlyph(event.verified ? "verified" : "unverified", 14)),
      h("div", { class: "tl-body" },
        h("p", { class: "tl-title" }, event.title, event.verified ? null : tag("Not verified", "med")),
        event.detail ? h("p", { class: "tl-detail" }, event.detail) : null,
        h("p", { class: "tl-source" }, [KIND_LABELS[event.kind] || "Event", event.source].filter(Boolean).join(", source: ")))));
  }
  if (!placed) list.append(h("li", { class: "tl-marker" }, h("span", null, marker.label)));
  return list;
}

export function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
  const area = h("textarea", { class: "sr-only", "aria-hidden": "true" });
  area.value = text;
  document.body.append(area);
  area.select();
  try { document.execCommand("copy"); } finally { area.remove(); }
  return Promise.resolve();
}

export { append };
