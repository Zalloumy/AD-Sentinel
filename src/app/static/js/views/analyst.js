// AI Analyst: pick a subject, ask short questions, and check every statement against the evidence beside it.
import { h, mount } from "../dom.js";
import { api } from "../api.js";
import { icon, stateGlyph } from "../icons.js";
import { pageHead, btn, iconBtn, seg, searchField, avatar, sevTag, stateMark, cite, emptyState, errorState, loading, copyText, toast, plural, STATE_LABELS } from "../ui.js";

const KIND_NAMES = { posture: "Security posture", case: "Investigation", finding: "Finding", identity: "Account" };
const CONFIRMED = new Set(["verified", "observed"]);
const PANEL_KEY = "ad-sentinel-evidence-panel";
const STATE_PREFIX = /^(Verified|Observed by scan|Not verified|No evidence on file|Unknown|Conflicting) - /;

function panelPref() {
  try { return localStorage.getItem(PANEL_KEY) !== "closed"; } catch (err) { return true; }
}
function savePanelPref(open) {
  try { localStorage.setItem(PANEL_KEY, open ? "open" : "closed"); } catch (err) { /* preference only */ }
}

export function render(root, ctx, params, alive) {
  const state = { subject: null, lists: null, evidence: [], evFilter: "all", panel: panelPref() && window.innerWidth > 1180, pending: null, suggested: [], filter: "", useModel: true, seq: 0 };
  const page = h("div", { class: "page wide analyst" });
  root.append(page);

  const sourceLink = h("a", { class: "sourcepill", href: "#/settings/ai" });
  const contextList = h("div", { class: "ctx-list" });
  const subjectHead = h("div", { class: "an-subject" });
  const messages = h("div", { class: "messages", role: "log", "aria-live": "polite", "aria-label": "Conversation" });
  const suggest = h("div", { class: "suggest", role: "group", "aria-label": "Suggested questions" });
  const input = h("textarea", { class: "input", rows: 1, maxlength: 400, placeholder: "Ask about this subject", "aria-label": "Ask a question" });
  const sendBtn = h("button", { type: "submit", class: "send", "aria-label": "Send question", title: "Send" }, icon("send", 18));
  const composerNote = h("p", { class: "composer-note" });
  const evList = h("ul", { class: "evlist" });
  const evHead = h("div", { class: "ev-head" });
  const evidencePane = h("aside", { class: "an-evidence", "aria-label": "Evidence" }, evHead, evList);
  const grid = h("div", { class: "an-grid" });

  const modelReady = () => ctx.aiStatus && ctx.aiStatus.state === "ready";

  function drawSource() {
    const status = ctx.aiStatus || { state: "off" };
    const ready = status.state === "ready";
    sourceLink.className = `sourcepill ${ready ? "ready" : ""}`;
    mount(sourceLink, h("i", { "aria-hidden": "true" }),
      ready ? `Local model ${status.model} is ready` : status.state === "off" ? "Rule-based answers. No AI model in use." : "Local model unavailable. Rule-based answers.",
      icon("chevronRight", 14));
    mount(composerNote, ready
      ? [h("label", { class: "optcheck" }, h("input", { type: "checkbox", checked: state.useModel, onchange: (event) => { state.useModel = event.target.checked; } }), `Use the local model (${status.model})`),
         h("span", null, "Its statements are checked against the evidence before they are shown.")]
      : h("span", null, "Built-in rules answer from the evidence. Typed questions are matched to a topic."));
  }

  // -------------------------------------------------------------- subject picker
  function subjectHref(type, id) { return `#/analyst/${type}${id === null || id === undefined ? "" : `/${encodeURIComponent(id)}`}`; }

  function drawContext() {
    if (!state.lists) return;
    const term = state.filter.toLowerCase();
    const hit = (...values) => !term || values.some((v) => v && String(v).toLowerCase().includes(term));
    const current = state.subject || {};
    const item = (type, id, lead, primary, secondary) => h("li", null, h("a", { href: subjectHref(type, id), "aria-current": current.type === type && String(current.id ?? "") === String(id ?? "") ? "true" : null,
      onclick: () => page.classList.remove("ctx-open") }, lead, h("span", { class: "ctx-text" }, h("strong", null, primary), secondary ? h("span", null, secondary) : null)));
    const group = (title, rows) => rows.length ? h("div", { class: "ctx-group" }, h("h3", null, title), h("ul", null, rows)) : null;
    const { cases, findings, people } = state.lists;
    const nodes = [
      hit("posture overall security") ? group("Overall", [item("posture", null, icon("overview", 16), "Security posture", "Latest scan, all accounts")]) : null,
      group("Investigations", cases.filter((c) => hit(c.case_key, c.title, c.subject_name)).map((c) => item("case", c.id, icon("findings", 16), c.case_key, c.title))),
      group("Findings", findings.filter((f) => hit(f.finding_id, f.title, f.target)).map((f) => item("finding", f.id, h("span", { class: "ctx-sev" }, sevTag(f.severity).firstChild), `${f.finding_id} on ${f.target}`, f.title))),
      group("People and accounts", people.filter((p) => hit(p.display_name, p.sam, p.title)).map((p) => item("identity", p.sam, avatar(p.display_name || p.sam, "xs"), p.display_name || p.sam,
        p.open_findings ? plural(p.open_findings, "open finding") : p.title || p.account_type))),
    ].filter(Boolean);
    mount(contextList, nodes.length ? nodes : h("p", { class: "quiet pad" }, `Nothing matches "${state.filter}".`));
  }

  function describeSubject(type, id) {
    const lists = state.lists;
    if (type === "case") { const c = lists.cases.find((x) => String(x.id) === String(id)); return c ? { title: `${c.case_key}: ${c.title}`, href: `#/case/${c.id}`, link: "Open investigation" } : null; }
    if (type === "finding") { const f = lists.findings.find((x) => String(x.id) === String(id)); return f ? { title: `${f.finding_id} on ${f.target}: ${f.title}`, href: `#/findings/${f.id}`, link: "Open finding" } : null; }
    if (type === "identity") { const p = lists.people.find((x) => x.sam === id); return p ? { title: `${p.display_name || p.sam} (${p.sam})`, href: `#/identities/${encodeURIComponent(p.sam)}`, link: "Open profile" } : null; }
    return { title: "Overall security posture", href: "#/overview", link: "Open overview" };
  }

  // -------------------------------------------------------------- evidence panel
  function setPanel(open, remember = true) {
    state.panel = open;
    grid.classList.toggle("ev-open", open);
    const toggle = subjectHead.querySelector(".ev-toggle");
    if (toggle) toggle.setAttribute("aria-expanded", String(open));
    if (remember) savePanelPref(open);
  }

  function drawEvidence() {
    const items = state.evidence;
    const confirmed = items.filter((i) => CONFIRMED.has(i.state)).length;
    mount(evHead, h("div", { class: "ev-title" }, h("h2", null, "Evidence", h("span", { class: "n" }, items.length)), iconBtn("close", "Hide evidence", () => setPanel(false))),
      seg([{ value: "all", label: "All", count: items.length }, { value: "confirmed", label: "Confirmed", count: confirmed }, { value: "open", label: "Open", count: items.length - confirmed }],
        state.evFilter, (v) => { state.evFilter = v; drawEvidence(); }, "Evidence state"));
    const shown = items.filter((i) => state.evFilter === "all" || (state.evFilter === "confirmed") === CONFIRMED.has(i.state));
    mount(evList, shown.length ? shown.map((i) => h("li", { id: `ev-${i.ref}`, class: `st-${i.state}` },
      h("div", { class: "ev-top" }, cite(i.ref), stateMark(i.state)),
      h("p", { class: "ev-label" }, i.label), i.value ? h("p", { class: "ev-value" }, i.value) : null, h("p", { class: "ev-source" }, `Source: ${i.source}`)))
      : h("li", { class: "quiet pad" }, "No evidence in this group."));
  }

  function showEvidence(ref) {
    if (state.evFilter !== "all") { state.evFilter = "all"; drawEvidence(); }
    setPanel(true, false);
    const row = evList.querySelector(`#ev-${CSS.escape(ref)}`);
    if (!row) return;
    evList.querySelectorAll(".hit").forEach((el) => el.classList.remove("hit"));
    row.classList.add("hit");
    row.scrollIntoView({ block: "center", behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }

  // -------------------------------------------------------------- messages
  function withCitations(text) {
    return String(text).split(/\[([A-Z]\d{1,2})\]/g).map((part, i) => (i % 2 ? cite(part, showEvidence) : part));
  }

  function pointNode(point, result, ordered) {
    const byRef = new Map(result.evidence.map((e) => [e.ref, e]));
    const single = point.refs.length === 1 ? byRef.get(point.refs[0]) : null;
    const chips = point.refs.length ? h("span", { class: "cites" }, point.refs.map((r) => cite(r, showEvidence))) : null;
    if (single && result.source === "rules" && STATE_PREFIX.test(point.text) || (single && result.source === "rules" && point.text.startsWith(single.label))) {
      return h("li", { class: `pt st-${single.state}` }, h("span", { class: "pt-mark", title: STATE_LABELS[single.state] }, stateGlyph(single.state, 16), h("span", { class: "sr-only" }, `${STATE_LABELS[single.state]}: `)),
        h("span", { class: "pt-text" }, h("strong", null, single.label), single.value ? h("span", null, single.value) : null), chips);
    }
    const state0 = point.refs.map((r) => byRef.get(r)).filter(Boolean)[0];
    return h("li", { class: "pt" }, ordered ? null : h("span", { class: "pt-mark" }, state0 ? stateGlyph(state0.state, 16) : null), h("span", { class: "pt-text" }, h("span", null, point.text)), chips);
  }

  function answerText(result) {
    const a = result.answer;
    return [result.subject, "", a.headline, ...a.points.map((p) => `- ${p.text}${p.refs.length ? ` [${p.refs.join(", ")}]` : ""}`), "",
      result.source === "local_model" ? `AI response from the local model (${result.model}), checked against the evidence.` : "Rule-based answer. No AI model was used.",
      `Generated ${result.generated_at}`].join("\n");
  }

  function answerNode(result, asked) {
    const a = result.answer;
    const isModel = result.source === "local_model";
    const steps = a.focus === "next_steps";
    const list = a.points.length ? h(steps ? "ol" : "ul", { class: `points${steps ? " steps" : ""}` }, a.points.map((p) => pointNode(p, result, steps))) : null;
    const notices = [];
    if (asked.useModel && !isModel && result.fallback_reason) notices.push(h("p", { class: "msg-notice" }, icon("info", 14), `The local model was not used. ${result.fallback_reason}`));
    for (const note of result.notes || []) notices.push(h("p", { class: "msg-notice" }, icon("info", 14), note));
    const follow = a.focus === "summary" ? h("div", { class: "msg-follow" },
      a.more_open ? btn(`${plural(a.more_open, "more open item")}`, { small: true, kind: "subtle", onclick: () => ask({ focus: "unknown", label: "What else is not confirmed?" }) }) : null,
      a.counts.verified ? btn(`${plural(a.counts.verified, "confirmed fact")}`, { small: true, kind: "subtle", onclick: () => ask({ focus: "verified", label: "What is confirmed?" }) }) : null,
      a.counts.next_steps ? btn(`${plural(a.counts.next_steps, "next step")}`, { small: true, kind: "subtle", onclick: () => ask({ focus: "next_steps", label: "What should happen next?" }) }) : null) : null;
    return h("article", { class: `msg assistant ${isModel ? "from-model" : "from-rules"}` },
      h("p", { class: "msg-source" }, h("span", { class: "src-mark" }, isModel ? "AI" : icon("check", 12)),
        isModel ? `AI response from ${result.model}. Checked against the evidence.` : "Rule-based answer. No AI model was used.",
        isModel && result.elapsed_ms ? h("span", { class: "quiet" }, ` ${(result.elapsed_ms / 1000).toFixed(1)} s`) : null),
      h("p", { class: "msg-headline" }, withCitations(a.headline)),
      list, notices, follow,
      h("div", { class: "msg-actions" }, btn("Copy", { small: true, kind: "subtle", glyph: "copy", onclick: () => copyText(answerText(result)).then(() => toast("Answer copied")) })));
  }

  function scrollDown() { messages.scrollTop = messages.scrollHeight; }
  function scrollTo(node) { if (node && node.isConnected) messages.scrollTop = Math.max(0, node.offsetTop - 20); }

  async function ask({ focus = null, question = null, label = null, opening = false }) {
    if (!state.subject || state.pending) return;
    const mine = state.seq;
    const useModel = !opening && state.useModel && modelReady();
    const asked = opening ? null : h("div", { class: "msg user" }, h("p", null, label || question));
    if (asked) messages.append(asked);
    const controller = new AbortController();
    const waiting = h("div", { class: "msg assistant pending", role: "status" }, h("span", { class: "dots", "aria-hidden": "true" }, h("i"), h("i"), h("i")),
      h("span", null, useModel ? `Asking ${ctx.aiStatus.model}. This can take up to ${ctx.session.ai_timeout} seconds.` : "Reading the evidence"),
      useModel ? btn("Stop", { small: true, glyph: "stop", onclick: () => controller.abort() }) : null);
    messages.append(waiting);
    scrollDown();
    state.pending = controller;
    sendBtn.disabled = true;
    try {
      const result = await api("/api/ai/explain", { method: "POST", signal: controller.signal, body: {
        subject_type: state.subject.type, subject_id: state.subject.id === null ? null : String(state.subject.id),
        focus, question: question || (useModel ? label : null), use_model: useModel } });
      if (!alive() || mine !== state.seq) return;
      state.evidence = result.evidence;
      state.suggested = result.suggested || [];
      drawEvidence();
      drawSuggest();
      const toggle = subjectHead.querySelector(".ev-toggle .n");
      if (toggle) toggle.textContent = result.evidence.length;
      const answer = answerNode(result, { useModel });
      waiting.replaceWith(answer);
      scrollTo(asked || answer);
    } catch (err) {
      if (!alive() || mine !== state.seq) return;
      waiting.replaceWith(err.status === 0 && err.message === "Stopped."
        ? h("p", { class: "msg-notice standalone" }, icon("info", 14), "Stopped. Nothing was generated.")
        : h("div", { class: "msg assistant failed", role: "alert" }, h("p", null, err.status === 404 ? "This subject no longer exists. Pick another one." : err.message),
            btn("Try again", { small: true, glyph: "refresh", onclick: (event) => { event.currentTarget.closest(".msg").remove(); state.pending = null; ask({ focus, question, label, opening }); } })));
    } finally {
      if (mine === state.seq) { state.pending = null; sendBtn.disabled = false; }
    }
  }

  function drawSuggest() {
    mount(suggest, state.suggested.map((s) => h("button", { type: "button", class: "chipbtn", onclick: () => ask({ focus: s.focus, label: s.label }) }, s.label)));
  }

  // -------------------------------------------------------------- subject
  function setSubject(type, id) {
    if (state.pending) state.pending.abort();
    state.pending = null;
    state.seq += 1;
    const info = describeSubject(type, id);
    if (!info) {
      state.subject = null;
      mount(subjectHead);
      mount(messages, emptyState("That subject was not found", "It may have been resolved or removed by a newer scan. Pick another subject from the list."));
      mount(suggest);
      return;
    }
    state.subject = { type, id: type === "posture" ? null : id };
    state.evidence = [];
    state.evFilter = "all";
    mount(subjectHead,
      h("button", { type: "button", class: "btn sm ctx-btn", onclick: () => page.classList.toggle("ctx-open") }, icon("filter", 16), h("span", null, "Change subject")),
      h("div", { class: "an-title" }, h("p", { class: "kicker" }, KIND_NAMES[type]), h("h2", { tabindex: "-1" }, info.title)),
      h("div", { class: "an-tools" }, h("a", { class: "more", href: info.href }, info.link, icon("chevronRight", 14)),
        h("button", { type: "button", class: "btn sm ev-toggle", "aria-expanded": String(state.panel), onclick: () => setPanel(!state.panel) }, icon("panel", 16), h("span", null, "Evidence"), h("span", { class: "n" }, ""))));
    mount(messages);
    mount(suggest);
    mount(evList, h("li", null, loading("Loading evidence")));
    mount(evHead, h("div", { class: "ev-title" }, h("h2", null, "Evidence")));
    input.placeholder = type === "posture" ? "Ask about the overall posture" : `Ask about this ${KIND_NAMES[type].toLowerCase()}`;
    drawContext();
    ask({ focus: "summary", opening: true });
  }

  const form = h("form", { class: "composer", onsubmit: (event) => {
    event.preventDefault();
    const question = input.value.trim();
    if (!question || state.pending) return;
    input.value = "";
    input.style.height = "";
    ask({ question });
  } }, input, sendBtn);
  input.addEventListener("keydown", (event) => { if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); form.requestSubmit(); } });
  input.addEventListener("input", () => { input.style.height = ""; input.style.height = `${Math.min(input.scrollHeight, 132)}px`; });

  // -------------------------------------------------------------- first paint
  page.append(pageHead("AI Analyst", "Answers are built only from recorded evidence, and every statement points to it.", sourceLink));
  const holder = h("div", { class: "an-holder" }, loading("Loading subjects"));
  page.append(holder);
  const boot = async () => {
    try {
      const [cases, findings, people] = await Promise.all([api("/api/cases"), api("/api/findings"), api("/api/identities"), ctx.aiStatus ? null : ctx.refreshAiStatus()]);
      if (!alive()) return;
      state.lists = { cases: cases.items, findings: findings.items.filter((f) => f.status !== "Resolved"),
        people: [...people.items].sort((a, b) => (b.open_findings - a.open_findings) || (a.display_name || "").localeCompare(b.display_name || "")) };
    } catch (err) {
      if (alive() && err.status !== 401) mount(holder, errorState(err.message, () => { mount(holder, loading()); boot(); }));
      return;
    }
    grid.append(h("aside", { class: "an-context", "aria-label": "Subjects" }, searchField("Find a subject", (q) => { state.filter = q; drawContext(); }), contextList),
      h("section", { class: "an-thread", "aria-label": "Conversation" }, subjectHead, messages, h("div", { class: "an-bottom" }, suggest, form, composerNote)),
      evidencePane);
    mount(holder, grid);
    setPanel(state.panel, false);
    drawSource();
    setSubject(params[0] && KIND_NAMES[params[0]] ? params[0] : "posture", params[1] ?? null);
  };
  boot();

  return {
    update(next) {
      if (!state.lists) return false;
      setSubject(next[0] && KIND_NAMES[next[0]] ? next[0] : "posture", next[1] ?? null);
      drawSource();
      return true;
    },
    destroy() { if (state.pending) state.pending.abort(); },
  };
}
