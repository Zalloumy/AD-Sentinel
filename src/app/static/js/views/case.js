// Offboarding investigation workspace: a fixed case header and five focused tabs.
import { h, mount } from "../dom.js";
import { api, download } from "../api.js";
import { icon, stateGlyph } from "../icons.js";
import { btn, seg, avatar, tag, sevTag, statusTag, stateMark, stateLegend, cite, kv, section, emptyState, loadInto, backLink, timeline, field, showFieldErrors,
  fmtDate, fmtDay, fmtDateTime, dayDiff, dueInfo, plural, shortName, toast, prioTag, STATE_LABELS } from "../ui.js";
import { newTask } from "./taskform.js";

const TABS = ["summary", "evidence", "checklist", "timeline", "tasks"];
const TAB_LABELS = { summary: "Summary", evidence: "Evidence", checklist: "Checklist", timeline: "Timeline", tasks: "Tasks" };
const CONFIRMED = new Set(["verified", "observed"]);
const CHECK_CHOICES = [{ value: "verified", label: "Verified" }, { value: "not_verified", label: "Not confirmed" }, { value: "unknown", label: "Not checked" }];

export function render(root, ctx, params, alive) {
  const caseId = params[0];
  const state = { kase: null, tab: TABS.includes(params[1]) ? params[1] : "summary", evFilter: "all", flash: null, editing: null, brief: null };
  const page = h("div", { class: "page wide case" });
  root.append(page);
  const head = h("div", { class: "case-top" });
  const tabs = h("nav", { class: "tabs", "aria-label": "Investigation sections" });
  const panel = h("div", { class: "tabpanel" });

  const href = (tab) => `#/case/${caseId}${tab === "summary" ? "" : `/${tab}`}`;
  const required = () => state.kase.checks.filter((c) => c.required);
  const verifiedCount = () => required().filter((c) => c.state === "verified").length;

  // -------------------------------------------------------------- header
  function drawHead() {
    const k = state.kase;
    const name = k.subject_name || k.subject_sam;
    const req = required();
    const done = verifiedCount();
    const pdf = btn("Download report", { kind: "primary", glyph: "download", onclick: async () => {
      pdf.disabled = true;
      try { toast(`Saved ${await download(`/reports/case/${k.id}.pdf`)}`); } catch (err) { toast(err.message, "error"); } finally { pdf.disabled = false; }
    } });
    const enabledDays = k.hr_separation_date && k.subject_enabled ? dayDiff(k.hr_separation_date, k.updated_at) : null;
    mount(head, backLink("Work queue", "#/queue"),
      h("header", { class: "case-head" },
        h("div", null, h("p", { class: "kicker" }, `Offboarding investigation ${k.case_key}`, statusTag(k.status)), h("h1", { class: "page-title", tabindex: "-1" }, k.title)),
        h("div", { class: "page-actions" }, btn("Ask the analyst", { href: `#/analyst/case/${k.id}`, glyph: "analyst" }), btn("Print view", { href: `/reports/case/${k.id}`, target: "_blank", glyph: "external" }), pdf)),
      h("div", { class: "case-strip" },
        h("a", { class: "person", href: `#/identities/${encodeURIComponent(k.subject_sam)}` }, avatar(name, "lg"),
          h("span", null, h("strong", null, name), h("span", { class: "quiet" }, [k.subject_title, k.subject_department].filter(Boolean).join(", ")))),
        h("div", { class: "fact" }, h("span", { class: "label" }, "Left the clinic"), h("strong", null, k.hr_separation_date ? fmtDate(k.hr_separation_date) : "Not recorded"), h("span", { class: "quiet" }, "HR separation date")),
        h("div", { class: `fact${k.subject_enabled ? " bad" : ""}` }, h("span", { class: "label" }, "Directory account"),
          h("strong", null, k.subject_enabled ? "Still enabled" : "Disabled"), h("span", { class: "quiet" }, enabledDays === null ? "At the last scan" : "At the last scan, after separation")),
        h("div", { class: "fact" }, h("span", { class: "label" }, "Opened"), h("strong", null, fmtDate(k.opened_at)), h("span", { class: "quiet" }, `by ${shortName(k.opened_by)}`)),
        h("div", { class: "fact progress" }, h("span", { class: "label" }, "Required verifications"), h("strong", null, `${done} of ${req.length} verified`),
          h("span", { class: "segbar", role: "img", "aria-label": `${done} of ${req.length} required verifications are verified` }, req.map((c) => h("i", { class: `sg-${c.state}`, title: `${c.label}: ${STATE_LABELS[c.state]}` }))))));
  }

  function drawTabs() {
    const k = state.kase;
    const counts = { evidence: k.evidence.length, checklist: `${verifiedCount()} of ${required().length}`, timeline: k.timeline.length, tasks: k.tasks.filter((t) => t.status !== "Done").length };
    mount(tabs, TABS.map((tab) => h("a", { href: href(tab), "aria-current": state.tab === tab ? "page" : null, dataset: { tab } }, TAB_LABELS[tab], counts[tab] === undefined ? null : h("span", { class: "n" }, counts[tab]))));
  }

  function goEvidence(ref) {
    state.flash = ref;
    state.evFilter = "all";
    ctx.navigate(href("evidence"));
  }

  // -------------------------------------------------------------- summary
  function summaryTab() {
    const k = state.kase;
    const conflicts = k.evidence.filter((e) => e.state === "conflict");
    const outstanding = required().filter((c) => c.state !== "verified");
    const missing = k.evidence.filter((e) => e.state === "missing" || e.state === "unverified");
    const categories = [...new Set(k.evidence.map((e) => e.category))];
    const briefSlot = h("div", { class: "brief" });
    const drawBrief = () => {
      if (!state.brief) {
        mount(briefSlot, h("p", { class: "quiet" }, "A short reading of the evidence, with every statement tied to its source."),
          btn("Summarize the evidence", { glyph: "analyst", small: true, onclick: async (event) => {
            const el = event.currentTarget;
            el.disabled = true;
            el.lastChild.textContent = "Reading the evidence";
            try {
              state.brief = await api("/api/ai/explain", { method: "POST", body: { subject_type: "case", subject_id: String(k.id), focus: "summary", use_model: Boolean(ctx.aiStatus && ctx.aiStatus.state === "ready") } });
              drawBrief();
            } catch (err) { toast(err.message, "error"); el.disabled = false; el.lastChild.textContent = "Summarize the evidence"; }
          } }));
        return;
      }
      const b = state.brief;
      const model = b.source === "local_model";
      mount(briefSlot,
        h("p", { class: "msg-source" }, h("span", { class: "src-mark" }, model ? "AI" : icon("check", 12)), model ? `AI response from ${b.model}. Checked against the evidence.` : "Rule-based summary. No AI model was used."),
        h("p", { class: "brief-text" }, String(b.answer.headline).split(/\[([A-Z]\d{1,2})\]/g).map((part, i) => (i % 2 ? cite(part, goEvidence) : part))),
        b.model_requested && !model && b.fallback_reason && ctx.aiStatus && ctx.aiStatus.state === "ready" ? h("p", { class: "msg-notice" }, icon("info", 14), `The local model was not used. ${b.fallback_reason}`) : null,
        btn("Continue in AI Analyst", { href: `#/analyst/case/${k.id}`, small: true, glyph: "arrowRight", cls: "trail" }));
    };
    drawBrief();

    return h("div", { class: "case-grid" },
      h("div", { class: "case-main" },
        section("What is blocking closure", {},
          conflicts.length || outstanding.length ? null : h("p", { class: "quiet" }, "No conflicts and no outstanding verifications. Review the remaining tasks, then close the investigation."),
          conflicts.length ? h("div", { class: "block crit" }, h("h3", null, stateMark("conflict", { text: plural(conflicts.length, "conflict in the evidence", "conflicts in the evidence") })),
            h("ul", { class: "blocklist" }, conflicts.map((e) => h("li", null, h("div", null, h("strong", null, e.label), h("span", null, e.value), e.note ? h("span", { class: "quiet" }, e.note) : null), cite(e.ref, goEvidence))))) : null,
          outstanding.length ? h("div", { class: "block" }, h("h3", null, plural(outstanding.length, "required verification is outstanding", "required verifications are outstanding")),
            h("ul", { class: "blocklist" }, outstanding.map((c) => h("li", null, stateMark(c.state, { label: false }),
              h("div", null, h("strong", null, c.label), h("span", { class: "quiet" }, c.owner ? `Owner: ${shortName(c.owner)}` : "No owner"), c.note ? h("span", { class: "quiet" }, c.note) : null), cite(c.ref)))),
            btn(ctx.canEdit ? "Record verifications" : "Open the checklist", { href: href("checklist"), small: true, glyph: "arrowRight", cls: "trail" })) : null),
        missing.length ? section("Evidence still to collect", { count: missing.length },
          h("ul", { class: "blocklist plainlist" }, missing.map((e) => h("li", null, stateMark(e.state, { label: false }), h("div", null, h("strong", null, e.label), h("span", { class: "quiet" }, e.value)), cite(e.ref, goEvidence))))) : null),
      h("aside", { class: "case-side" },
        section("Case summary", {}, h("p", null, k.summary)),
        section("Analyst reading", {}, briefSlot),
        section("Evidence on file", { action: h("a", { class: "more", href: href("evidence") }, "All evidence", icon("chevronRight", 14)) },
          h("ul", { class: "coverage" }, categories.map((category) => {
            const items = k.evidence.filter((e) => e.category === category);
            const ok = items.filter((e) => CONFIRMED.has(e.state)).length;
            return h("li", null, h("span", null, category), h("span", { class: "segbar", "aria-hidden": "true" }, items.map((e) => h("i", { class: `sg-${e.state}`, title: `${e.label}: ${STATE_LABELS[e.state]}` }))),
              h("span", { class: "quiet" }, `${ok} of ${items.length} confirmed`));
          }))),
        k.findings.length ? section("Linked finding", {}, h("ul", { class: "rows compact" }, k.findings.map((f) => h("li", null, h("a", { href: `#/findings/${f.id}` },
          h("span", { class: "row-main" }, h("strong", null, f.title), h("span", { class: "meta" }, h("span", { class: "code" }, f.finding_id))), sevTag(f.severity), icon("chevronRight", 14)))))) : null));
  }

  // -------------------------------------------------------------- evidence
  function evidenceTab() {
    const k = state.kase;
    const groupOf = (e) => (e.state === "conflict" ? "conflict" : CONFIRMED.has(e.state) ? "confirmed" : "open");
    const count = (g) => k.evidence.filter((e) => g === "all" || groupOf(e) === g).length;
    const body = h("div", { class: "tablewrap" });
    const draw = () => {
      const shown = k.evidence.filter((e) => state.evFilter === "all" || groupOf(e) === state.evFilter);
      const categories = [...new Set(shown.map((e) => e.category))];
      mount(body, shown.length ? h("table", { class: "grid evidence" },
        h("thead", null, h("tr", null, h("th", null, "Ref"), h("th", null, "Evidence"), h("th", null, "What is on file"), h("th", null, "Source"), h("th", null, "State"))),
        categories.map((category) => h("tbody", null,
          h("tr", { class: "grouprow" }, h("th", { colspan: 5, scope: "rowgroup" }, category)),
          shown.filter((e) => e.category === category).map((e) => h("tr", { id: `ev-${e.ref}`, class: `st-${e.state}${state.flash === e.ref ? " hit" : ""}` },
            h("td", null, cite(e.ref)), h("td", null, h("strong", null, e.label)),
            h("td", null, e.value, e.note ? h("span", { class: "sub" }, e.note) : null),
            h("td", null, e.source, e.observed_at ? h("span", { class: "sub" }, fmtDate(e.observed_at)) : null),
            h("td", null, stateMark(e.state)))))))
        : emptyState("No evidence in this group", "Pick a different filter."));
      if (state.flash) {
        const row = body.querySelector(`#ev-${CSS.escape(state.flash)}`);
        if (row) requestAnimationFrame(() => row.scrollIntoView({ block: "center" }));
        state.flash = null;
      }
    };
    draw();
    return h("div", null,
      h("div", { class: "toolbar" }, seg([{ value: "all", label: "All", count: count("all") }, { value: "conflict", label: "Conflicting", count: count("conflict") },
        { value: "open", label: "Not confirmed", count: count("open") }, { value: "confirmed", label: "Confirmed", count: count("confirmed") }], state.evFilter, (v) => { state.evFilter = v; draw(); }, "Evidence state"),
        h("details", { class: "legendbox" }, h("summary", null, "What the marks mean"), stateLegend())),
      body);
  }

  // -------------------------------------------------------------- checklist
  function checkRow(check) {
    const k = state.kase;
    const editing = state.editing === check.id;
    const row = h("li", { class: `check st-${check.state}${editing ? " editing" : ""}`, id: `check-${check.ref}` });
    const info = h("div", { class: "check-main" },
      h("p", { class: "check-title" }, h("strong", null, check.label), cite(check.ref), check.required ? null : tag("Optional", "neutral")),
      h("p", { class: "quiet" }, check.description),
      h("p", { class: "check-meta" }, check.owner ? `Owner: ${shortName(check.owner)}` : "No owner",
        check.updated_at ? `. Updated ${fmtDate(check.updated_at)}${check.updated_by ? ` by ${shortName(check.updated_by)}` : ""}` : ". No update recorded"),
      check.note ? h("p", { class: "check-note" }, h("span", { class: "label" }, check.state === "verified" ? "Based on" : "Note"), check.note) : null);
    row.append(h("span", { class: "check-state" }, stateMark(check.state)), info);
    if (!ctx.canEdit) return row;
    if (!editing) {
      row.append(btn("Update", { small: true, onclick: () => { state.editing = check.id; drawPanel(); panel.querySelector(".check.editing textarea")?.focus(); } }));
      return row;
    }
    let choice = check.state;
    const note = h("textarea", { class: "input", rows: 2, maxlength: 500, placeholder: "For example: email from HR dated Nov 15, on file" }, check.note || "");
    const save = btn("Save", { kind: "primary", small: true, type: "submit" });
    const form = h("form", { class: "form checkform", novalidate: true, onsubmit: async (event) => {
      event.preventDefault();
      save.disabled = true;
      try {
        state.kase = await api(`/api/cases/${k.id}/checks/${check.id}`, { method: "PATCH", body: { state: choice, note: note.value || null } });
        state.editing = null;
        state.brief = null;
        toast(`${check.ref} recorded as ${STATE_LABELS[choice].toLowerCase()}`);
        drawHead(); drawTabs(); drawPanel();
        ctx.refreshCounts();
      } catch (err) {
        showFieldErrors(form, err.fields, err.message);
        if (err.fields && err.fields.note) note.focus();
      } finally { save.disabled = false; }
    } },
      h("div", { class: "field" }, h("span", { class: "label", id: `st-${check.id}` }, "Result"), seg(CHECK_CHOICES, choice, (v) => { choice = v; }, "Result")),
      field("What is this based on?", note, { name: "note", hint: "Required when you mark it verified. Name the record, the person and the date." }),
      h("p", { class: "formerr err", role: "alert" }),
      h("div", { class: "form-actions" }, save, btn("Cancel", { small: true, onclick: () => { state.editing = null; drawPanel(); } })));
    info.append(form);
    return row;
  }

  function checklistTab() {
    const req = required();
    const done = verifiedCount();
    return h("div", { class: "narrow" },
      h("p", { class: "lead" }, done === req.length ? "Every required verification is recorded as verified." : `${plural(req.length - done, "required verification")} still ${req.length - done === 1 ? "needs" : "need"} a recorded result. Verified means a person confirmed it and said what the confirmation is based on.`),
      ctx.canEdit ? null : h("p", { class: "note" }, icon("lock", 14), " Your role is read-only. An administrator records verification results."),
      h("ul", { class: "checks" }, state.kase.checks.map(checkRow)));
  }

  // -------------------------------------------------------------- timeline and tasks
  function timelineTab() {
    const k = state.kase;
    return h("div", { class: "narrow" },
      h("p", { class: "lead" }, "Everything recorded about this account, oldest first. Events that nobody has confirmed are marked."),
      k.timeline.length ? timeline(k.timeline, k.hr_separation_date ? { marker: { date: k.hr_separation_date, label: `Left the clinic, ${fmtDate(k.hr_separation_date)}` } } : {})
        : emptyState("No events recorded", "Events appear here as the scan and the team record them."));
  }

  async function refresh() {
    state.kase = await api(`/api/cases/${caseId}`);
    drawHead(); drawTabs(); drawPanel();
  }

  function tasksTab() {
    const k = state.kase;
    const add = ctx.canEdit ? btn("New task", { glyph: "plus", small: true, onclick: () => newTask(ctx, { link: { case_id: k.id, identity_sam: k.subject_sam }, linkText: k.case_key, onSaved: refresh }) }) : null;
    return h("div", { class: "narrow" },
      h("div", { class: "toolbar" }, h("p", { class: "lead" }, `${plural(k.tasks.filter((t) => t.status !== "Done").length, "open task")} for this investigation.`), h("div", { class: "toolbar-end" }, add)),
      k.tasks.length ? h("ul", { class: "rows" }, k.tasks.map((t) => { const due = dueInfo(t); return h("li", null, h("a", { href: `#/queue/${t.id}` },
        h("span", { class: "row-main" }, h("strong", null, t.title), h("span", { class: "meta" }, prioTag(t.priority), h("span", null, t.assignee ? shortName(t.assignee) : "Unassigned"))),
        statusTag(t.status), h("span", { class: `due ${due.tone}` }, due.text), icon("chevronRight", 14))); }))
        : emptyState("No tasks yet", "Create a task so each follow-up has an owner and a due date.", add ? null : undefined));
  }

  function drawPanel() {
    const builders = { summary: summaryTab, evidence: evidenceTab, checklist: checklistTab, timeline: timelineTab, tasks: tasksTab };
    panel.className = `tabpanel tab-${state.tab}`;
    mount(panel, builders[state.tab]());
  }

  loadInto(page, alive, () => api(`/api/cases/${encodeURIComponent(caseId || "0")}`), (kase) => {
    state.kase = kase;
    page.append(head, tabs, panel);
    drawHead(); drawTabs(); drawPanel();
  });

  return {
    update(next) {
      if (next[0] !== caseId || !state.kase) return false;
      state.tab = TABS.includes(next[1]) ? next[1] : "summary";
      state.editing = null;
      drawTabs(); drawPanel();
      return true;
    },
  };
}
