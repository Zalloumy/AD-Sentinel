// Security findings: a risk matrix to orient, filters to narrow, and a detail panel to investigate.
import { h, mount } from "../dom.js";
import { api } from "../api.js";
import { icon } from "../icons.js";
import { pageHead, btn, seg, selectBox, searchField, avatar, tag, sevTag, statusTag, kv, emptyState, loading, errorState, loadInto,
  openSheet, closeSheet, sheetOpen, fmtDate, plural, shortName, toast, SEVERITIES, field, showFieldErrors } from "../ui.js";
import { riskMatrix, riskBand } from "../charts.js";
import { newTask } from "./taskform.js";

const BAND_NAMES = { crit: "Critical", high: "High", med: "Medium", low: "Low" };

function pips(value, label) {
  return h("span", { class: "pips", role: "img", "aria-label": `${label} ${value} of 5` }, [1, 2, 3, 4, 5].map((i) => h("i", { class: i <= value ? "on" : "" })));
}

function readable(rationale) {
  return String(rationale || "").split(";").map((part) => part.trim().replace(/\bL=(\d)/g, "likelihood $1").replace(/\bI=(\d)/g, "impact $1")).filter(Boolean);
}

export function render(root, ctx, params, alive) {
  const state = { all: [], severity: "", area: "", status: "", cell: null, q: "", detail: null };
  const apply = (p) => {
    if (p[0] === "severity" && SEVERITIES.includes(p[1])) { state.severity = p[1]; state.detail = null; }
    else if (p[0] === "area" && p[1]) { state.area = p[1]; state.detail = null; }
    else state.detail = /^\d+$/.test(p[0] || "") ? Number(p[0]) : null;
  };
  apply(params);

  const page = h("div", { class: "page" });
  root.append(page);
  const sub = h("p", { class: "page-sub" });
  const body = h("div");
  page.append(pageHead("Security findings"), body);
  page.querySelector(".page-head > div").append(sub);
  let matrixSlot, tableSlot, summary, sevSeg, areaSelect, statusSelect, search;

  const open = () => state.all.filter((f) => f.status !== "Resolved");
  const matches = (f, skip) => (skip === "severity" || !state.severity || f.severity === state.severity)
    && (!state.area || f.category === state.area)
    && (state.status ? f.status === state.status : f.status !== "Resolved")
    && (skip === "cell" || !state.cell || `${f.likelihood}x${f.impact}` === state.cell)
    && (!state.q || [f.title, f.finding_id, f.target, f.category].some((v) => v && v.toLowerCase().includes(state.q.toLowerCase())));

  function draw() {
    const shown = state.all.filter((f) => matches(f));
    const pool = state.all.filter((f) => matches(f, "cell"));
    mount(matrixSlot, riskMatrix(pool, state.cell, (cell) => { state.cell = cell; draw(); }));
    const filtered = state.severity || state.area || state.status || state.cell || state.q;
    const total = open().length;
    const bits = [];
    if (state.cell) { const [l, i] = state.cell.split("x"); bits.push(`likelihood ${l}, impact ${i}`); }
    mount(summary, h("span", null, filtered ? `Showing ${shown.length} of ${total} open` : `${plural(total, "open finding")}`, bits.length ? ` at ${bits.join(", ")}` : ""),
      filtered ? btn("Clear filters", { small: true, kind: "subtle", onclick: clearFilters }) : null);
    if (!shown.length) {
      mount(tableSlot, emptyState("No findings match these filters", "Clear a filter to see more.", btn("Clear filters", { onclick: clearFilters })));
      return;
    }
    mount(tableSlot, h("table", { class: "grid findings" },
      h("thead", null, h("tr", null, h("th", null, "Finding"), h("th", null, "Account"), h("th", null, "Severity"), h("th", { class: "num" }, "Risk"), h("th", null, "Status"), h("th", { class: "chev" }, h("span", { class: "sr-only" }, "Open")))),
      h("tbody", null, shown.map((f) => {
        const href = `#/findings/${f.id}`;
        return h("tr", { class: "rowlink", "aria-current": state.detail === f.id ? "true" : null, onclick: (event) => { if (!event.target.closest("a")) ctx.navigate(href); } },
          h("td", null, h("a", { class: "ftitle", href }, h("strong", null, f.title)), h("span", { class: "meta" }, h("span", { class: "code" }, f.finding_id), h("span", null, f.category))),
          h("td", null, f.target),
          h("td", null, sevTag(f.severity)),
          h("td", { class: "num" }, f.risk_score === null ? h("span", { class: "quiet" }, "n/a")
            : h("span", { class: `riskpill band-${riskBand(f.risk_score)}`, title: `Likelihood ${f.likelihood} x impact ${f.impact}` }, h("strong", null, f.risk_score), " / 25")),
          h("td", null, statusTag(f.status)),
          h("td", { class: "chev" }, icon("chevronRight", 14)));
      }))));
  }

  function clearFilters() {
    Object.assign(state, { severity: "", area: "", status: "", cell: null, q: "" });
    sevSeg.set("");
    areaSelect.value = "";
    statusSelect.value = "";
    search.input.value = "";
    draw();
  }

  async function reload() {
    state.all = (await api("/api/findings")).items;
    sub.textContent = `${plural(open().length, "open finding")}, ranked by contextual risk`;
    draw();
    ctx.refreshCounts();
  }

  // -------------------------------------------------------------- detail panel
  async function showDetail() {
    if (!state.detail) { if (sheetOpen()) closeSheet(true); draw(); return; }
    const id = state.detail;
    const slot = h("div", null, loading("Loading finding"));
    openSheet({ title: "Finding", body: slot, wide: true, onClose: () => { state.detail = null; ctx.navigate("#/findings"); } });
    let f;
    try { f = await api(`/api/findings/${id}`); } catch (err) {
      mount(slot, errorState(err.status === 404 ? "This finding is not in the register." : err.message));
      return;
    }
    if (!alive() || state.detail !== id) return;
    drawDetail(slot, f);
    draw();
  }

  function drawDetail(slot, f) {
    const panel = slot.closest(".sheet");
    panel.querySelector("#sheet-title").textContent = f.title;
    const head = panel.querySelector(".sheet-head > div");
    head.querySelector(".kicker")?.remove();
    head.prepend(h("p", { class: "kicker" }, h("span", { class: "code" }, f.finding_id), f.category));
    const person = f.identity;
    const band = f.risk_score === null ? null : riskBand(f.risk_score);
    const noteInput = h("input", { class: "input", maxlength: 500, value: f.status_note || "", placeholder: "Optional note, for example the ticket number" });
    const statusBox = h("select", { class: "select" }, ctx.session.options.finding_statuses.map((s) => h("option", { value: s, selected: s === f.status }, s)));
    const save = btn("Save status", { type: "submit", small: true });
    const trackForm = ctx.canEdit ? h("form", { class: "form inline", onsubmit: async (event) => {
      event.preventDefault();
      save.disabled = true;
      try {
        await api(`/api/findings/${f.id}`, { method: "PATCH", body: { status: statusBox.value, note: noteInput.value || null } });
        toast(`Status set to ${statusBox.value.toLowerCase()}`);
        await reload();
        drawDetail(slot, await api(`/api/findings/${f.id}`));
      } catch (err) { showFieldErrors(trackForm, err.fields, err.message); } finally { save.disabled = false; }
    } }, h("div", { class: "form-row" }, field("Status", statusBox, { name: "status" }), field("Note", noteInput, { name: "note" })),
      h("p", { class: "formerr err", role: "alert" }), save) : kv([["Status", statusTag(f.status)], f.status_note ? ["Note", f.status_note] : null]);

    mount(slot,
      h("div", { class: "fd-top" }, sevTag(f.severity), statusTag(f.status),
        person ? h("a", { class: "person sm", href: `#/identities/${encodeURIComponent(person.sam)}` }, avatar(person.display_name || person.sam, "sm"),
          h("span", null, h("strong", null, person.display_name || person.sam), h("span", { class: "quiet" }, [person.title, person.enabled ? "enabled" : "disabled"].filter(Boolean).join(", "))))
          : h("span", { class: "quiet" }, `Applies to ${f.target}`)),
      h("section", { class: "fd-sec" }, h("h3", null, "What the scan found"), h("p", null, f.description || f.title),
        h("p", { class: "note" }, `First seen ${fmtDate(f.first_seen)}. Last seen ${fmtDate(f.last_seen)}.`)),
      h("section", { class: "fd-sec" }, h("h3", null, "Why it is rated this way"),
        f.risk_score === null ? h("p", { class: "quiet" }, "The scan did not supply a contextual risk score for this finding.")
          : h("div", { class: "rating" },
              h("div", null, h("span", { class: "label" }, "Likelihood"), pips(f.likelihood, "Likelihood"), h("strong", null, f.likelihood)),
              h("span", { class: "op", "aria-hidden": "true" }, "x"),
              h("div", null, h("span", { class: "label" }, "Impact"), pips(f.impact, "Impact"), h("strong", null, f.impact)),
              h("span", { class: "op", "aria-hidden": "true" }, "="),
              h("div", null, h("span", { class: "label" }, "Contextual risk"), h("span", { class: `riskpill band-${band}` }, h("strong", null, f.risk_score), " / 25"), h("strong", null, BAND_NAMES[band]))),
        readable(f.rationale).length ? h("ul", { class: "plain" }, readable(f.rationale).map((line) => h("li", null, line))) : null,
        f.risk_estimated ? h("p", { class: "note" }, "This score is the catalog baseline. The scan did not record account-specific context, so treat it as an estimate.") : null),
      h("section", { class: "fd-sec" }, h("h3", null, "Recommended action"), h("p", null, f.recommendation || "No recommendation is recorded for this finding."),
        h("p", { class: "note" }, icon("lock", 14), " A person makes this change after approval. AD-Sentinel never changes the directory.")),
      h("section", { class: "fd-sec" }, h("h3", null, "Control mapping"),
        kv([["HIPAA Security Rule", f.hipaa ? h("ul", { class: "plain tight" }, f.hipaa.split(";").map((c) => h("li", null, c.trim()))) : null],
          ["PCI DSS", f.pcidss ? h("ul", { class: "plain tight" }, f.pcidss.split(";").map((c) => h("li", null, c.trim()))) : null],
          ["Threat type", f.stride], ["Affects", f.cia]]),
        h("p", { class: "note" }, "A technical check mapped to controls. It is not a compliance determination.")),
      h("section", { class: "fd-sec" }, h("h3", null, "Tracking"), trackForm,
        h("h4", null, "Follow-up tasks"),
        f.tasks.length ? h("ul", { class: "rows compact" }, f.tasks.map((t) => h("li", null, h("a", { href: `#/queue/${t.id}`, onclick: () => closeSheet(true) },
          h("span", { class: "row-main" }, h("strong", null, t.title), h("span", { class: "meta" }, h("span", null, t.assignee ? shortName(t.assignee) : "Unassigned"))), statusTag(t.status), icon("chevronRight", 14)))))
          : h("p", { class: "quiet" }, "No task has been created for this finding yet."),
        h("div", { class: "fd-actions" },
          ctx.canEdit ? btn("Create task", { glyph: "plus", small: true, onclick: () => newTask(ctx, {
            title: `Follow up ${f.finding_id} on ${f.target}`, detail: f.recommendation || "", priority: f.severity === "Critical" ? "Urgent" : f.severity === "High" ? "High" : "Normal",
            link: { finding_id: f.id, ...(person ? { identity_sam: person.sam } : {}) }, linkText: `${f.finding_id} on ${f.target}`, onSaved: () => showDetail() }) }) : null,
          btn("Ask the analyst", { glyph: "analyst", small: true, href: `#/analyst/finding/${f.id}`, onclick: () => closeSheet(true) }))));
  }

  // -------------------------------------------------------------- first paint
  loadInto(body, alive, () => api("/api/findings"), (data) => {
    state.all = data.items;
    sub.textContent = `${plural(open().length, "open finding")}, ranked by contextual risk`;
    const count = (sev) => open().filter((f) => !sev || f.severity === sev).length;
    sevSeg = seg([{ value: "", label: "All", count: count("") }, ...SEVERITIES.map((s) => ({ value: s, label: s, count: count(s) }))], state.severity, (v) => { state.severity = v; draw(); }, "Severity");
    const areasList = [...new Set(state.all.map((f) => f.category))].sort();
    areaSelect = selectBox([["", "Any area"], ...areasList], state.area, (v) => { state.area = v; draw(); }, "Area");
    statusSelect = selectBox([["", "Open findings"], ...ctx.session.options.finding_statuses], "", (v) => { state.status = v; draw(); }, "Status");
    search = searchField("Filter by finding or account", (q) => { state.q = q; draw(); });
    matrixSlot = h("div", { class: "matrix-slot" });
    tableSlot = h("div", { class: "tablewrap" });
    summary = h("div", { class: "filter-summary", "aria-live": "polite" });
    body.append(h("div", { class: "find-top" }, matrixSlot,
      h("div", { class: "find-filters" }, h("h2", null, "Where the risk sits"),
        h("p", { class: "lead" }, "Each finding is placed by how likely it is to be used and what it would expose. Select a cell to see what is there."),
        sevSeg, h("div", { class: "toolbar-end" }, search, areaSelect, statusSelect), summary)),
      tableSlot);
    draw();
    if (state.detail) showDetail();
  });

  return {
    update(next) {
      const before = state.detail;
      apply(next);
      if (!sevSeg) return true;
      sevSeg.set(state.severity);
      areaSelect.value = state.area;
      if (state.detail !== before || (state.detail && !sheetOpen())) showDetail(); else draw();
      return true;
    },
    destroy() { closeSheet(true); },
  };
}
