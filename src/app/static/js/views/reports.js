// Reports: choose a report, see exactly what it contains, then download it.
import { h, mount } from "../dom.js";
import { api, download } from "../api.js";
import { icon } from "../icons.js";
import { pageHead, btn, loadInto, loading, sevTag, statusTag, fmtDate, plural, shortName, toast, todayIso } from "../ui.js";

function downloadButton(label, path, primary) {
  const text = h("span", null, label);
  const mark = h("span", { class: "btn-ico" }, icon("download", 16));
  const el = h("button", { type: "button", class: `btn ${primary ? "primary" : "default"} dl`, onclick: async () => {
    if (el.disabled) return;
    el.disabled = true;
    el.classList.add("busy");
    text.textContent = "Preparing";
    try {
      const name = await download(path);
      el.classList.remove("busy");
      el.classList.add("done");
      mount(mark, icon("check", 16));
      text.textContent = "Downloaded";
      toast(`Saved ${name}`);
      setTimeout(() => { el.classList.remove("done"); mount(mark, icon("download", 16)); text.textContent = label; el.disabled = false; }, 2200);
    } catch (err) {
      el.classList.remove("busy");
      text.textContent = label;
      el.disabled = false;
      toast(err.message, "error");
    }
  } }, mark, text);
  return el;
}

function framePreview(src, title) {
  const frame = h("iframe", { src, title, loading: "lazy" });
  const wrap = h("div", { class: "paper loadingframe" }, loading("Loading preview"), frame);
  frame.addEventListener("load", () => wrap.classList.remove("loadingframe"));
  return wrap;
}

function tablePreview(columns, rows, totalColumns, noun) {
  const shown = rows.slice(0, 8);
  return h("div", { class: "paper sheetprev" },
    rows.length ? h("table", { class: "grid compact" },
      h("thead", null, h("tr", null, columns.map((c) => h("th", null, c.label)))),
      h("tbody", null, shown.map((row) => h("tr", null, columns.map((c) => h("td", null, c.cell(row)))))))
      : h("p", { class: "quiet pad" }, `There are no ${noun} to export yet.`),
    h("p", { class: "note pad" }, rows.length > shown.length ? `Showing the first ${shown.length} of ${rows.length} rows. ` : `${plural(rows.length, "row")}. `,
      `The file has ${totalColumns} columns, including the ${columns.length} shown here.`));
}

function buildReports({ overview, cases, findings, tasks }) {
  const scan = overview.scan;
  const openFindings = findings.filter((f) => f.status !== "Resolved").length;
  const list = [{
    key: "summary", glyph: "doc", title: "Identity security summary", format: "PDF or print",
    desc: "Posture, what to do first, what is not verified and the open findings. Written for clinic leadership.",
    facts: [["Posture", scan ? (scan.score === null ? "No score, incomplete scan" : `${scan.score} of 100, grade ${scan.grade}`) : "No scan yet"],
      ["Open findings", String(openFindings)], ["Report date", fmtDate(todayIso())]],
    preview: () => framePreview("/reports/executive?embed=1", "Preview of the identity security summary"),
    actions: () => [downloadButton("Download PDF", "/reports/executive.pdf", true), btn("Open print view", { href: "/reports/executive", target: "_blank", glyph: "external" })],
  }];
  for (const c of cases) {
    list.push({
      key: `case-${c.id}`, glyph: "findings", title: `Investigation report ${c.case_key}`, format: "PDF, print or data file",
      desc: "Evidence with its verification state, the checklist, timeline and tasks. Suitable for the case file.",
      facts: [["Subject", c.subject_name || c.subject_sam], ["Verifications outstanding", String(c.open_checks)], ["Open tasks", String(c.open_tasks)]],
      preview: () => framePreview(`/reports/case/${c.id}?embed=1`, `Preview of the investigation report ${c.case_key}`),
      actions: () => [downloadButton("Download PDF", `/reports/case/${c.id}.pdf`, true), btn("Open print view", { href: `/reports/case/${c.id}`, target: "_blank", glyph: "external" }),
        downloadButton("Data file (JSON)", `/reports/case/${c.id}.json`, false)],
    });
  }
  list.push({
    key: "findings", glyph: "table", title: "Findings register", format: "Spreadsheet (CSV)",
    desc: "Every finding with its risk, control mapping and recommended action. Opens in Excel.",
    facts: [["Rows", String(findings.length)], ["Columns", "14"], ["Scan", scan ? fmtDate(scan.scanned_at) : "None"]],
    preview: () => tablePreview([
      { label: "Finding", cell: (f) => f.finding_id }, { label: "Account", cell: (f) => f.target }, { label: "Title", cell: (f) => f.title },
      { label: "Severity", cell: (f) => sevTag(f.severity) }, { label: "Risk score", cell: (f) => (f.risk_score === null ? "n/a" : f.risk_score) }, { label: "Status", cell: (f) => statusTag(f.status) }],
      findings, 14, "findings"),
    actions: () => [downloadButton("Download CSV", "/reports/findings.csv", true)],
  }, {
    key: "tasks", glyph: "table", title: "Work queue export", format: "Spreadsheet (CSV)",
    desc: "Every task with its owner, due date and linked finding or investigation.",
    facts: [["Rows", String(tasks.length)], ["Columns", "10"], ["Open", String(tasks.filter((t) => t.status !== "Done").length)]],
    preview: () => tablePreview([
      { label: "Task", cell: (t) => t.id }, { label: "Title", cell: (t) => t.title }, { label: "Status", cell: (t) => statusTag(t.status) },
      { label: "Priority", cell: (t) => t.priority }, { label: "Owner", cell: (t) => (t.assignee ? shortName(t.assignee) : "Unassigned") }, { label: "Due", cell: (t) => (t.due_date ? fmtDate(t.due_date) : "") }],
      tasks, 10, "tasks"),
    actions: () => [downloadButton("Download CSV", "/reports/tasks.csv", true)],
  });
  return list;
}

export function render(root, ctx, params, alive) {
  const page = h("div", { class: "page wide reports" });
  root.append(page);
  let reports = null, selected = params[0] || null;
  const nav = h("ul", { class: "rep-list" });
  const pane = h("section", { class: "rep-pane", "aria-live": "polite" });

  function draw() {
    const report = reports.find((r) => r.key === selected) || reports[0];
    mount(nav, reports.map((r) => h("li", null, h("a", { href: `#/reports/${r.key}`, "aria-current": r === report ? "true" : null },
      h("span", { class: "rep-ico" }, icon(r.glyph, 18)), h("span", { class: "rep-text" }, h("strong", null, r.title), h("span", null, r.format)), icon("chevronRight", 14)))));
    mount(pane,
      h("header", { class: "rep-head" },
        h("div", null, h("h2", { tabindex: "-1" }, report.title), h("p", { class: "lead" }, report.desc)),
        h("div", { class: "rep-actions" }, report.actions())),
      h("dl", { class: "facts" }, report.facts.map(([k, v]) => h("div", null, h("dt", null, k), h("dd", null, v)))),
      h("div", { class: "rep-preview" }, h("p", { class: "preview-label" }, icon("doc", 14), "Preview"), report.preview()));
  }

  page.append(pageHead("Reports", "Preview a report before you download it. Downloads are recorded in the activity log."));
  const body = h("div");
  page.append(body);
  loadInto(body, alive, async () => {
    const [overview, cases, findings, tasks] = await Promise.all([api("/api/overview"), api("/api/cases"), api("/api/findings"), api("/api/tasks")]);
    return { overview, cases: cases.items, findings: findings.items, tasks: tasks.items };
  }, (data) => {
    reports = buildReports(data);
    body.append(h("div", { class: "rep-grid" }, h("nav", { "aria-label": "Available reports" }, nav), pane));
    draw();
  });

  return { update(next) { if (!reports) return false; selected = next[0] || null; draw(); return true; } };
}
