// Settings and system status: appearance, scan data, AI model, protections, session, activity log.
import { h, mount } from "../dom.js";
import { api } from "../api.js";
import { icon } from "../icons.js";
import { getTheme, setTheme } from "../theme.js";
import { pageHead, btn, seg, searchField, tag, kv, section, loadInto, emptyState, banner, fmtDate, fmtDateTime, plural, toast } from "../ui.js";

const SECTIONS = [["appearance", "Appearance"], ["data", "Data and scan"], ["ai", "AI model"], ["protections", "Protections"], ["session", "Session"], ["activity", "Activity log"]];
const AI_STATE = {
  ready: ["Ready", "ok"], off: ["Turned off", "neutral"], unavailable: ["Not running", "med"], missing_model: ["Model not installed", "med"], blocked: ["Blocked", "crit"],
};
const ACTIONS = {
  SIGN_IN: "Signed in", DEMO_SIGN_IN: "Signed in with a demo link", SIGN_OUT: "Signed out", SIGN_IN_FAILED: "Failed sign-in", SIGN_IN_LOCKED: "Sign-in locked after failed attempts",
  TASK_CREATED: "Created a task", TASK_UPDATED: "Updated a task", TASK_COMMENT: "Added a note to a task", FINDING_STATUS: "Changed a finding's status",
  CASE_CHECK: "Updated a verification", AI_EXPLAIN: "Asked the analyst", SCAN_IMPORTED: "Imported a scan", REPORT_EXPORTED: "Downloaded a report",
  CSRF_REJECTED: "Blocked a request without a security token", RBAC_DENIED: "Blocked a change by a read-only role",
};

export function render(root, ctx, params, alive) {
  const page = h("div", { class: "page settings" });
  root.append(page);
  page.append(pageHead("Settings", "How this copy of AD-Sentinel is set up, and what it is and is not doing."));
  const body = h("div");
  page.append(body);

  const jump = (id) => { const el = page.querySelector(`#set-${id}`); if (el) { el.scrollIntoView({ block: "start" }); el.querySelector("h2")?.focus({ preventScroll: true }); } };

  loadInto(body, alive, async () => {
    const [system, overview, aiStatus, audit] = await Promise.all([api("/api/system"), api("/api/overview"), ctx.refreshAiStatus(),
      ctx.canEdit ? api("/api/audit") : Promise.resolve(null)]);
    return { system, overview, aiStatus, audit };
  }, (data) => {
    const content = h("div", { class: "set-content" });
    body.append(h("div", { class: "set-grid" },
      h("nav", { class: "set-nav", "aria-label": "Settings sections" }, h("ul", null, SECTIONS.map(([id, label]) => h("li", null, h("a", { href: `#/settings/${id}` }, label))))), content));
    content.append(appearance(), dataSection(data, ctx), aiSection(data, ctx), protections(data.system), session(data.system), activity(data.audit, ctx));
    content.querySelectorAll(".section h2").forEach((el) => el.setAttribute("tabindex", "-1"));
    if (params[0]) jump(params[0]);
  });

  return { update(next) { if (!page.querySelector(".set-content")) return false; if (next[0]) jump(next[0]); return true; } };
}

function appearance() {
  return section("Appearance", { id: "set-appearance" },
    h("div", { class: "set-row" }, h("div", null, h("strong", null, "Theme"), h("p", { class: "quiet" }, "System follows the light or dark setting of this computer.")),
      themeControl()));
}

function themeControl() {
  const control = seg([{ value: "light", label: "Light" }, { value: "dark", label: "Dark" }, { value: "system", label: "System" }], getTheme(), setTheme, "Theme");
  control.dataset.sentinelTheme = "";
  return control;
}

function dataSection({ system, overview }, ctx) {
  const scan = overview.scan;
  const importBtn = ctx.canEdit && system.import_available ? btn(system.demo ? "Reload the demo scan" : "Import the latest scan", { glyph: "refresh", onclick: async () => {
    importBtn.disabled = true;
    try {
      const result = await api("/api/import", { method: "POST", body: {} });
      toast(`Imported ${plural(result.findings, "finding")} for ${plural(result.identities, "account")}. Coverage: ${result.coverage.toLowerCase()}.`);
      ctx.refreshCounts();
      ctx.reload();
    } catch (err) { toast(err.message, "error"); } finally { importBtn.disabled = false; }
  } }) : null;
  if (!scan) {
    return section("Data and scan", { id: "set-data" }, emptyState("No scan has been imported yet",
      "Run Invoke-SentinelAssessment.ps1 on the domain controller. It reads the directory and writes a result file, which is imported here.", importBtn));
  }
  const coverageTone = scan.coverage === "Complete" ? "ok" : scan.score === null ? "crit" : "med";
  return section("Data and scan", { id: "set-data" },
    system.demo ? banner("info", "This is the synthetic demo.", "Every person, account and finding is made up. Nothing here comes from a real directory.") : null,
    kv([["Source", scan.source], ["Domain", scan.domain], ["Scanned", fmtDateTime(scan.scanned_at)], ["Imported", fmtDateTime(scan.imported_at)],
      ["Accounts read", `${scan.total_users}, ${scan.enabled_users} enabled`], ["Coverage", tag(scan.coverage, coverageTone)]]),
    (scan.coverage_notes || []).length ? h("ul", { class: "plain" }, scan.coverage_notes.map((n) => h("li", null, n))) : null,
    h("h3", null, "Checks in this scan"),
    h("table", { class: "grid compact" }, h("thead", null, h("tr", null, h("th", null, "Check"), h("th", null, "Result"), h("th", null, "Detail"))),
      h("tbody", null, scan.modules.map((m) => h("tr", null, h("td", null, m.name), h("td", null, tag(m.status, m.status === "Completed" ? "ok" : m.status === "Failed" ? "crit" : "med")),
        h("td", null, m.detail || h("span", { class: "quiet" }, "Ran normally")))))),
    h("p", { class: "note" }, "A score is shown only when every check ran. If one fails, the grade is withheld rather than guessed."),
    importBtn ? h("div", { class: "set-row" }, h("div", null, h("strong", null, system.demo ? "Reload the demo scan" : "Import the latest scan"),
      h("p", { class: "quiet" }, system.demo ? "Loads the synthetic scan again as a new entry in the trend." : "Reads the result file written by the read-only assessment. The directory itself is never contacted from here.")), importBtn)
      : ctx.canEdit ? null : h("p", { class: "note" }, icon("lock", 14), " An administrator can import a new scan."));
}

function aiSection({ system, aiStatus }, ctx) {
  const stateSlot = h("div");
  const draw = (status) => {
    const [label, tone] = AI_STATE[status.state] || AI_STATE.off;
    mount(stateSlot, kv([["Status", tag(label, tone)], ["Model", status.model || system.ai.model || null],
      ["Runs on", system.ai.endpoint_local ? "This computer only" : "Blocked: the configured address is not this computer"],
      ["Time limit", `${system.ai.timeout_seconds} seconds per answer`]]), h("p", { class: "ai-detail" }, status.detail));
  };
  draw(aiStatus);
  const check = btn("Check again", { glyph: "refresh", onclick: async () => { check.disabled = true; draw(await ctx.refreshAiStatus()); check.disabled = false; toast("Status checked"); } });
  return section("AI model", { id: "set-ai" },
    h("p", { class: "lead" }, "The analyst always works from recorded evidence. A local model is optional. Without one, built-in rules write the answers and say so."),
    stateSlot, h("div", { class: "set-actions" }, check),
    h("h3", null, "How model answers are checked"),
    h("ul", { class: "plain" },
      h("li", null, "Every statement must cite evidence that exists."),
      h("li", null, "A statement marked as verified may only cite verified or scan-observed evidence."),
      h("li", null, "Statements naming accounts or finding IDs outside the evidence are removed."),
      h("li", null, "Open items the model skipped are added back, and removed statements are counted on screen.")),
    h("p", { class: "note" }, "To use a model, install Ollama on this computer, pull the configured model, and start AD-Sentinel without the --no-ai option."));
}

function protections(system) {
  return section("Protections", { id: "set-protections" },
    h("ul", { class: "protect" }, system.protections.map((p) => h("li", null, h("span", { class: "protect-ico" }, icon("lock", 16)), h("div", null, h("strong", null, p.title), h("p", null, p.detail))))));
}

function session(system) {
  const signOut = btn("Sign out", { glyph: "signout", onclick: async () => {
    try { await api("/api/logout", { method: "POST", body: {} }); } catch (err) { /* already signed out */ }
    window.location.assign("/login");
  } });
  return section("Session", { id: "set-session" },
    kv([["Signed in as", system.user], ["Role", system.role === "Admin" ? "Administrator" : "Auditor, read-only"], ["Sign-in method", system.sign_in],
      ["Session length", `${system.session_minutes} minutes`], ["Address", system.address], ["Storage", system.storage], ["Version", `AD-Sentinel ${system.version}, Python ${system.python}`]]),
    h("div", { class: "set-actions" }, signOut));
}

function activity(audit, ctx) {
  if (!ctx.canEdit || !audit) {
    return section("Activity log", { id: "set-activity" }, h("p", { class: "note" }, icon("lock", 14), " The activity log is visible to administrators."));
  }
  const items = audit.items || [];
  const slot = h("div", { class: "tablewrap" });
  const draw = (term) => {
    const q = term.toLowerCase();
    const shown = items.filter((i) => !q || [i.actor, i.action, ACTIONS[i.action], i.detail].some((v) => v && v.toLowerCase().includes(q))).slice(0, 80);
    mount(slot, shown.length ? h("table", { class: "grid compact audit" },
      h("thead", null, h("tr", null, h("th", null, "When"), h("th", null, "Who"), h("th", null, "Action"), h("th", null, "Detail"))),
      h("tbody", null, shown.map((i) => h("tr", null, h("td", { class: "nowrap" }, fmtDateTime(i.at)), h("td", null, i.actor, h("span", { class: "sub" }, i.role === "Admin" ? "Administrator" : i.role === "Auditor" ? "Auditor" : "")),
        h("td", null, ACTIONS[i.action] || String(i.action).toLowerCase().replace(/_/g, " ")), h("td", null, i.detail || "")))))
      : emptyState("No activity matches", "Try a different name or action."));
  };
  draw("");
  return section("Activity log", { id: "set-activity", count: items.length },
    h("div", { class: "toolbar" }, h("p", { class: "quiet" }, "Sign-ins, changes, analyst requests and downloads, newest first."), h("div", { class: "toolbar-end" }, searchField("Filter activity", draw))), slot);
}
