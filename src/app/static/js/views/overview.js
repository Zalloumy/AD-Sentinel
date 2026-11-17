// Overview: what needs attention now, where posture stands, what to fix first.
import { h } from "../dom.js";
import { api, download } from "../api.js";
import { icon, stateGlyph } from "../icons.js";
import { pageHead, section, btn, avatar, sevTag, statusTag, tag, banner, emptyState, loadInto, fmtDate, fmtDay, dayDiff, plural,
  dueInfo, shortName, toast } from "../ui.js";
import { sparkline, severityBar, barList } from "../charts.js";

const GRADE_TONE = { A: "ok", B: "ok", C: "med", D: "high", F: "crit" };

export function render(root, ctx, params, alive) {
  const page = h("div", { class: "page" });
  root.append(page);
  loadInto(page, alive, async () => {
    const [ov, tasks] = await Promise.all([api("/api/overview"), api("/api/tasks?status=active")]);
    const open = ov.cases.find((c) => c.status !== "Closed");
    const kase = open ? await api(`/api/cases/${open.id}`) : null;
    return { ov, tasks: tasks.items, kase };
  }, (data) => draw(page, ctx, data));
}

function draw(page, ctx, { ov, tasks, kase }) {
  const scan = ov.scan;
  if (!scan) {
    page.append(pageHead("Overview"), emptyState("No scan has been imported yet",
      "Run the read-only assessment on the domain controller, then import the result.", btn("Open settings", { href: "#/settings/data", kind: "primary" })));
    return;
  }
  page.append(pageHead("Overview", `${scan.domain}, scanned ${fmtDate(scan.scanned_at)}`,
    btn("Ask the analyst", { href: "#/analyst/posture", glyph: "analyst" })));
  if (scan.coverage !== "Complete") {
    page.append(banner(scan.score === null ? "crit" : "warn",
      scan.score === null ? "This scan is incomplete, so no score is shown." : "This score is provisional.",
      (scan.coverage_notes || []).join(" ") || "Some checks did not run. A missing finding is not proof that a control passed.",
      btn("See what ran", { href: "#/settings/data", small: true })));
  }
  page.append(
    h("div", { class: "ov-top" }, kase ? attention(kase, scan) : topRisk(ov), posture(ov, ctx)),
    h("div", { class: "ov-grid" }, priorities(ov), h("div", { class: "ov-side" }, workQueue(ov, tasks), areas(ov, ctx))),
    footline(scan));
}

// ---------------------------------------------------------------- the open investigation
function sequence(kase, scan) {
  const left = kase.hr_separation_date;
  if (!left) return null;
  const steps = [{ date: left, title: "Left the clinic", sub: "HR separation date", state: "verified" }];
  for (const event of kase.timeline) {
    if (event.kind === "signin" && String(event.occurred_at).slice(0, 10) > left) {
      steps.push({ date: event.occurred_at, title: "Sign-in recorded", sub: `${plural(dayDiff(left, event.occurred_at), "day")} after separation`, state: "conflict", exposed: true });
    }
  }
  if (kase.subject_enabled) {
    steps.push({ date: scan.scanned_at, title: "Account still enabled", sub: `Last scan, ${plural(dayDiff(left, scan.scanned_at), "day")} after separation`, state: "conflict", exposed: true });
  }
  steps.push({ date: kase.opened_at, title: "Investigation opened", sub: shortName(kase.opened_by), state: "observed", exposed: true });
  steps.sort((a, b) => String(a.date).slice(0, 10).localeCompare(String(b.date).slice(0, 10)));
  return h("ol", { class: "sequence", "aria-label": "What happened, in order" }, steps.map((step) =>
    h("li", { class: step.exposed ? "exposed" : "" },
      h("span", { class: `seq-node st-${step.state}` }, stateGlyph(step.state, 16)),
      h("time", { datetime: step.date }, fmtDay(step.date)), h("strong", null, step.title), h("span", null, step.sub))));
}

function attention(kase, scan) {
  const conflicts = kase.evidence.filter((e) => e.state === "conflict").length;
  const required = kase.checks.filter((c) => c.required);
  const outstanding = required.filter((c) => c.state !== "verified").length;
  const openTasks = kase.tasks.filter((t) => t.status !== "Done").length;
  const report = btn("Case report (PDF)", { glyph: "download", onclick: async (event) => {
    const el = event.currentTarget;
    el.disabled = true;
    try { toast(`Downloaded ${await download(`/reports/case/${kase.id}.pdf`)}`); } catch (err) { toast(err.message, "error"); } finally { el.disabled = false; }
  } });
  return h("section", { class: "attn", "aria-labelledby": "attn-title" },
    h("p", { class: "attn-kicker" }, h("span", { class: "state st-conflict" }, stateGlyph("conflict", 16), "Needs attention"),
      h("span", null, `Investigation ${kase.case_key}, opened ${fmtDay(kase.opened_at)}`)),
    h("h2", { id: "attn-title" }, kase.title),
    h("a", { class: "attn-who", href: `#/identities/${encodeURIComponent(kase.subject_sam)}` }, avatar(kase.subject_name || kase.subject_sam, "md"),
      h("span", null, h("strong", null, kase.subject_name || kase.subject_sam), h("span", null, [kase.subject_title, kase.subject_department].filter(Boolean).join(", ")))),
    sequence(kase, scan),
    h("div", { class: "attn-foot" },
      h("ul", { class: "attn-stats" },
        h("li", null, h("strong", null, conflicts), conflicts === 1 ? "conflict in the evidence" : "conflicts in the evidence"),
        h("li", null, h("strong", null, `${outstanding} of ${required.length}`), "verifications outstanding"),
        h("li", null, h("strong", null, openTasks), openTasks === 1 ? "open task" : "open tasks")),
      h("div", { class: "attn-actions" }, btn("Continue investigation", { href: `#/case/${kase.id}`, kind: "primary", glyph: "arrowRight", cls: "trail" }), report)));
}

function topRisk(ov) {
  const top = ov.top_findings[0];
  if (!top) {
    return h("section", { class: "attn calm" }, h("p", { class: "attn-kicker" }, h("span", { class: "state st-verified" }, stateGlyph("verified", 16), "Nothing urgent")),
      h("h2", null, "No open findings in the latest scan"), h("p", { class: "attn-text" }, "Keep scanning on a schedule. A clean scan only covers the checks that ran."));
  }
  return h("section", { class: "attn" },
    h("p", { class: "attn-kicker" }, h("span", { class: "state st-conflict" }, stateGlyph("conflict", 16), "Highest risk"), h("span", null, `${top.finding_id} on ${top.target}`)),
    h("h2", null, top.title),
    h("div", { class: "attn-foot" }, h("ul", { class: "attn-stats" }, h("li", null, sevTag(top.severity)),
      top.risk_score === null ? null : h("li", null, h("strong", null, `${top.risk_score} of 25`), "contextual risk")),
      h("div", { class: "attn-actions" }, btn("Review finding", { href: `#/findings/${top.id}`, kind: "primary" }))));
}

// ---------------------------------------------------------------- posture
function posture(ov, ctx) {
  const scan = ov.scan;
  const scored = ov.trend.filter((t) => t.score !== null && t.score !== undefined);
  const first = scored[0], last = scored[scored.length - 1];
  let delta = null;
  if (scan.score !== null && scored.length > 1) {
    const change = last.score - first.score;
    delta = h("p", { class: `delta ${change > 0 ? "up" : change < 0 ? "down" : ""}` },
      change === 0 ? "No change" : `${change > 0 ? "Up" : "Down"} ${plural(Math.abs(change), "point")}`, ` since ${fmtDay(first.scanned_at)}`,
      h("span", null, `, findings ${first.finding_count} to ${last.finding_count}`));
  }
  const body = scan.score === null
    ? [h("div", { class: "score" }, h("span", { class: "score-none" }, "No score"), tag("Incomplete scan", "med")),
       h("p", { class: "delta" }, "A score is shown only when every check ran.")]
    : [h("div", { class: "score" }, h("span", { class: "score-num" }, scan.score), h("span", { class: "score-of" }, "of 100"),
        h("span", { class: `grade t-${GRADE_TONE[scan.grade] || "neutral"}` }, `Grade ${scan.grade}`),
        scan.coverage === "Complete" ? null : tag("Provisional", "med")), delta];
  const trend = ov.trend.length > 1
    ? h("div", { class: "trend" },
        sparkline(ov.trend.map((t) => ({ value: t.score, label: fmtDate(t.scanned_at), note: `${plural(t.finding_count, "finding")}${t.coverage === "Complete" ? "" : ", incomplete scan"}` })),
          { label: `Posture score over the last ${ov.trend.length} scans` }),
        h("p", { class: "trend-axis" }, h("span", null, fmtDay(ov.trend[0].scanned_at)), h("span", null, `${ov.trend.length} scans`), h("span", null, fmtDay(ov.trend[ov.trend.length - 1].scanned_at))))
    : null;
  return h("section", { class: "posture", "aria-labelledby": "posture-title" },
    h("div", { class: "section-head" }, h("h2", { id: "posture-title" }, "Security posture")),
    body, trend,
    h("div", { class: "posture-sev" }, h("h3", null, "Open findings by severity"),
      severityBar(ov.severity, (severity) => ctx.navigate(`#/findings/severity/${severity}`))));
}

// ---------------------------------------------------------------- priorities
function priorities(ov) {
  const items = ov.top_findings;
  return section("Fix first", { action: h("a", { class: "more", href: "#/findings" }, "All findings", icon("chevronRight", 14)), cls: "prio" },
    items.length
      ? h("ol", { class: "priolist" }, items.map((f, i) => h("li", null, h("a", { href: `#/findings/${f.id}` },
          h("span", { class: "rank" }, i + 1),
          h("span", { class: "prio-main" }, h("strong", null, f.title), h("span", { class: "meta" }, h("span", { class: "code" }, f.finding_id), h("span", null, f.target))),
          sevTag(f.severity),
          h("span", { class: "riskn", title: "Contextual risk: likelihood x impact" }, f.risk_score === null ? "n/a" : [h("strong", null, f.risk_score), " / 25"]),
          f.status === "Open" ? h("span", { class: "prio-status" }) : h("span", { class: "prio-status" }, statusTag(f.status)),
          icon("chevronRight", 14)))))
      : emptyState("Nothing to fix", "The latest scan has no open findings."),
    h("p", { class: "note" }, "Ranked by contextual risk, which weighs how likely each weakness is to be used and what it would expose."));
}

function workQueue(ov, tasks) {
  const order = (t) => (t.due_date || "9999");
  const next = [...tasks].sort((a, b) => order(a).localeCompare(order(b))).slice(0, 3);
  const stat = (value, label, href, tone) => h("a", { class: `stat ${tone || ""}`.trim(), href }, h("strong", null, value), h("span", null, label));
  return section("Work queue", { action: h("a", { class: "more", href: "#/queue" }, "Open queue", icon("chevronRight", 14)) },
    h("div", { class: "stats" }, stat(ov.queue.open, "Open", "#/queue"),
      stat(ov.queue.overdue, "Overdue", "#/queue/view/overdue", ov.queue.overdue ? "late" : ""),
      stat(ov.queue.unassigned, "Unassigned", "#/queue/view/unassigned")),
    next.length ? h("ul", { class: "minilist" }, next.map((t) => {
      const due = dueInfo(t);
      return h("li", null, h("a", { href: `#/queue/${t.id}` }, h("span", { class: "mini-main" }, t.title),
        h("span", { class: `due ${due.tone}` }, due.text)));
    })) : null);
}

function areas(ov, ctx) {
  if (!ov.categories.length) return null;
  return section("Findings by area", {},
    barList(ov.categories.map((c) => ({ label: c.category, value: c.n })), (item) => ctx.navigate(`#/findings/area/${encodeURIComponent(item.label)}`)));
}

function footline(scan) {
  const done = scan.modules.filter((m) => m.status === "Completed").length;
  return h("p", { class: "footline" },
    h("span", null, icon("check", 14), `${done} of ${scan.modules.length} scan checks completed`),
    h("span", null, icon("lock", 14), scan.backup_gate.allowed ? "Backup verified. Fixes still need manual approval." : "Automated fixes are disabled. Every change is manual and approved."),
    h("a", { href: "#/settings/data" }, "System status", icon("chevronRight", 14)));
}
