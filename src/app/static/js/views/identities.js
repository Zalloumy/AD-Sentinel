// Identities: a searchable directory, and a profile for each account.
import { h, mount } from "../dom.js";
import { api } from "../api.js";
import { icon } from "../icons.js";
import { pageHead, section, btn, seg, searchField, avatar, tag, sevTag, statusTag, kv, emptyState, loadInto, backLink, banner, timeline,
  fmtDate, fmtDay, daysFromToday, dueInfo, plural, shortName } from "../ui.js";
import { riskBand } from "../charts.js";
import { newTask } from "./taskform.js";

const FILTERS = [
  { value: "all", label: "All", test: () => true },
  { value: "attention", label: "Open findings", test: (p) => p.open_findings > 0 },
  { value: "admin", label: "Admin rights", test: (p) => p.privileged },
  { value: "separated", label: "Left the clinic", test: (p) => p.hr_status === "Separated" },
  { value: "nohr", label: "No HR record", test: (p) => p.hr_status === "Not in HR records" },
];
const GROUPS = [
  { title: "People", test: (p) => p.account_type === "Workforce" },
  { title: "Administrator accounts", test: (p) => p.account_type === "Administrator" },
  { title: "Service and device accounts", test: (p) => p.account_type !== "Workforce" && p.account_type !== "Administrator" },
];

function hrTag(person) {
  if (person.hr_status === "Separated") return tag(person.hr_separation_date ? `Left ${fmtDay(person.hr_separation_date)}` : "Left the clinic", "crit");
  if (person.hr_status === "Not in HR records") return tag("No HR record", "med");
  return null;
}

function lastSeen(person) {
  if (!person.last_logon) return h("span", { class: "quiet" }, "Never signed in");
  const days = -daysFromToday(person.last_logon);
  return h("span", { title: fmtDate(person.last_logon) }, days <= 0 ? "Today" : days === 1 ? "Yesterday" : days < 60 ? `${days} days ago` : fmtDate(person.last_logon));
}

export function render(root, ctx, params, alive) {
  const page = h("div", { class: "page" });
  root.append(page);
  if (params[0]) profile(page, ctx, params[0], alive); else directory(page, ctx, alive);
}

// ---------------------------------------------------------------- directory
function directory(page, ctx, alive) {
  const state = { people: [], filter: "all", q: "" };
  const body = h("div");
  const sub = h("p", { class: "page-sub" });
  page.append(pageHead("Identities"), body);
  page.querySelector(".page-head > div").append(sub);

  function row(p) {
    const href = `#/identities/${encodeURIComponent(p.sam)}`;
    return h("tr", { class: "rowlink", onclick: (event) => { if (!event.target.closest("a")) ctx.navigate(href); } },
      h("td", null, h("a", { class: "person", href }, avatar(p.display_name || p.sam, "md", p.privileged ? "brand" : ""),
        h("span", null, h("strong", null, p.display_name || p.sam), h("span", { class: "quiet" }, p.sam)))),
      h("td", null, p.title || h("span", { class: "quiet" }, p.account_type), p.department ? h("span", { class: "sub" }, p.department) : null),
      h("td", null, h("span", { class: "tags" }, p.enabled ? null : tag("Disabled", "neutral"), hrTag(p), p.privileged ? tag("Admin rights", "brand") : null,
        p.enabled && !hrTag(p) && !p.privileged ? h("span", { class: "quiet" }, "Enabled") : null)),
      h("td", null, lastSeen(p)),
      h("td", { class: "num" }, p.open_findings
        ? h("span", { class: `riskpill band-${riskBand(p.top_risk || 0)}`, title: `Highest contextual risk ${p.top_risk} of 25` }, h("strong", null, p.open_findings), p.open_findings === 1 ? " finding" : " findings")
        : h("span", { class: "quiet" }, "None")),
      h("td", { class: "chev" }, icon("chevronRight", 14)));
  }

  function draw() {
    const active = FILTERS.find((f) => f.value === state.filter);
    const term = state.q.toLowerCase();
    const shown = state.people.filter((p) => active.test(p)
      && (!term || [p.display_name, p.sam, p.title, p.department, p.email].some((v) => v && v.toLowerCase().includes(term))));
    const tableWrap = body.querySelector(".dir");
    if (!shown.length) {
      mount(tableWrap, emptyState("No accounts match", state.q ? `Nothing matches "${state.q}". Check the spelling or clear the filter.` : "No account fits this filter in the latest scan."));
      return;
    }
    mount(tableWrap, h("table", { class: "grid people" },
      h("thead", null, h("tr", null, h("th", null, "Account"), h("th", null, "Role"), h("th", null, "Status"), h("th", null, "Last sign-in"), h("th", { class: "num" }, "Open findings"), h("th", { class: "chev" }, h("span", { class: "sr-only" }, "Open")))),
      GROUPS.map((group) => {
        const rows = shown.filter(group.test);
        return rows.length ? h("tbody", null, h("tr", { class: "grouprow" }, h("th", { colspan: 6, scope: "rowgroup" }, group.title, h("span", { class: "n" }, rows.length))), rows.map(row)) : null;
      })));
  }

  loadInto(body, alive, () => api("/api/identities"), (data) => {
    state.people = data.items;
    const enabled = state.people.filter((p) => p.enabled).length;
    sub.textContent = `${plural(state.people.length, "account")} in the latest scan, ${enabled} enabled`;
    body.append(h("div", { class: "toolbar" },
      seg(FILTERS.map((f) => ({ value: f.value, label: f.label, count: state.people.filter(f.test).length })), state.filter, (v) => { state.filter = v; draw(); }, "Filter accounts"),
      h("div", { class: "toolbar-end" }, searchField("Search accounts", (q) => { state.q = q; draw(); }))),
      h("div", { class: "dir" }));
    draw();
  });
}

// ---------------------------------------------------------------- profile
function profile(page, ctx, sam, alive) {
  loadInto(page, alive, () => api(`/api/identities/${encodeURIComponent(sam)}`), (p) => {
    const openFindings = p.findings.filter((f) => f.status !== "Resolved");
    const name = p.display_name || p.sam;
    page.append(backLink("Identities", "#/identities"),
      h("header", { class: "profile-head" }, avatar(name, "xl", p.privileged ? "brand" : ""),
        h("div", { class: "profile-id" }, h("h1", { class: "page-title", tabindex: "-1" }, name),
          h("p", { class: "page-sub" }, [p.title, p.department].filter(Boolean).join(", ") || p.account_type),
          h("div", { class: "tags" }, tag(p.enabled ? "Account enabled" : "Account disabled", p.enabled ? "neutral" : "ok"), hrTag(p),
            p.hr_status === "Active" ? tag("Active in HR", "neutral") : null, p.privileged ? tag("Admin rights", "brand") : null)),
        h("div", { class: "page-actions" }, btn("Ask the analyst", { href: `#/analyst/identity/${encodeURIComponent(p.sam)}`, glyph: "analyst" }),
          ctx.canEdit ? btn("New task", { glyph: "plus", onclick: () => newTask(ctx, { link: { identity_sam: p.sam }, linkText: name, onSaved: () => ctx.navigate(`#/identities/${encodeURIComponent(p.sam)}`) }) }) : null)));
    for (const kase of p.cases) {
      page.append(banner("crit", `Investigation ${kase.case_key} is open.`, kase.title, btn("Open investigation", { href: `#/case/${kase.id}`, small: true })));
    }
    if (p.hr_status === "Separated" && p.enabled && !p.cases.length) {
      page.append(banner("crit", "HR records this person as separated, but the account is enabled.", "Confirm with HR, then follow the offboarding process."));
    }
    const main = h("div", { class: "profile-main" },
      section("Open findings", { count: openFindings.length },
        openFindings.length ? h("ul", { class: "rows" }, openFindings.map((f) => h("li", null, h("a", { href: `#/findings/${f.id}` },
          h("span", { class: "row-main" }, h("strong", null, f.title), h("span", { class: "meta" }, h("span", { class: "code" }, f.finding_id), h("span", null, f.category))),
          sevTag(f.severity), h("span", { class: "riskn" }, f.risk_score === null ? "n/a" : [h("strong", null, f.risk_score), " / 25"]), f.status === "Open" ? null : statusTag(f.status), icon("chevronRight", 14)))))
          : h("p", { class: "quiet" }, "The latest scan found nothing wrong with this account.")),
      section("Tasks", { count: p.tasks.length },
        p.tasks.length ? h("ul", { class: "rows" }, p.tasks.map((t) => { const due = dueInfo(t); return h("li", null, h("a", { href: `#/queue/${t.id}` },
          h("span", { class: "row-main" }, h("strong", null, t.title), h("span", { class: "meta" }, h("span", null, t.assignee ? shortName(t.assignee) : "Unassigned"))),
          statusTag(t.status), h("span", { class: `due ${due.tone}` }, due.text), icon("chevronRight", 14))); }))
          : h("p", { class: "quiet" }, "No follow-up tasks are linked to this account.")),
      section("Timeline", { count: p.events.length },
        p.events.length ? timeline(p.events, p.hr_separation_date ? { marker: { date: p.hr_separation_date, label: `Left the clinic, ${fmtDate(p.hr_separation_date)}` } } : {})
          : h("p", { class: "quiet" }, "No events are recorded for this account.")));
    const side = h("aside", { class: "profile-side" },
      section("Account", {}, kv([["Username", p.sam], ["Email", p.email], ["Type", p.account_type], ["Created", p.created ? fmtDate(p.created) : null],
        ["Last sign-in", p.last_logon ? fmtDate(p.last_logon) : "Never recorded"], ["Password changed", p.password_last_set ? fmtDate(p.password_last_set) : null]]),
        h("p", { class: "note" }, "Sign-in dates come from a replicated directory value and can lag by up to 14 days.")),
      section("Employment", {}, kv([["HR status", p.hr_status], p.hr_separation_date ? ["Separation date", fmtDate(p.hr_separation_date)] : null, ["Manager", p.manager]])),
      section("Access", { count: p.groups.length },
        p.groups.length ? h("ul", { class: "groups" }, p.groups.map((g) => h("li", null, icon("lock", 14), g))) : h("p", { class: "quiet" }, "No group memberships were recorded."),
        p.privileged ? h("p", { class: "note" }, "This account holds administrative rights, directly or through a nested group.") : null));
    page.append(h("div", { class: "profile-grid" }, main, side));
  });
}
