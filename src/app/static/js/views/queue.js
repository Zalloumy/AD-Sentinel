// Work queue: a list you can filter quickly and a detail pane that stays beside it.
import { h, mount } from "../dom.js";
import { api } from "../api.js";
import { icon } from "../icons.js";
import { pageHead, btn, iconBtn, seg, selectBox, searchField, avatar, prioTag, statusTag, kv, emptyState, loading, errorState, loadInto,
  fmtDate, fmtDateTime, daysFromToday, dueInfo, plural, shortName, toast } from "../ui.js";
import { newTask } from "./taskform.js";

const VIEWS = ["active", "overdue", "unassigned", "done", "all"];
const VIEW_LABELS = { active: "Active", overdue: "Overdue", unassigned: "Unassigned", done: "Done", all: "All" };

function inView(task, view) {
  if (view === "active") return task.status !== "Done";
  if (view === "overdue") return task.overdue;
  if (view === "unassigned") return task.status !== "Done" && !task.assignee;
  if (view === "done") return task.status === "Done";
  return true;
}

function bucket(task) {
  if (task.status === "Done") return "Done";
  if (!task.due_date) return "No due date";
  const days = daysFromToday(task.due_date);
  if (days < 0) return "Overdue";
  if (days === 0) return "Due today";
  if (days <= 7) return "Next 7 days";
  return "Later";
}
const BUCKETS = ["Overdue", "Due today", "Next 7 days", "Later", "No due date", "Done"];

export function render(root, ctx, params, alive) {
  const state = { tasks: [], cases: [], view: "active", q: "", owner: "", priority: "", selected: null, detailSeq: 0 };
  const readParams = (p) => {
    if (p[0] === "view" && VIEWS.includes(p[1])) return { view: p[1], selected: null };
    return { view: null, selected: /^\d+$/.test(p[0] || "") ? Number(p[0]) : null };
  };
  const initial = readParams(params);
  if (initial.view) state.view = initial.view;
  state.selected = initial.selected;

  const page = h("div", { class: "page wide" });
  root.append(page);
  const sub = h("p", { class: "page-sub" });
  const caseLine = h("div", { class: "caseline" });
  const list = h("div", { class: "tasklist", role: "list", "aria-label": "Tasks" });
  const detail = h("aside", { class: "detail", "aria-label": "Task details" });
  let viewSeg, ownerSelect;

  const counts = () => Object.fromEntries(VIEWS.map((v) => [v, state.tasks.filter((t) => inView(t, v)).length]));
  const visible = () => state.tasks.filter((t) => inView(t, state.view)
    && (!state.owner || (state.owner === "unassigned" ? !t.assignee : t.assignee === state.owner))
    && (!state.priority || t.priority === state.priority)
    && (!state.q || [t.title, t.assignee, t.identity_sam, t.finding_code, t.case_key].some((v) => v && v.toLowerCase().includes(state.q.toLowerCase()))));

  function drawHead() {
    const c = counts();
    sub.textContent = `${c.active} open, ${c.overdue} overdue, ${c.unassigned} unassigned`;
    mount(caseLine, state.cases.filter((k) => k.status !== "Closed").map((k) => h("a", { href: `#/case/${k.id}` },
      icon("findings", 16), h("span", null, h("strong", null, `Investigation ${k.case_key}`), ` ${k.title}`),
      h("span", { class: "quiet" }, `${plural(k.open_tasks, "open task")}, ${plural(k.open_checks, "verification")} outstanding`), icon("chevronRight", 14))));
  }

  function row(task) {
    const due = dueInfo(task);
    return h("div", { role: "listitem" }, h("button", { type: "button", class: "taskrow", dataset: { id: task.id }, "aria-current": state.selected === task.id ? "true" : null,
      onclick: () => ctx.navigate(`#/queue/${task.id}`), onkeydown: moveFocus },
      h("span", { class: "tr-main" }, h("strong", null, task.title),
        h("span", { class: "meta" }, prioTag(task.priority), task.finding_code ? h("span", { class: "code" }, task.finding_code) : null,
          task.identity_sam ? h("span", null, task.identity_sam) : null, task.case_key ? h("span", { class: "code" }, task.case_key) : null,
          task.comment_count ? h("span", null, plural(task.comment_count, "note")) : null)),
      h("span", { class: "tr-status" }, task.status === "Open" ? null : statusTag(task.status)),
      h("span", { class: `tr-owner${task.assignee ? "" : " none"}` }, task.assignee ? [avatar(task.assignee, "xs"), shortName(task.assignee)] : "Unassigned"),
      h("span", { class: `due ${due.tone}` }, due.text)));
  }

  function moveFocus(event) {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    const rows = [...list.querySelectorAll(".taskrow")];
    const next = rows[rows.indexOf(event.currentTarget) + (event.key === "ArrowDown" ? 1 : -1)];
    if (next) { event.preventDefault(); next.focus(); }
  }

  function drawList() {
    const items = visible();
    if (viewSeg) {
      const c = counts();
      viewSeg.querySelectorAll("button").forEach((b) => { b.querySelector(".n").textContent = c[b.dataset.value]; });
    }
    if (!items.length) {
      const filtered = state.q || state.owner || state.priority;
      mount(list, emptyState(filtered ? "No tasks match these filters" : `No ${VIEW_LABELS[state.view].toLowerCase()} tasks`,
        filtered ? "Clear the search or pick a different owner or priority." : state.view === "overdue" ? "Nothing is past its due date." : "Create a task to give follow-up work an owner and a due date."));
      return;
    }
    const groups = new Map(BUCKETS.map((b) => [b, []]));
    for (const task of items) groups.get(bucket(task)).push(task);
    mount(list, [...groups].filter(([, tasks]) => tasks.length).map(([name, tasks]) => [
      h("p", { class: `group-title${name === "Overdue" ? " late" : ""}` }, name, h("span", { class: "n" }, tasks.length)), tasks.map(row)]));
  }

  async function reload() {
    const data = await api("/api/tasks");
    state.tasks = data.items;
    drawHead();
    drawList();
    ctx.refreshCounts();
  }

  // -------------------------------------------------------------- detail pane
  async function showDetail() {
    const mine = ++state.detailSeq;
    list.querySelectorAll(".taskrow").forEach((el) => { if (Number(el.dataset.id) === state.selected) el.setAttribute("aria-current", "true"); else el.removeAttribute("aria-current"); });
    page.classList.toggle("has-detail", Boolean(state.selected));
    if (!state.selected) {
      mount(detail, emptyState("Select a task", "Its status, owner, links and notes appear here."));
      return;
    }
    mount(detail, loading("Loading task"));
    let task;
    try { task = await api(`/api/tasks/${state.selected}`); } catch (err) {
      if (mine === state.detailSeq) mount(detail, errorState(err.status === 404 ? "This task no longer exists." : err.message, err.status === 404 ? null : showDetail));
      return;
    }
    if (mine !== state.detailSeq || !alive()) return;
    drawDetail(task);
  }

  function drawDetail(task) {
    const can = ctx.canEdit;
    const patch = async (changes, message) => {
      try {
        const updated = await api(`/api/tasks/${task.id}`, { method: "PATCH", body: changes });
        toast(message);
        await reload();
        if (state.selected === task.id) drawDetail(updated);
      } catch (err) {
        toast(err.fields ? Object.values(err.fields)[0] : err.message, "error");
        drawDetail(task);
      }
    };
    const due = dueInfo(task);
    const dueInput = h("input", { class: "input", type: "date", value: task.due_date || "", disabled: !can, "aria-label": "Due date",
      onchange: () => patch({ due_date: dueInput.value || null }, dueInput.value ? "Due date updated" : "Due date cleared") });
    const links = [
      task.case_id ? h("a", { href: `#/case/${task.case_id}` }, icon("findings", 16), h("span", null, `Investigation ${task.case_key}`)) : null,
      task.finding_id ? h("a", { href: `#/findings/${task.finding_id}` }, icon("alert", 16), h("span", null, `Finding ${task.finding_code || ""}`.trim())) : null,
      task.identity_sam ? h("a", { href: `#/identities/${encodeURIComponent(task.identity_sam)}` }, icon("person", 16), h("span", null, task.identity_sam)) : null,
    ].filter(Boolean);
    const noteInput = h("textarea", { class: "input", rows: 2, maxlength: 2000, placeholder: "Add a note", "aria-label": "Add a note" });
    const noteErr = h("p", { class: "err", role: "alert" });
    const noteForm = can ? h("form", { class: "noteform", onsubmit: async (event) => {
      event.preventDefault();
      noteErr.textContent = "";
      if (!noteInput.value.trim()) { noteErr.textContent = "Write a note first."; noteInput.focus(); return; }
      try {
        const updated = await api(`/api/tasks/${task.id}/comments`, { method: "POST", body: { body: noteInput.value } });
        toast("Note added");
        await reload();
        if (state.selected === task.id) drawDetail(updated);
      } catch (err) { noteErr.textContent = err.fields ? Object.values(err.fields)[0] : err.message; }
    } }, noteInput, noteErr, btn("Add note", { type: "submit", small: true })) : null;

    mount(detail,
      h("header", { class: "detail-head" },
        h("div", null, h("p", { class: "kicker" }, `Task ${task.id}`, task.status === "Done" ? null : h("span", { class: `due ${due.tone}` }, due.text)), h("h2", { tabindex: "-1" }, task.title)),
        iconBtn("close", "Close task", () => ctx.navigate("#/queue"), "detail-close")),
      h("div", { class: "detail-body" },
        h("div", { class: "status-row" }, h("span", { class: "label", id: "status-label" }, "Status"),
          can ? seg(ctx.session.options.task_statuses.map((s) => ({ value: s, label: s })), task.status, (value) => patch({ status: value }, `Marked ${value.toLowerCase()}`), "Status")
              : statusTag(task.status)),
        h("div", { class: "props" },
          h("label", null, h("span", { class: "label" }, "Priority"), selectBox(ctx.session.options.task_priorities, task.priority, (v) => patch({ priority: v }, "Priority updated"), "Priority", { disabled: !can })),
          h("label", null, h("span", { class: "label" }, "Owner"), selectBox([["", "Unassigned"], ...ctx.session.options.assignees.map((a) => [a, a]),
            ...(task.assignee && !ctx.session.options.assignees.includes(task.assignee) ? [[task.assignee, task.assignee]] : [])],
            task.assignee || "", (v) => patch({ assignee: v || null }, v ? `Assigned to ${shortName(v)}` : "Owner cleared"), "Owner", { disabled: !can })),
          h("label", null, h("span", { class: "label" }, "Due"), dueInput)),
        can ? null : h("p", { class: "note" }, icon("lock", 14), " Your role is read-only. An administrator can change this task."),
        task.detail ? h("p", { class: "detail-text" }, task.detail) : null,
        links.length ? h("div", { class: "detail-sec" }, h("h3", null, "Linked to"), h("div", { class: "linklist" }, links)) : null,
        h("div", { class: "detail-sec" }, h("h3", null, "Notes", h("span", { class: "n" }, task.comments.length)),
          task.comments.length ? h("ol", { class: "notes" }, task.comments.map((c) => h("li", null, avatar(c.author, "xs"),
            h("div", null, h("p", { class: "note-head" }, h("strong", null, shortName(c.author)), h("time", null, fmtDateTime(c.created_at))), h("p", null, c.body)))))
            : h("p", { class: "quiet" }, "No notes yet."),
          noteForm),
        h("p", { class: "note" }, `Created ${fmtDate(task.created_at)} by ${shortName(task.created_by)}. Last updated ${fmtDate(task.updated_at)}.`)));
  }

  // -------------------------------------------------------------- first paint
  const body = h("div", { class: "queue-body" });
  page.append(pageHead("Work queue", null, ctx.canEdit ? btn("New task", { kind: "primary", glyph: "plus", onclick: () => newTask(ctx, { onSaved: async (task) => { await reload(); ctx.navigate(`#/queue/${task.id}`); } }) }) : null), body);
  page.querySelector(".page-head > div").append(sub);
  loadInto(body, alive, async () => {
    const [tasks, cases] = await Promise.all([api("/api/tasks"), api("/api/cases")]);
    return { tasks: tasks.items, cases: cases.items };
  }, (data) => {
    state.tasks = data.tasks;
    state.cases = data.cases;
    const c = counts();
    viewSeg = seg(VIEWS.map((v) => ({ value: v, label: VIEW_LABELS[v], count: c[v] })), state.view, (v) => { state.view = v; drawList(); }, "Show");
    const owners = [...new Set(state.tasks.map((t) => t.assignee).filter(Boolean))].sort();
    ownerSelect = selectBox([["", "Any owner"], ["unassigned", "Unassigned"], ...owners.map((o) => [o, shortName(o)])], "", (v) => { state.owner = v; drawList(); }, "Owner");
    const search = searchField("Filter tasks", (q) => { state.q = q; drawList(); });
    body.append(caseLine,
      h("div", { class: "toolbar" }, viewSeg, h("div", { class: "toolbar-end" }, search, ownerSelect,
        selectBox([["", "Any priority"], ...ctx.session.options.task_priorities], "", (v) => { state.priority = v; drawList(); }, "Priority"))),
      h("div", { class: "split" }, list, detail));
    drawHead();
    drawList();
    showDetail();
  });

  return {
    update(next) {
      const parsed = readParams(next);
      if (parsed.view) { state.view = parsed.view; if (viewSeg) viewSeg.set(parsed.view); drawList(); }
      state.selected = parsed.selected;
      if (viewSeg) showDetail();
      return true;
    },
  };
}
