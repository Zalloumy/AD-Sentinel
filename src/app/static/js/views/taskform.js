// New task panel. Used from the work queue, a finding, a profile and an investigation.
import { h } from "../dom.js";
import { api } from "../api.js";
import { btn, field, openSheet, closeSheet, showFieldErrors, toast, todayIso } from "../ui.js";

export function newTask(ctx, { title = "", detail = "", priority = "Normal", link = {}, linkText, onSaved } = {}) {
  const options = ctx.session.options;
  const titleInput = h("input", { class: "input", name: "title", value: title, maxlength: 160, required: true, autocomplete: "off" });
  const detailInput = h("textarea", { class: "input", name: "detail", rows: 4, maxlength: 2000 }, detail);
  const prioritySelect = h("select", { class: "select", name: "priority" }, options.task_priorities.map((p) => h("option", { value: p, selected: p === priority }, p)));
  const ownerSelect = h("select", { class: "select", name: "assignee" }, h("option", { value: "" }, "Unassigned"), options.assignees.map((a) => h("option", { value: a }, a)));
  const dueInput = h("input", { class: "input", name: "due_date", type: "date", min: todayIso() });
  const save = btn("Create task", { kind: "primary", type: "submit" });
  const form = h("form", { class: "form", novalidate: true },
    field("What needs to be done", titleInput, { name: "title" }),
    field("Details", detailInput, { name: "detail", hint: "Optional. Say what done looks like." }),
    h("div", { class: "form-row" }, field("Priority", prioritySelect, { name: "priority" }), field("Owner", ownerSelect, { name: "assignee" })),
    field("Due date", dueInput, { name: "due_date" }),
    linkText ? h("p", { class: "linked" }, "Linked to ", h("strong", null, linkText)) : null,
    h("p", { class: "formerr err", role: "alert" }),
    h("div", { class: "form-actions" }, save, btn("Cancel", { onclick: () => closeSheet() })));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!titleInput.value.trim()) { showFieldErrors(form, { title: "Give the task a short title." }); titleInput.focus(); return; }
    save.disabled = true;
    try {
      const task = await api("/api/tasks", { method: "POST", body: {
        title: titleInput.value, detail: detailInput.value || null, priority: prioritySelect.value,
        assignee: ownerSelect.value || null, due_date: dueInput.value || null, ...link } });
      closeSheet(true);
      toast("Task created");
      ctx.refreshCounts();
      if (onSaved) onSaved(task);
    } catch (err) {
      showFieldErrors(form, err.fields, err.message);
    } finally {
      save.disabled = false;
    }
  });
  openSheet({ title: "New task", body: form });
}
