// Small, purposeful charts. Every mark is drawn from real scan data.
import { h, mount } from "./dom.js";
import { levelMark, SEVERITIES } from "./ui.js";

const SEV_TONE = { Critical: "crit", High: "high", Medium: "med", Low: "low" };
const SEV_LEVEL = { Critical: 4, High: 3, Medium: 2, Low: 1 };

// Score trend. points: [{ label, value (0-100 or null), note }]
export function sparkline(points, { width = 360, height = 64, label = "Trend" } = {}) {
  const pad = { l: 6, r: 6, t: 8, b: 8 };
  const usable = points.filter((p) => p.value !== null && p.value !== undefined);
  const x = (i) => pad.l + (points.length === 1 ? 0.5 : i / (points.length - 1)) * (width - pad.l - pad.r);
  const y = (v) => pad.t + (1 - v / 100) * (height - pad.t - pad.b);
  const svg = h("svg:svg", { class: "spark", viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": label });
  svg.append(h("svg:line", { class: "base", x1: pad.l, x2: width - pad.r, y1: y(0), y2: y(0) }));
  let run = [];
  const flush = () => { if (run.length > 1) svg.append(h("svg:polyline", { class: "trace", points: run.join(" ") })); run = []; };
  points.forEach((p, i) => { if (p.value === null || p.value === undefined) flush(); else run.push(`${x(i).toFixed(1)},${y(p.value).toFixed(1)}`); });
  flush();
  const cursor = h("svg:line", { class: "cursor", y1: pad.t, y2: height - pad.b, x1: 0, x2: 0 });
  const dot = h("svg:circle", { class: "dot", r: 4 });
  svg.append(cursor, dot);
  const tip = h("div", { class: "tip", role: "status" });
  const wrap = h("div", { class: "chart" }, svg, tip);
  const show = (i) => {
    const p = points[i];
    if (!p) return;
    const has = p.value !== null && p.value !== undefined;
    cursor.setAttribute("x1", x(i)); cursor.setAttribute("x2", x(i));
    dot.setAttribute("cx", x(i)); dot.setAttribute("cy", has ? y(p.value) : y(0));
    mount(tip, h("strong", null, has ? `${p.value} / 100` : "No score"), h("span", null, p.label), p.note ? h("span", null, p.note) : null);
    tip.style.left = `${(x(i) / width) * 100}%`;
    tip.classList.toggle("flip", x(i) > width * 0.6);
    wrap.classList.add("hover");
  };
  const rest = () => {
    wrap.classList.remove("hover");
    const last = points.length - 1 - [...points].reverse().findIndex((p) => p.value !== null && p.value !== undefined);
    if (usable.length) { dot.setAttribute("cx", x(last)); dot.setAttribute("cy", y(points[last].value)); }
  };
  svg.addEventListener("pointermove", (event) => {
    const box = svg.getBoundingClientRect();
    const ratio = Math.min(1, Math.max(0, (event.clientX - box.left) / box.width));
    show(Math.round(ratio * (points.length - 1)));
  });
  svg.addEventListener("pointerleave", rest);
  rest();
  if (!usable.length) dot.classList.add("hidden");
  return wrap;
}

// Severity composition: one bar, segments sized by count, always labelled below.
export function severityBar(counts, onPick) {
  const total = SEVERITIES.reduce((sum, key) => sum + (counts[key] || 0), 0);
  const bar = h("div", { class: "sevbar", role: "img", "aria-label": `Open findings by severity: ${SEVERITIES.map((k) => `${counts[k] || 0} ${k.toLowerCase()}`).join(", ")}` });
  for (const key of SEVERITIES) {
    if (!counts[key]) continue;
    const part = h("span", { class: `fill-${SEV_TONE[key]}` });
    part.style.flexGrow = String(counts[key]);
    bar.append(part);
  }
  if (!total) bar.append(h("span", { class: "fill-none" }));
  const legend = h("ul", { class: "sevlegend" }, SEVERITIES.map((key) => h("li", null,
    h("button", { type: "button", class: `lvl s-${SEV_TONE[key]}`, disabled: !counts[key], onclick: () => onPick && onPick(key) },
      levelMark(SEV_LEVEL[key], SEV_TONE[key]), h("strong", null, counts[key] || 0), key))));
  return h("div", { class: "sevchart" }, bar, legend);
}

export function riskBand(score) {
  return score >= 20 ? "crit" : score >= 12 ? "high" : score >= 6 ? "med" : "low";
}

// Likelihood x impact matrix. Each cell shows how many open findings sit there; click to filter.
export function riskMatrix(findings, selected, onPick) {
  const cells = new Map();
  for (const f of findings) {
    if (!f.likelihood || !f.impact) continue;
    const key = `${f.likelihood}x${f.impact}`;
    cells.set(key, (cells.get(key) || 0) + 1);
  }
  const grid = h("div", { class: "matrix", role: "group", "aria-label": "Open findings by likelihood and impact" });
  for (let impact = 5; impact >= 1; impact -= 1) {
    grid.append(h("span", { class: "axis-y" }, impact));
    for (let likelihood = 1; likelihood <= 5; likelihood += 1) {
      const key = `${likelihood}x${impact}`;
      const count = cells.get(key) || 0;
      const band = riskBand(likelihood * impact);
      grid.append(count
        ? h("button", { type: "button", class: `cell band-${band} has`, "aria-pressed": String(selected === key),
            "aria-label": `${count} finding${count === 1 ? "" : "s"} at likelihood ${likelihood}, impact ${impact}, risk ${likelihood * impact} of 25`,
            title: `Likelihood ${likelihood} x impact ${impact} = risk ${likelihood * impact}`, onclick: () => onPick(selected === key ? null : key) }, count)
        : h("span", { class: `cell band-${band}`, "aria-hidden": "true" }));
    }
  }
  grid.append(h("span", null));
  for (let likelihood = 1; likelihood <= 5; likelihood += 1) grid.append(h("span", { class: "axis-x" }, likelihood));
  return h("figure", { class: "matrixfig" },
    h("div", { class: "matrix-wrap" }, h("span", { class: "axis-title y" }, "Impact"), grid),
    h("figcaption", null, h("span", { class: "axis-title" }, "Likelihood"),
      h("span", { class: "bands" }, ["low", "med", "high", "crit"].map((b, i) =>
        h("span", null, h("i", { class: `band-${b}` }), ["Low 1-5", "Medium 6-11", "High 12-19", "Critical 20-25"][i])))));
}

// Horizontal bars for a short ranked list. items: [{ label, value, key }]
export function barList(items, onPick) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return h("ul", { class: "barlist" }, items.map((item) => {
    const bar = h("span", { class: "bar" }, h("i"));
    bar.firstChild.style.width = `${Math.max(4, (item.value / max) * 100)}%`;
    const inner = [h("span", { class: "bl-label" }, item.label), bar, h("span", { class: "bl-value" }, item.value)];
    return h("li", null, onPick ? h("button", { type: "button", onclick: () => onPick(item) }, inner) : h("div", null, inner));
  }));
}
