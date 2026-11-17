// Original AD-Sentinel line icons (20 px grid, 1.5 px stroke) and the brand mark.
import { h } from "./dom.js";

const PATHS = {
  overview: ["M3.5 11.5a6.5 6.5 0 0 1 13 0", "M10 11.5l3-3.2", "M3 15h14"],
  queue: ["M4 5.5l1.4 1.4L8 4.3", "M11 5.5h5.5", "M4 10.5l1.4 1.4L8 9.3", "M11 10.5h5.5", "M4.2 15.5h3.3", "M11 15.5h5.5"],
  identities: ["M10 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6z", "M4 16.5c.7-2.6 3-4 6-4s5.3 1.4 6 4"],
  findings: ["M10 2.8l5.8 2v4.6c0 3.6-2.3 6.3-5.8 7.8-3.5-1.5-5.8-4.2-5.8-7.8V4.8z", "M10 7v3.6", "M10 13.1v.2"],
  analyst: ["M4 4.5h12a1 1 0 0 1 1 1v7a1 1 0 0 1-1 1h-5.2L7 16.8v-3.3H4a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1z", "M6.5 8h7", "M6.5 10.6h4.5"],
  reports: ["M5.5 2.8h6l3 3v11.4h-9z", "M11.5 2.8v3h3", "M7.8 10h4.4", "M7.8 13h4.4"],
  settings: ["M3 6h8.5", "M15 6h2", "M13.2 7.8a1.8 1.8 0 1 0 0-3.6 1.8 1.8 0 0 0 0 3.6z", "M3 14h2", "M8.5 14H17", "M6.8 15.8a1.8 1.8 0 1 0 0-3.6 1.8 1.8 0 0 0 0 3.6z"],
  search: ["M9 14.5a5.5 5.5 0 1 0 0-11 5.5 5.5 0 0 0 0 11z", "M13.2 13.2l3.6 3.6"],
  close: ["M5 5l10 10", "M15 5L5 15"],
  chevronRight: ["M7.5 4.5l5.5 5.5-5.5 5.5"],
  chevronDown: ["M4.5 7.5l5.5 5.5 5.5-5.5"],
  chevronLeft: ["M12.5 4.5L7 10l5.5 5.5"],
  plus: ["M10 4v12", "M4 10h12"],
  download: ["M10 3v9.5", "M6 9l4 4 4-4", "M4 16.5h12"],
  external: ["M8 4.5H4.5v11h11V12", "M11 3.5h5.5V9", "M16.2 3.8L9.5 10.5"],
  check: ["M4 10.5l4 4 8-9"],
  alert: ["M10 3.2l7.2 12.8H2.8z", "M10 8v3.6", "M10 13.9v.2"],
  clock: ["M10 17a7 7 0 1 0 0-14 7 7 0 0 0 0 14z", "M10 6v4.2l2.8 1.8"],
  link: ["M8.5 11.5a3 3 0 0 0 4.2 0l3-3a3 3 0 0 0-4.2-4.2l-1 1", "M11.5 8.5a3 3 0 0 0-4.2 0l-3 3a3 3 0 0 0 4.2 4.2l1-1"],
  menu: ["M3 5.5h14", "M3 10h14", "M3 14.5h14"],
  copy: ["M7 7h9.5v9.5H7z", "M4 13V3.5h9"],
  stop: ["M5.5 5.5h9v9h-9z"],
  send: ["M10 16V4.5", "M5 9.2l5-5 5 5"],
  panel: ["M3 4.5h14v11H3z", "M12 4.5v11"],
  refresh: ["M16 10a6 6 0 1 1-1.8-4.3", "M16.5 3.5v3.2h-3.2"],
  filter: ["M3.5 5h13", "M6 10h8", "M8.5 15h3"],
  print: ["M6 7V3.5h8V7", "M6 13.5H3.5V7h13v6.5H14", "M6 11.5h8v5H6z"],
  arrowRight: ["M4 10h12", "M11.5 5.5L16 10l-4.5 4.5"],
  lock: ["M5 9h10v7.5H5z", "M7 9V6.5a3 3 0 0 1 6 0V9"],
  doc: ["M5.5 2.8h6l3 3v11.4h-9z", "M11.5 2.8v3h3"],
  table: ["M3 4.5h14v11H3z", "M3 8.5h14", "M3 12h14", "M8 4.5v11"],
  person: ["M10 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6z", "M4 16.5c.7-2.6 3-4 6-4s5.3 1.4 6 4"],
  signout: ["M8 3.5H4v13h4", "M8.5 10h8", "M13.5 6.5L17 10l-3.5 3.5"],
  info: ["M10 17a7 7 0 1 0 0-14 7 7 0 0 0 0 14z", "M10 9.2v4.3", "M10 6.6v.2"],
};

export function icon(name, size = 18) {
  return h("svg:svg", { class: "icon", viewBox: "0 0 20 20", width: size, height: size, fill: "none", stroke: "currentColor",
    "stroke-width": "1.5", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", focusable: "false" },
    (PATHS[name] || []).map((d) => h("svg:path", { d })));
}

// Brand mark: a keyhole that is also a person. Access and identity in one shape.
export function brandMark(size = 28) {
  return h("svg:svg", { class: "brandmark", viewBox: "0 0 28 28", width: size, height: size, "aria-hidden": "true", focusable: "false" },
    h("svg:rect", { class: "bm-tile", x: 0, y: 0, width: 28, height: 28, rx: 7 }),
    h("svg:circle", { class: "bm-figure", cx: 14, cy: 10.6, r: 3.7 }),
    h("svg:path", { class: "bm-figure", d: "M12.2 13.2h3.6l2.2 8.3h-8z" }));
}

// Evidence-state marks. Shape carries the meaning; colour only reinforces it.
const STATE_SHAPES = {
  verified: () => [h("svg:circle", { cx: 8, cy: 8, r: 7, class: "fill" }), h("svg:path", { d: "M4.8 8.3l2.2 2.2 4.2-4.6", class: "cut" })],
  observed: () => [h("svg:circle", { cx: 8, cy: 8, r: 6.25, class: "ring" }), h("svg:circle", { cx: 8, cy: 8, r: 2.6, class: "fill" })],
  unverified: () => [h("svg:circle", { cx: 8, cy: 8, r: 6.25, class: "ring" }), h("svg:path", { d: "M8 1.75a6.25 6.25 0 0 0 0 12.5z", class: "fill" })],
  not_verified: () => [h("svg:circle", { cx: 8, cy: 8, r: 6.25, class: "ring" }), h("svg:path", { d: "M5.6 5.6l4.8 4.8M10.4 5.6l-4.8 4.8", class: "line" })],
  missing: () => [h("svg:circle", { cx: 8, cy: 8, r: 6.25, class: "ring dashed" })],
  unknown: () => [h("svg:circle", { cx: 8, cy: 8, r: 6.25, class: "ring" }), h("svg:path", { d: "M5.2 8h5.6", class: "line" })],
  conflict: () => [h("svg:path", { d: "M8 .9L15.1 8 8 15.1.9 8z", class: "fill" }), h("svg:path", { d: "M8 4.6v4M8 10.9v.2", class: "cut" })],
};

export function stateGlyph(state, size = 16) {
  const draw = STATE_SHAPES[state] || STATE_SHAPES.unknown;
  return h("svg:svg", { class: `glyph g-${state}`, viewBox: "0 0 16 16", width: size, height: size, "aria-hidden": "true", focusable: "false" }, draw());
}
