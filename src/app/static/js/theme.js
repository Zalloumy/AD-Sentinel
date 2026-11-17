// Light / dark / system theme. The choice is a per-browser convenience only.
const KEY = "ad-sentinel-theme";

export function getTheme() {
  try {
    const saved = localStorage.getItem(KEY);
    return ["light", "dark", "system"].includes(saved) ? saved : "system";
  } catch (err) { return "system"; }
}

export function applyTheme(choice) {
  const root = document.documentElement;
  if (choice === "light" || choice === "dark") root.setAttribute("data-theme", choice);
  else root.removeAttribute("data-theme");
  // A user can change the theme in Settings or the account menu. Keep both selectors in sync.
  document.querySelectorAll("[data-sentinel-theme]").forEach((control) => control.set?.(choice));
}

export function setTheme(choice) {
  try { localStorage.setItem(KEY, choice); } catch (err) { /* storage unavailable: still applies for this page */ }
  applyTheme(choice);
}

applyTheme(getTheme());
