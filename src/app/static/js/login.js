import "./theme.js";
import { brandMark } from "./icons.js";

document.getElementById("brandline").prepend(brandMark(28));
const form = document.getElementById("login-form");
const error = document.getElementById("login-error");

fetch("/api/public-info").then((r) => r.json()).then((info) => {
  if (info.demo && !info.password_sign_in) {
    form.classList.add("hidden");
    document.getElementById("demo-help").classList.remove("hidden");
  }
}).catch(() => { /* keep the form visible */ });

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.textContent = "";
  if (!form.username.value.trim() || !form.password.value) { error.textContent = "Enter your username and password."; return; }
  const button = form.querySelector("button");
  button.disabled = true;
  try {
    const response = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: form.username.value, password: form.password.value }) });
    if (response.ok) { window.location.assign("/"); return; }
    const data = await response.json().catch(() => ({}));
    error.textContent = data.error || "Sign-in failed.";
  } catch (err) {
    error.textContent = "AD-Sentinel is not reachable. Is the console window still open?";
  } finally {
    button.disabled = false;
  }
});
