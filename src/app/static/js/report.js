const embedded = new URLSearchParams(window.location.search).get("embed") === "1" && window.self !== window.top;
if (embedded) document.documentElement.classList.add("embed");
document.getElementById("print").addEventListener("click", () => window.print());
