// Fonctions communes à toutes les pages
async function api(path, options = {}) {
  const res = await fetch(path, { credentials: "same-origin", ...options });
  if (res.status === 401) { window.location.href = "/login"; throw new Error("Session expirée"); }
  const isJson = (res.headers.get("content-type") || "").includes("json");
  const data = isJson ? await res.json() : null;
  if (!res.ok) throw new Error((data && data.error) || `Erreur ${res.status}`);
  return data;
}

function apiJson(path, method, body) {
  return api(path, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

const LEVEL_CLASS = { INFO: "success", WARNING: "warning text-dark", ERROR: "danger", CRITICAL: "dark" };
const SEV_CLASS = { LOW: "secondary", MEDIUM: "info text-dark", HIGH: "warning text-dark", CRITICAL: "danger" };
const levelBadge = l => `<span class="badge bg-${LEVEL_CLASS[l] || "secondary"}">${esc(l)}</span>`;
const sevBadge = s => `<span class="badge bg-${SEV_CLASS[s] || "secondary"}">${esc(s)}</span>`;
const fmtDate = d => d ? new Date(d).toLocaleString("fr-FR") : "-";
const fmtNum = n => (n ?? 0).toLocaleString("fr-FR");

function toast(message, type = "primary") {
  const zone = document.getElementById("toast-zone");
  const el = document.createElement("div");
  el.className = `toast align-items-center text-bg-${type} border-0`;
  el.innerHTML = `<div class="d-flex"><div class="toast-body">${esc(message)}</div>
    <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button></div>`;
  zone.appendChild(el);
  new bootstrap.Toast(el, { delay: 5000 }).show();
  el.addEventListener("hidden.bs.toast", () => el.remove());
}

document.addEventListener("click", async e => {
  if (e.target.closest("#logout-btn")) {
    e.preventDefault();
    try { await api("/api/auth/logout", { method: "POST" }); } catch (_) { /* déjà déconnecté */ }
    window.location.href = "/login";
  }
});
