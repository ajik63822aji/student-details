const loginSection = document.querySelector("#admin-login");
const adminShell = document.querySelector("#admin-shell");
const loginForm = document.querySelector("#admin-login-form");
const loginMessage = document.querySelector("#admin-login-message");

async function api(path, options = {}) {
  const response = await fetch(path, options);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "Request failed.");
  return result;
}

function showLoginError(message) {
  loginMessage.textContent = message;
  loginMessage.style.color = "#b42318";
  alert(message);
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  loginMessage.textContent = "";
  const data = Object.fromEntries(new FormData(loginForm));
  try {
    await api("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
    });
    const me = await api("/api/auth/me");
    if (!me.user.is_admin) {
      showLoginError("This account does not have administrator access.");
      await fetch("/api/auth/logout", { method: "POST" });
      return;
    }
    alert("Administrator login successful.");
    loginSection.style.display = "none";
    adminShell.classList.add("active");
    loadAdmin();
  } catch (error) {
    showLoginError(error.message);
  }
});

async function loadAdmin() {
  try {
    const [usersResult, activityResult] = await Promise.all([
      api("/api/admin/users"),
      api("/api/admin/login-activity"),
    ]);
    renderUsers(usersResult.users);
    renderActivity(activityResult.activity);
  } catch (error) {
    alert(error.message);
  }
}

function renderUsers(users) {
  const visibleUsers = users.filter((user) => !user.is_admin);
  document.querySelector("#total-users").textContent = visibleUsers.length;
  document.querySelector("#banned-users").textContent =
    visibleUsers.filter((user) => user.is_banned).length;
  document.querySelector("#users-table").innerHTML = visibleUsers.map((user) => `
    <tr>
      <td>${escapeHtml(user.name)}</td>
      <td>${escapeHtml(user.email)}</td>
      <td>${escapeHtml(user.whatsapp)}</td>
      <td>${escapeHtml(new Date(user.registered_at).toLocaleString())}</td>
      <td><span class="status ${user.is_banned ? "banned" : ""}">${user.is_banned ? "Banned" : "Active"}</span></td>
      <td>
        <button class="action-button" data-action="ban" data-id="${user.id}" data-banned="${user.is_banned ? "0" : "1"}">${user.is_banned ? "Unban" : "Ban"}</button>
        <button class="action-button danger" data-action="delete" data-id="${user.id}">Delete</button>
      </td>
    </tr>
  `).join("");
}

function renderActivity(activity) {
  document.querySelector("#successful-logins").textContent =
    activity.filter((item) => item.success).length;
  document.querySelector("#activity-table").innerHTML = activity.map((item) => `
    <tr>
      <td>${escapeHtml(item.email)}</td>
      <td><span class="status ${item.success ? "" : "banned"}">${item.success ? "Success" : "Failed"}</span></td>
      <td>${escapeHtml(item.ip_address || "-")}</td>
      <td>${escapeHtml(new Date(item.created_at).toLocaleString())}</td>
    </tr>
  `).join("");
}

async function handleAction(event) {
  const button = event.target.closest("[data-action]");
  if (!button) return;
  const id = button.dataset.id;
  if (button.dataset.action === "delete" && !confirm("Delete this user permanently?")) return;
  try {
    if (button.dataset.action === "delete") {
      await api("/api/admin/user/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id }),
      });
      alert("User deleted.");
    } else {
      const banned = button.dataset.banned === "1";
      await api("/api/admin/user/ban", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id, banned }),
      });
      alert(banned ? "User banned." : "User unbanned.");
    }
    loadAdmin();
  } catch (error) {
    alert(error.message);
  }
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

document.querySelector("#users-table").addEventListener("click", handleAction);
document.querySelector("#admin-logout").addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST" });
  window.location.reload();
});

async function checkSession() {
  try {
    const me = await api("/api/auth/me");
    if (!me.user.is_admin) return;
    loginSection.style.display = "none";
    adminShell.classList.add("active");
    loadAdmin();
  } catch {
    loginSection.style.display = "grid";
  }
}

checkSession();
