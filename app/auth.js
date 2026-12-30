const registerForm = document.querySelector("#register-form");
const loginForm = document.querySelector("#login-form");
const message = document.querySelector("#form-message");

const registeredAt = document.querySelector("#registered_at");
if (registeredAt) {
  registeredAt.value = new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date());
}

function showMessage(text, type) {
  message.textContent = text;
  message.className = `message ${type}`;
}

async function submitAuth(event, endpoint) {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button[type='submit']");
  const data = Object.fromEntries(new FormData(form));

  button.disabled = true;
  showMessage("Please wait...", "");
  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
    });
    const result = await response.json();
    if (!response.ok) {
      showMessage(result.error || "Something went wrong.", "error");
      alert(result.error || "Something went wrong.");
      return;
    }
    showMessage(result.message, "success");
    alert(result.message);
    if (endpoint === "/api/auth/login") {
      window.location.assign("/app/dashboard.html");
    } else if (endpoint === "/api/auth/register") {
      window.setTimeout(() => window.location.assign("/app/login.html"), 900);
    }
  } catch {
    showMessage("Unable to reach the server. Please try again.", "error");
  } finally {
    button.disabled = false;
  }
}

registerForm?.addEventListener("submit", (event) => submitAuth(event, "/api/auth/register"));
loginForm?.addEventListener("submit", (event) => submitAuth(event, "/api/auth/login"));
