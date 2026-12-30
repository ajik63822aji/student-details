const accountButton = document.querySelector("#account-button");
const accountMenu = document.querySelector("#account-menu");
const logoutButton = document.querySelector("#logout-button");

accountButton.addEventListener("click", () => {
  const open = accountMenu.classList.toggle("open");
  accountButton.setAttribute("aria-expanded", String(open));
});

document.addEventListener("click", (event) => {
  if (!event.target.closest(".account-wrap")) {
    accountMenu.classList.remove("open");
    accountButton.setAttribute("aria-expanded", "false");
  }
});

logoutButton.addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST" });
  window.location.replace("/app/login.html");
});

async function loadAccount() {
  try {
    const response = await fetch("/api/auth/me", { cache: "no-store" });
    if (response.status === 401) {
      window.location.replace("/app/login.html");
      return;
    }
    const result = await response.json();
    if (!response.ok || !result.authenticated) {
      window.location.replace("/app/login.html");
      return;
    }

    const user = result.user;
    const initials = user.name
      .split(/\s+/)
      .slice(0, 2)
      .map((part) => part.charAt(0).toUpper())
      .join("");
    document.querySelector("#avatar").textContent = initials;
    document.querySelector("#account-name").textContent = user.name;
    document.querySelector("#account-email").textContent = user.email;
    document.querySelector("#welcome-name").textContent = `Welcome back, ${user.name.split(/\s+/)[0]}`;
  } catch {
    window.location.replace("/app/login.html");
  }
}

document.querySelector("#today-date").textContent = new Intl.DateTimeFormat(undefined, {
  dateStyle: "full",
}).format(new Date());

loadAccount();
