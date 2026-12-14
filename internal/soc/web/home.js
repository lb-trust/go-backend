"use strict";

const sessionKey = "soc-admin-session";
const setupPanel = document.querySelector("#setup-panel");
const loginPanel = document.querySelector("#login-panel");
const homeDashboard = document.querySelector("#home-dashboard");
const headerActions = document.querySelector("#header-actions");
const setupForm = document.querySelector("#setup-form");
const loginForm = document.querySelector("#login-form");
const menu = document.querySelector("#account-menu");

function showLogin(error = "") {
  homeDashboard.hidden = true;
  headerActions.hidden = true;
  setupPanel.hidden = true;
  loginPanel.hidden = false;
  document.body.classList.add("auth-screen");
  document.querySelector("#login-error").textContent = error;
}

function showHome() {
  setupPanel.hidden = true;
  loginPanel.hidden = true;
  homeDashboard.hidden = false;
  headerActions.hidden = false;
  document.body.classList.remove("auth-screen");
  document.querySelector("#home-error").textContent = "";
}

setupForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = setupForm.querySelector("button[type=submit]");
  const errorMessage = document.querySelector("#setup-error");
  button.disabled = true;
  errorMessage.textContent = "";
  const username = document.querySelector("#setup-username").value.trim();
  try {
    const response = await fetch("/api/setup/admin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username,
        password: document.querySelector("#setup-password").value,
        confirm_password: document.querySelector("#setup-confirm-password").value,
      }),
    });
    const result = response.status === 201 ? {} : await response.json();
    if (!response.ok) throw new Error(result.error || `Erreur HTTP ${response.status}`);
    setupPanel.hidden = true;
    loginPanel.hidden = false;
    document.querySelector("#username").value = username;
    setupForm.reset();
    document.querySelector("#password").focus();
  } catch (error) {
    errorMessage.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const errorMessage = document.querySelector("#login-error");
  errorMessage.textContent = "";
  const button = loginForm.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: document.querySelector("#username").value.trim(),
        password: document.querySelector("#password").value,
      }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Erreur HTTP ${response.status}`);
    sessionStorage.setItem(sessionKey, result.token);
    document.querySelector("#password").value = "";
    showHome();
  } catch (error) {
    errorMessage.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

document.querySelector("#logout").addEventListener("click", async () => {
  const token = sessionStorage.getItem(sessionKey);
  try {
    if (token) {
      const response = await fetch("/api/auth/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!response.ok) throw new Error(`Erreur HTTP ${response.status}`);
    }
    sessionStorage.removeItem(sessionKey);
    menu.open = false;
    showLogin();
  } catch (error) {
    document.querySelector("#home-error").textContent =
      `Impossible de fermer la session côté serveur : ${error.message}`;
  }
});

async function initializeHome() {
  try {
    const response = await fetch("/api/setup/status", { cache: "no-store" });
    const status = await response.json();
    if (!response.ok) throw new Error(status.error || `Erreur HTTP ${response.status}`);
    if (status.required) {
      sessionStorage.removeItem(sessionKey);
      setupPanel.hidden = false;
      return;
    }
    if (sessionStorage.getItem(sessionKey)) {
      showHome();
    } else {
      showLogin();
    }
  } catch (error) {
    showLogin(error.message);
  }
}

initializeHome();
