"use strict";

const sessionKey = "soc-admin-session";
const sessionToken = sessionStorage.getItem(sessionKey);
if (!sessionToken) window.location.replace("/");

const form = document.querySelector("#ai-settings-form");
const provider = document.querySelector("#ai-provider");
const baseURL = document.querySelector("#ai-base-url");
const model = document.querySelector("#ai-model");
const apiKey = document.querySelector("#ai-api-key");
const keyFields = document.querySelector("#ai-key-fields");
const keyState = document.querySelector("#ai-key-state");
const clearKey = document.querySelector("#ai-clear-key");
const message = document.querySelector("#ai-settings-message");
let displayedProvider = "";

async function adminAPI(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      Authorization: `Bearer ${sessionToken || ""}`,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
    },
  });
  if (response.status === 401) {
    sessionStorage.removeItem(sessionKey);
    window.location.replace("/");
    throw new Error("Session expirée ; reconnectez-vous.");
  }
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || `Erreur HTTP ${response.status}`);
  return result;
}

function updateProviderFields() {
  const isAPI = provider.value === "api";
  if (displayedProvider && displayedProvider !== provider.value) {
    baseURL.value = isAPI ? "https://api.openai.com/v1" : "http://127.0.0.1:11434";
    model.value = isAPI ? "gpt-4o-mini" : "llama3.1";
  }
  displayedProvider = provider.value;
  keyFields.hidden = !isAPI;
  document.querySelector("#ai-url-label").textContent = isAPI
    ? "URL de base de l’API (ex. https://api.openai.com/v1)"
    : "URL d’Ollama";
  document.querySelector("#ai-url-help").textContent = isAPI
    ? "Utilisez l’URL de base du fournisseur compatible OpenAI ; /chat/completions sera ajouté automatiquement."
    : "URL joignable depuis le serveur SOC, généralement http://127.0.0.1:11434.";
}

provider.addEventListener("change", updateProviderFields);
clearKey.addEventListener("change", () => {
  apiKey.disabled = clearKey.checked;
  if (clearKey.checked) apiKey.value = "";
});

async function loadSettings() {
  try {
    const settings = await adminAPI("/api/admin/ai-settings");
    provider.value = settings.provider;
    baseURL.value = settings.base_url;
    model.value = settings.model;
    document.querySelector("#ai-interval").value = settings.interval_seconds;
    keyState.textContent = settings.api_key_configured
      ? "Une clé API est enregistrée. Laissez le champ vide pour la conserver."
      : "Aucune clé API enregistrée.";
    updateProviderFields();
  } catch (error) {
    message.textContent = error.message;
    form.querySelectorAll("input, select, button").forEach((input) => { input.disabled = true; });
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = document.querySelector("#save-ai-settings");
  button.disabled = true;
  message.textContent = "";
  try {
    const result = await adminAPI("/api/admin/ai-settings", {
      method: "PUT",
      body: JSON.stringify({
        provider: provider.value,
        base_url: baseURL.value.trim(),
        model: model.value.trim(),
        interval_seconds: Number(document.querySelector("#ai-interval").value),
        api_key: apiKey.value,
        clear_api_key: clearKey.checked,
      }),
    });
    apiKey.value = "";
    clearKey.checked = false;
    apiKey.disabled = false;
    keyState.textContent = result.api_key_configured
      ? "Configuration enregistrée. La clé API est conservée de façon chiffrée."
      : "Configuration enregistrée. Aucune clé API enregistrée.";
    message.textContent = "Configuration IA enregistrée.";
    message.classList.add("success-message");
  } catch (error) {
    message.textContent = error.message;
    message.classList.remove("success-message");
  } finally {
    button.disabled = false;
  }
});

document.querySelector("#logout").addEventListener("click", async () => {
  try {
    await fetch("/api/auth/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${sessionToken || ""}` },
    });
  } finally {
    sessionStorage.removeItem(sessionKey);
    window.location.replace("/");
  }
});

loadSettings();
