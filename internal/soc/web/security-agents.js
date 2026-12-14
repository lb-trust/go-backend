"use strict";

const sessionKey = "soc-admin-session";
const agentList = document.querySelector("#security-agent-list");
const agentStatus = document.querySelector("#security-agent-status");
const groupFilterOptions = document.querySelector("#security-agent-group-options");
const osFilterOptions = document.querySelector("#security-agent-os-options");
const osCategories = ["windows-client", "windows-server", "linux", "freebsd", "macos"];
const alertWindowDays = 30;
const maxAlertGroups = 500;
const priorityLabels = {
  critical: "Critique",
  high: "Élevée",
  medium: "Moyenne",
  low: "Faible",
  unknown: "Inconnue",
};
const priorities = ["critical", "high", "medium", "low", "unknown"];
let agents = [];
let alerts = [];
let alertLoadError = "";
let alertWindowTruncated = false;
let loading = false;
let allGroupsSelected = true;
let allOSSelected = true;
const selectedGroups = new Set();
const selectedOS = new Set();

if (!sessionStorage.getItem(sessionKey)) {
  window.location.replace("/");
}

async function api(path) {
  const response = await fetch(path, {
    headers: { Authorization: `Bearer ${sessionStorage.getItem(sessionKey) || ""}` },
    cache: "no-store",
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

function alertsForAgent(agent) {
  return alerts.filter((alert) => {
    if (agent.id && alert.agent_id) return alert.agent_id === agent.id;
    if (agent.name && alert.agent_name) return alert.agent_name === agent.name;
    return Boolean(agent.ip && alert.agent_ip && agent.ip === alert.agent_ip);
  });
}

function vulnerabilityCounts(inventory) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  for (const software of inventory.software || []) {
    const priority = priorities.includes(software.priority) ? software.priority : "unknown";
    counts[priority] += Number(software.detections) || 0;
  }
  return counts;
}

function assessment(agent) {
  const inventory = agent.inventory;
  if (!inventory) return null;
  if (agent.inventoryError || alertLoadError) return null;
  const agentAlerts = alertsForAgent(agent);
  const vulns = vulnerabilityCounts(inventory);
  const criticalAlerts = agentAlerts.filter((alert) => alert.rule_level >= 12);
  const highAlerts = agentAlerts.filter((alert) => alert.rule_level >= 10 && alert.rule_level < 12);
  const suspiciousEvents = agentAlerts.filter((alert) => alert.rule_level >= 7);
  const vulnerabilityPenalty = Math.min(
    60,
    vulns.critical * 10 + vulns.high * 6 + vulns.medium * 3 + vulns.low,
  );
  const alertPenalty = Math.min(
    40,
    criticalAlerts.length * 8 + highAlerts.length * 4
      + suspiciousEvents.filter((alert) => alert.rule_level < 10).length * 2,
  );
  return {
    score: Math.max(0, 100 - vulnerabilityPenalty - alertPenalty),
    alerts: agentAlerts,
    criticalAlerts,
    suspiciousEvents,
    vulnerabilityCounts: vulns,
    vulnerabilityTotal: Object.values(vulns).reduce((total, count) => total + count, 0),
  };
}

function scoreDescription(score) {
  if (score === null) return { label: "Données incomplètes", className: "security-unknown" };
  if (score >= 85) return { label: "Bon", className: "security-good" };
  if (score >= 65) return { label: "À surveiller", className: "security-watch" };
  if (score >= 40) return { label: "Risque élevé", className: "security-risk" };
  return { label: "Risque critique", className: "security-critical" };
}

function operatingSystemCategory(agent) {
  const inventory = agent.inventory;
  const os = `${inventory?.os_platform || agent.os_platform || ""} ${inventory?.os_name || agent.os_name || ""}`
    .toLocaleLowerCase("fr-FR");
  if (/\bwindows\b/.test(os)) return /\bserver\b/.test(os) ? "windows-server" : "windows-client";
  if (/\bfreebsd\b/.test(os)) return "freebsd";
  if (/\b(macos|mac\s*os|darwin)\b/.test(os)) return "macos";
  if (/\b(linux|ubuntu|debian|fedora|rhel|red hat|rocky|alma linux|almalinux|centos|oracle linux|alpine|arch|manjaro|opensuse|suse|sles|kali|raspbian|gentoo|slackware)\b/.test(os)) {
    return "linux";
  }
  return "";
}

function updateFilterLabels() {
  document.querySelector("#security-agent-group-selection-label").textContent = allGroupsSelected
    ? "Tout"
    : `${selectedGroups.size} sélectionné${selectedGroups.size > 1 ? "s" : ""}`;
  document.querySelector("#security-agent-os-selection-label").textContent = allOSSelected
    ? "Tout"
    : `${selectedOS.size} sélectionné${selectedOS.size > 1 ? "s" : ""}`;
}

function renderGroupFilterOptions() {
  const groups = [...new Set(agents.flatMap((agent) => agent.groups || []))]
    .sort((left, right) => left.localeCompare(right, "fr-FR", { sensitivity: "base" }));
  for (const group of selectedGroups) {
    if (!groups.includes(group)) selectedGroups.delete(group);
  }
  groupFilterOptions.replaceChildren();
  for (const group of groups) {
    const label = document.createElement("label");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.value = group;
    checkbox.checked = selectedGroups.has(group);
    checkbox.addEventListener("change", () => {
      allGroupsSelected = false;
      if (checkbox.checked) selectedGroups.add(group);
      else selectedGroups.delete(group);
      document.querySelector("#security-agent-all-groups").checked = false;
      updateFilterLabels();
      renderAgents();
    });
    label.append(checkbox, document.createTextNode(` ${group}`));
    groupFilterOptions.append(label);
  }
  updateFilterLabels();
}

function visibleAgents() {
  const query = document.querySelector("#security-agent-search").value.trim().toLocaleLowerCase("fr-FR");
  const matching = agents.filter((agent) =>
    [agent.name, agent.id, agent.ip].some((value) =>
      (value || "").toLocaleLowerCase("fr-FR").includes(query))
      && (allGroupsSelected || (agent.groups || []).some((group) => selectedGroups.has(group)))
      && (allOSSelected || selectedOS.has(operatingSystemCategory(agent))),
  );
  const sort = document.querySelector("#security-agent-sort").value;
  return matching.sort((left, right) => {
    if (sort === "name-asc") {
      return (left.name || "").localeCompare(right.name || "", "fr-FR", { sensitivity: "base" });
    }
    const leftScore = assessment(left)?.score;
    const rightScore = assessment(right)?.score;
    if ((leftScore === undefined || leftScore === null)
      && (rightScore === undefined || rightScore === null)) return 0;
    if (leftScore === undefined || leftScore === null) return 1;
    if (rightScore === undefined || rightScore === null) return -1;
    return sort === "score-desc" ? rightScore - leftScore : leftScore - rightScore;
  });
}

function renderAgents() {
  const visible = visibleAgents();
  agentList.replaceChildren();
  for (const agent of visible) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "wazuh-agent security-agent-card";
    const main = document.createElement("span");
    main.className = "security-agent-card-main";
    const name = document.createElement("strong");
    name.textContent = agent.name || `Agent ${agent.id}`;
    const details = document.createElement("span");
    details.textContent = [
      `ID : ${agent.id}`,
      agent.ip ? `IP : ${agent.ip}` : "",
      agent.groups?.length ? `Groupes : ${agent.groups.join(", ")}` : "",
    ].filter(Boolean).join(" · ");
    main.append(name, details);

    const summary = assessment(agent);
    const score = document.createElement("span");
    score.className = "security-agent-card-score";
    const scoreValue = document.createElement("strong");
    scoreValue.textContent = summary ? `${summary.score}/100` : agent.inventoryError || alertLoadError
      ? "Indisponible"
      : "Calcul…";
    const suspiciousEventCount = summary?.suspiciousEvents.reduce(
      (total, alert) => total + (Number(alert.occurrences) || 0),
      0,
    );
    const scoreLabel = document.createElement("span");
    scoreLabel.textContent = summary
      ? `${summary.criticalAlerts.length} alerte(s) critique(s) · ${suspiciousEventCount} événement(s) suspect(s) · ${summary.vulnerabilityTotal} vulnérabilité(s)`
      : "Score indicatif";
    score.append(scoreValue, scoreLabel);
    const connection = document.createElement("span");
    connection.className = "badge security-good";
    connection.textContent = "Connecté au manager";
    button.append(main, score, connection);
    button.addEventListener("click", () => showAgentDetails(agent));
    item.append(button);
    agentList.append(item);
  }
  if (!loading) {
    agentStatus.textContent = visible.length
      ? `${visible.length} agent(s) affiché(s) sur ${agents.length}.`
      : agents.length ? "Aucun agent ne correspond à la recherche et aux filtres." : "Aucun agent actif trouvé.";
  }
}

function setDetailText(selector, value) {
  document.querySelector(selector).textContent = value;
}

function formatTime(value) {
  if (!value) return "Date inconnue";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Date inconnue" : date.toLocaleString("fr-FR");
}

function updateState(counts, inventoryAvailable) {
  if (!inventoryAvailable) return "Indisponible";
  if (counts.critical > 0) return "Urgent : correctifs critiques détectés";
  if (counts.high > 0) return "Prioritaire : correctifs élevés détectés";
  if (counts.medium > 0 || counts.low > 0) return "À traiter : vulnérabilités détectées";
  if (counts.unknown > 0) return "À qualifier";
  return "Aucune vulnérabilité détectée";
}

function renderVulnerabilityDetails(agent) {
  const body = document.querySelector("#security-agent-vulnerability-body");
  const summary = document.querySelector("#security-agent-vulnerability-summary");
  const empty = document.querySelector("#security-agent-empty-vulnerabilities");
  const warning = document.querySelector("#security-agent-vulnerability-limit");
  body.replaceChildren();
  summary.replaceChildren();
  warning.hidden = true;
  if (!agent.inventory) {
    empty.hidden = false;
    empty.textContent = agent.inventoryError || "Inventaire des vulnérabilités indisponible.";
    return;
  }

  const counts = vulnerabilityCounts(agent.inventory);
  for (const priority of priorities) {
    const badge = document.createElement("span");
    badge.className = `badge ${priority}`;
    badge.textContent = `${priorityLabels[priority]} : ${counts[priority]}`;
    summary.append(badge);
  }
  const software = agent.inventory.software || [];
  empty.hidden = software.length > 0;
  for (const item of software) {
    const row = document.createElement("tr");
    const name = document.createElement("td");
    name.textContent = item.name || "Inconnu";
    const version = document.createElement("td");
    version.textContent = item.version || "Inconnue";
    const priority = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `badge ${priorities.includes(item.priority) ? item.priority : "unknown"}`;
    badge.textContent = priorityLabels[item.priority] || priorityLabels.unknown;
    priority.append(badge);
    const detections = document.createElement("td");
    detections.textContent = String(item.detections || 0);
    row.append(name, version, priority, detections);
    body.append(row);
  }
  if (agent.inventory.truncated) {
    warning.hidden = false;
    warning.textContent = "L’inventaire est limité à 10 000 détections ; certains logiciels peuvent ne pas apparaître.";
  }
}

function renderSuspiciousEvents(events) {
  const list = document.querySelector("#security-agent-suspicious-events");
  const empty = document.querySelector("#security-agent-empty-events");
  list.replaceChildren();
  const sortedEvents = [...events].sort((left, right) =>
    new Date(right.last_seen || right.timestamp) - new Date(left.last_seen || left.timestamp),
  );
  document.querySelector("#security-agent-suspicious-count").textContent =
    `(${events.length} groupe(s) d’alertes)`;
  empty.hidden = events.length > 0;
  empty.textContent = alertLoadError
    ? "Les événements ne sont pas disponibles car les alertes n’ont pas pu être chargées."
    : "Aucun événement suspect trouvé sur cette période.";
  for (const alert of sortedEvents.slice(0, 30)) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.className = "security-event";
    button.type = "button";
    button.addEventListener("click", () => showSuspiciousEventDetails(alert));
    const heading = document.createElement("div");
    heading.className = "security-event-heading";
    const level = document.createElement("span");
    level.className = `badge ${alert.rule_level >= 12 ? "critical" : alert.rule_level >= 10 ? "high" : "medium"}`;
    level.textContent = `Niveau Wazuh ${alert.rule_level}`;
    const date = document.createElement("time");
    date.textContent = formatTime(alert.last_seen || alert.timestamp);
    heading.append(level, date);
    const description = document.createElement("p");
    description.textContent = alert.description || "Aucune description";
    button.append(heading, description);
    item.append(button);
    list.append(item);
  }
}

function showSuspiciousEventDetails(alert) {
  const dialog = document.querySelector("#security-alert-dialog");
  setDetailText(
    "#security-alert-heading",
    `Règle ${alert.rule_id} · niveau ${alert.rule_level}/15 · ${alert.description || "Aucune description"}`,
  );
  setDetailText(
    "#security-alert-occurrences",
    `${alert.occurrences} ${alert.occurrences > 1 ? "occurrences" : "occurrence"}`,
  );
  setDetailText("#security-alert-first-seen", formatTime(alert.first_seen));
  setDetailText("#security-alert-last-seen", formatTime(alert.last_seen));
  setDetailText("#security-alert-agent", alert.agent_name || alert.agent_id || "—");
  setDetailText("#security-alert-source", alert.source_ip || "—");
  setDetailText("#security-alert-destination", alert.dest_ip || "—");
  setDetailText("#security-alert-location", alert.location || "—");
  setDetailText("#security-alert-raw", JSON.stringify(alert.raw || {}, null, 2));
  dialog.showModal();
}

function showAgentDetails(agent) {
  const dialog = document.querySelector("#security-agent-dialog");
  const summary = assessment(agent);
  const counts = agent.inventory ? vulnerabilityCounts(agent.inventory) : null;
  const agentAlerts = alertLoadError ? [] : alertsForAgent(agent);
  const criticalAlerts = agentAlerts.filter((alert) => alert.rule_level >= 12);
  const suspiciousEvents = agentAlerts.filter((alert) => alert.rule_level >= 7);
  const label = scoreDescription(summary?.score ?? null);
  const badge = document.querySelector("#security-agent-score-label");
  badge.className = `badge ${label.className}`;
  badge.textContent = label.label;
  setDetailText("#security-agent-heading", agent.name || `Agent ${agent.id}`);
  setDetailText("#security-agent-score", summary ? `${summary.score}/100` : "Indisponible");
  setDetailText("#security-agent-connection", "Connecté au manager Wazuh");
  setDetailText("#security-agent-update-state", updateState(counts || {}, Boolean(agent.inventory)));
  setDetailText(
    "#security-agent-critical-alerts",
    alertLoadError ? "Indisponible" : `${criticalAlerts.length} groupe(s)`,
  );
  setDetailText(
    "#security-agent-vulnerabilities",
    counts ? `${Object.values(counts).reduce((total, count) => total + count, 0)} détection(s)` : "Indisponible",
  );
  setDetailText("#security-agent-identity", `${agent.name || "Nom inconnu"} · ID ${agent.id}`);
  setDetailText("#security-agent-ip", agent.ip || "Inconnue");
  setDetailText("#security-agent-groups", agent.groups?.length ? agent.groups.join(", ") : "Aucun groupe connu");
  setDetailText(
    "#security-agent-alert-window",
    alertLoadError ? "Indisponible" : `${agentAlerts.length} groupe(s) sur 30 jours`,
  );
  setDetailText(
    "#security-agent-update-note",
    agent.inventory
      ? "Cette indication s’appuie sur les vulnérabilités remontées par Wazuh. « Aucune vulnérabilité détectée » ne garantit pas que tous les logiciels sont à jour."
      : "La connexion au manager est active, mais l’inventaire Wazuh des vulnérabilités n’a pas pu être lu.",
  );
  setDetailText(
    "#security-agent-detail-error",
    [agent.inventoryError, alertLoadError].filter(Boolean).join(" "),
  );
  renderVulnerabilityDetails(agent);
  renderSuspiciousEvents(suspiciousEvents);
  dialog.showModal();
}

async function refresh() {
  if (loading) return;
  loading = true;
  const button = document.querySelector("#refresh-security-agents");
  button.disabled = true;
  document.querySelector("#security-agent-error").textContent = "";
  document.querySelector("#security-agent-data-limit").hidden = true;
  agents = [];
  agentList.replaceChildren();
  alerts = [];
  alertLoadError = "";
  alertWindowTruncated = false;
  agentStatus.textContent = "Chargement des agents et des données de sécurité…";
  try {
    agents = await api("/api/vulnerabilities/agents");
    agents = agents.map((agent) => ({ ...agent, inventory: null, inventoryError: "" }));
    renderGroupFilterOptions();
    renderAgents();
    const since = new Date(Date.now() - alertWindowDays * 24 * 60 * 60 * 1000).toISOString();
    try {
      alerts = await api(`/api/alerts?limit=${maxAlertGroups}&since=${encodeURIComponent(since)}`);
      alertWindowTruncated = alerts.length === maxAlertGroups;
    } catch (error) {
      alertLoadError = error.message;
      document.querySelector("#security-agent-error").textContent =
        `Les alertes n’ont pas pu être chargées : ${error.message}`;
    }

    for (let index = 0; index < agents.length; index += 5) {
      const batch = agents.slice(index, index + 5);
      agentStatus.textContent =
        `Analyse des vulnérabilités des agents ${index + 1}-${index + batch.length}/${agents.length}…`;
      await Promise.all(batch.map(async (agent) => {
        try {
          agent.inventory = await api(`/api/vulnerabilities?search=${encodeURIComponent(agent.id)}`);
        } catch (error) {
          agent.inventoryError = error.message;
        }
      }));
      renderAgents();
    }
    if (alertWindowTruncated) {
      const limitNote = document.querySelector("#security-agent-data-limit");
      limitNote.hidden = false;
      limitNote.textContent =
        `Le backend a renvoyé les ${maxAlertGroups} groupes d’alertes les plus récents : les scores peuvent sous-estimer les alertes plus anciennes de la période.`;
    } else {
      document.querySelector("#security-agent-data-limit").hidden = true;
    }
    if (agents.some((agent) => agent.inventoryError)) {
      document.querySelector("#security-agent-error").textContent =
        "Certains inventaires sont indisponibles ; les scores correspondants ne sont pas calculés.";
    }
  } catch (error) {
    agentList.replaceChildren();
    agentStatus.textContent = "Impossible de charger la liste des agents Wazuh.";
    document.querySelector("#security-agent-error").textContent = error.message;
  } finally {
    loading = false;
    button.disabled = false;
    renderAgents();
  }
}

document.querySelector("#security-agent-search").addEventListener("input", renderAgents);
document.querySelector("#security-agent-sort").addEventListener("change", renderAgents);
document.querySelector("#security-agent-all-groups").addEventListener("change", (event) => {
  allGroupsSelected = event.currentTarget.checked;
  selectedGroups.clear();
  groupFilterOptions.querySelectorAll('input[type="checkbox"]').forEach((checkbox) => {
    checkbox.checked = false;
  });
  updateFilterLabels();
  renderAgents();
});
document.querySelector("#security-agent-all-os").addEventListener("change", (event) => {
  allOSSelected = event.currentTarget.checked;
  selectedOS.clear();
  osFilterOptions.querySelectorAll('input[type="checkbox"]').forEach((checkbox) => {
    checkbox.checked = false;
  });
  updateFilterLabels();
  renderAgents();
});
osFilterOptions.addEventListener("change", (event) => {
  const checkbox = event.target;
  if (!(checkbox instanceof HTMLInputElement) || !osCategories.includes(checkbox.value)) return;
  allOSSelected = false;
  if (checkbox.checked) selectedOS.add(checkbox.value);
  else selectedOS.delete(checkbox.value);
  document.querySelector("#security-agent-all-os").checked = false;
  updateFilterLabels();
  renderAgents();
});
document.addEventListener("click", (event) => {
  for (const filter of document.querySelectorAll(".security-agent-filters .agent-multifilter[open]")) {
    if (!filter.contains(event.target)) filter.open = false;
  }
});
document.querySelector("#refresh-security-agents").addEventListener("click", refresh);
document.querySelector("#close-security-agent").addEventListener("click", () => {
  document.querySelector("#security-agent-dialog").close();
});
const suspiciousEventDialog = document.querySelector("#security-alert-dialog");
document.querySelector("#close-security-alert").addEventListener("click", () => {
  suspiciousEventDialog.close();
});
document.querySelector("#security-agent-dialog").addEventListener("click", (event) => {
  if (event.target === event.currentTarget) event.currentTarget.close();
});
suspiciousEventDialog.addEventListener("click", (event) => {
  if (event.target === event.currentTarget) event.currentTarget.close();
});

refresh();
