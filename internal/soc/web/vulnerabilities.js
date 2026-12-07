"use strict";

const sessionKey = "soc-admin-session";
const agentSearch = document.querySelector("#agent-search");
const agentList = document.querySelector("#wazuh-agent-list");
const agentListMessage = document.querySelector("#agent-list-message");
const agentFilterMessage = document.querySelector("#agent-filter-message");
const agentSort = document.querySelector("#agent-sort");
const agentGroupOptions = document.querySelector("#agent-group-options");
const agentPriorityOptions = document.querySelector("#agent-priority-options");
const agentGroupSelectionLabel = document.querySelector("#agent-group-selection-label");
const agentPrioritySelectionLabel = document.querySelector("#agent-priority-selection-label");
const message = document.querySelector("#vulnerability-message");
const results = document.querySelector("#vulnerability-dialog");
const body = document.querySelector("#vulnerability-body");
const copyButton = document.querySelector("#copy-vulnerabilities");
const upgradeCommandValue = document.querySelector("#upgrade-command-value");
const upgradeCommandNote = document.querySelector("#upgrade-command-note");
const copyUpgradeCommandButton = document.querySelector("#copy-upgrade-command");
const openAgentReportButton = document.querySelector("#open-agent-report");
const agentReportDialog = document.querySelector("#agent-report-dialog");
const agentReportFormat = document.querySelector("#agent-report-format");
const reportAgentSelection = document.querySelector("#report-agent-selection");
const selectAllReportAgents = document.querySelector("#select-all-report-agents");
const reportAgentList = document.querySelector("#report-agent-list");
const selectedReportAgentCount = document.querySelector("#selected-report-agent-count");
const downloadAgentReportButton = document.querySelector("#download-agent-report");
const agentReportMessage = document.querySelector("#agent-report-message");
let latestInventory = null;
let latestUpgradeCommand = "";
let agents = [];
const selectedAgentIDs = new Set();
const selectedAgentGroups = new Set();
const selectedAgentPriorities = new Set();
const agentPriorities = new Map();
let inventoryLoading = false;
let reportLoading = false;
let priorityFilterLoading = false;
const priorityLabels = {
  critical: "Critique",
  high: "Élevée",
  medium: "Moyenne",
  low: "Faible",
  unknown: "À qualifier",
};

if (!sessionStorage.getItem(sessionKey)) {
  window.location.replace("/");
}

async function searchVulnerabilities(searchTerm) {
  const response = await fetch(`/api/vulnerabilities?search=${encodeURIComponent(searchTerm)}`, {
    headers: { Authorization: `Bearer ${sessionStorage.getItem(sessionKey) || ""}` },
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

async function loadAgents() {
  const response = await fetch("/api/vulnerabilities/agents", {
    headers: { Authorization: `Bearer ${sessionStorage.getItem(sessionKey) || ""}` },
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

function visibleAgents() {
  const searchTerm = agentSearch.value.trim().toLocaleLowerCase("fr-FR");
  const matchingAgents = agents.filter((agent) =>
    [agent.name, agent.id, agent.ip].some((value) =>
      (value || "").toLocaleLowerCase("fr-FR").includes(searchTerm))
      && (selectedAgentGroups.size === 0
        || (agent.groups || []).some((group) => selectedAgentGroups.has(group)))
      && (selectedAgentPriorities.size === 0
        || selectedAgentPriorities.has(agentPriorities.get(agent.id))),
  );
  const [sortField, sortDirection] = agentSort.value.split("-");
  const multiplier = sortDirection === "desc" ? -1 : 1;
  return matchingAgents.sort((left, right) => {
    if (sortField === "ip") return compareAgentIPs(left.ip, right.ip) * multiplier;
    if (sortField === "name") {
      return (left.name || "").localeCompare(right.name || "", "fr-FR", { sensitivity: "base" }) * multiplier;
    }
    return left.id.localeCompare(right.id, undefined, { numeric: true }) * multiplier;
  });
}

function compareAgentIPs(leftIP, rightIP) {
  const leftParts = (leftIP || "").split(".");
  const rightParts = (rightIP || "").split(".");
  if (leftParts.length === 4 && rightParts.length === 4) {
    const leftOctets = leftParts.map(Number);
    const rightOctets = rightParts.map(Number);
    if (leftOctets.concat(rightOctets).every((octet) => Number.isInteger(octet) && octet >= 0 && octet <= 255)) {
      for (let index = 0; index < 4; index += 1) {
        if (leftOctets[index] !== rightOctets[index]) return leftOctets[index] - rightOctets[index];
      }
      return 0;
    }
  }
  return (leftIP || "").localeCompare(rightIP || "", undefined, { numeric: true });
}

function renderGroupOptions() {
  const groups = [...new Set(agents.flatMap((agent) => agent.groups || []))]
    .sort((left, right) => left.localeCompare(right, "fr-FR", { sensitivity: "base" }));
  for (const selectedGroup of selectedAgentGroups) {
    if (!groups.includes(selectedGroup)) selectedAgentGroups.delete(selectedGroup);
  }
  agentGroupOptions.replaceChildren();
  for (const group of groups) {
    const label = document.createElement("label");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.value = group;
    checkbox.checked = selectedAgentGroups.has(group);
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) selectedAgentGroups.add(group);
      else selectedAgentGroups.delete(group);
      updateAgentFilterLabels();
      applyAgentFilters();
    });
    label.append(checkbox, document.createTextNode(` ${group}`));
    agentGroupOptions.append(label);
  }
  updateAgentFilterLabels();
}

function updateAgentFilterLabels() {
  agentGroupSelectionLabel.textContent = selectedAgentGroups.size
    ? `${selectedAgentGroups.size} sélectionné${selectedAgentGroups.size > 1 ? "s" : ""}`
    : "Tous";
  agentPrioritySelectionLabel.textContent = selectedAgentPriorities.size
    ? `${selectedAgentPriorities.size} sélectionné${selectedAgentPriorities.size > 1 ? "s" : ""}`
    : "Tous";
}

function setAgentFilterCheckboxesDisabled(disabled) {
  for (const checkbox of [
    ...agentGroupOptions.querySelectorAll('input[type="checkbox"]'),
    ...agentPriorityOptions.querySelectorAll('input[type="checkbox"]'),
  ]) {
    checkbox.disabled = disabled;
  }
}

function renderAgents() {
  const matchingAgents = visibleAgents();
  agentList.replaceChildren();
  for (const agent of matchingAgents) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "wazuh-agent";
    button.disabled = inventoryLoading || reportLoading || priorityFilterLoading;
    const name = document.createElement("strong");
    name.textContent = agent.name || `Agent ${agent.id}`;
    const details = document.createElement("span");
    details.textContent = [
      `ID : ${agent.id}`,
      agent.ip ? `IP : ${agent.ip}` : "",
    ].filter(Boolean).join(" · ");
    button.append(name, details);
    button.addEventListener("click", () => selectAgent(agent, button));
    item.append(button);
    agentList.append(item);
  }
  agentListMessage.textContent = matchingAgents.length
    ? ""
    : "Aucun agent ne correspond à ces filtres.";
  openAgentReportButton.disabled = agents.length === 0 || reportLoading || priorityFilterLoading;
}

async function loadAgentPriorities() {
  const searchTerm = agentSearch.value.trim().toLocaleLowerCase("fr-FR");
  const agentsToCheck = agents.filter((agent) =>
    (selectedAgentGroups.size === 0
      || (agent.groups || []).some((group) => selectedAgentGroups.has(group)))
      && [agent.name, agent.id, agent.ip].some((value) =>
        (value || "").toLocaleLowerCase("fr-FR").includes(searchTerm)),
  ).filter((agent) => !agentPriorities.has(agent.id));
  const batchSize = 5;
  for (let index = 0; index < agentsToCheck.length; index += batchSize) {
    const batch = agentsToCheck.slice(index, index + batchSize);
    agentFilterMessage.textContent =
      `Chargement des niveaux d’alerte ${index + 1}-${index + batch.length}/${agentsToCheck.length}…`;
    const inventories = await Promise.all(batch.map((agent) => searchVulnerabilities(agent.id)));
    inventories.forEach((inventory, batchIndex) => {
      agentPriorities.set(batch[batchIndex].id, inventory.software[0]?.priority || "unknown");
    });
  }
}

async function applyAgentFilters() {
  agentFilterMessage.textContent = "";
  if (selectedAgentPriorities.size === 0) {
    renderAgents();
    return;
  }
  if (priorityFilterLoading) return;
  priorityFilterLoading = true;
  for (const control of [agentSearch, agentSort]) control.disabled = true;
  setAgentFilterCheckboxesDisabled(true);
  renderAgents();
  try {
    await loadAgentPriorities();
    agentFilterMessage.textContent = "";
    renderAgents();
  } catch (error) {
    selectedAgentPriorities.clear();
    for (const checkbox of agentPriorityOptions.querySelectorAll('input[type="checkbox"]')) {
      checkbox.checked = false;
    }
    updateAgentFilterLabels();
    renderAgents();
    agentFilterMessage.textContent = `Impossible de charger les niveaux d’alerte : ${error.message}`;
  } finally {
    priorityFilterLoading = false;
    for (const control of [agentSearch, agentSort]) control.disabled = inventoryLoading;
    setAgentFilterCheckboxesDisabled(inventoryLoading);
    renderAgents();
  }
}

function renderReportAgents() {
  reportAgentList.replaceChildren();
  for (const agent of agents) {
    const item = document.createElement("li");
    const label = document.createElement("label");
    label.className = "report-agent-option";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = selectedAgentIDs.has(agent.id);
    checkbox.disabled = reportLoading;
    checkbox.setAttribute("aria-label", `Inclure ${agent.name || `l’agent ${agent.id}`} (ID ${agent.id})`);
    const details = document.createElement("span");
    details.textContent = `${agent.name || `Agent ${agent.id}`} — ID : ${agent.id}`;
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) selectedAgentIDs.add(agent.id);
      else selectedAgentIDs.delete(agent.id);
      syncReportControls();
    });
    label.append(checkbox, details);
    item.append(label);
    reportAgentList.append(item);
  }
  syncReportControls();
}

function syncReportControls() {
  const selectedCount = selectedAgentIDs.size;
  selectedReportAgentCount.textContent = `${selectedCount} agent${selectedCount === 1 ? "" : "s"} sélectionné${selectedCount === 1 ? "" : "s"}`;
  const allSelected = agents.length > 0 && selectedCount === agents.length;
  selectAllReportAgents.checked = allSelected;
  selectAllReportAgents.indeterminate = selectedCount > 0 && !allSelected;
  selectAllReportAgents.disabled = agents.length === 0 || reportLoading;
  for (const checkbox of reportAgentList.querySelectorAll('input[type="checkbox"]')) {
    checkbox.disabled = reportLoading;
  }
  reportAgentSelection.hidden = !agentReportFormat.value;
  downloadAgentReportButton.disabled = !agentReportFormat.value || selectedCount === 0 || reportLoading;
}

function setReportLoading(loading) {
  reportLoading = loading;
  agentSearch.disabled = loading;
  agentSort.disabled = loading || inventoryLoading || priorityFilterLoading;
  setAgentFilterCheckboxesDisabled(loading || inventoryLoading || priorityFilterLoading);
  for (const button of agentList.querySelectorAll("button")) button.disabled = loading || inventoryLoading;
  openAgentReportButton.disabled = loading || agents.length === 0;
  agentReportFormat.disabled = loading;
  document.querySelector("#close-agent-report").disabled = loading;
  document.querySelector("#cancel-agent-report").disabled = loading;
  syncReportControls();
}

async function fetchSelectedInventories() {
  const selectedAgents = agents.filter((agent) => selectedAgentIDs.has(agent.id));
  if (selectedAgents.length === 0) return [];
  agentReportMessage.textContent = `Chargement des rapports de ${selectedAgents.length} agent(s)…`;
  const inventories = [];
  const batchSize = 5;
  for (let index = 0; index < selectedAgents.length; index += batchSize) {
    const batch = selectedAgents.slice(index, index + batchSize);
    agentReportMessage.textContent = `Chargement des rapports ${index + 1}-${index + batch.length}/${selectedAgents.length}…`;
    inventories.push(...await Promise.all(batch.map((agent) => searchVulnerabilities(agent.id))));
  }
  return inventories;
}

function downloadFile(filename, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function reportFilename(extension) {
  const date = new Date().toISOString().slice(0, 10);
  return `rapport-agents-${date}.${extension}`;
}

function exportAgentReport(format) {
  if (reportLoading || inventoryLoading || !format || selectedAgentIDs.size === 0) return;
  setReportLoading(true);
  agentReportMessage.textContent = "";
  fetchSelectedInventories().then((inventories) => {
    inventories.sort((left, right) =>
      left.agent_id.localeCompare(right.agent_id, undefined, { numeric: true }),
    );
    const content = format === "json"
      ? JSON.stringify({ generated_at: new Date().toISOString(), agents: inventories }, null, 2)
      : createPDFReport(inventories);
    const type = format === "json" ? "application/json;charset=utf-8" : "application/pdf";
    downloadFile(reportFilename(format), content, type);
    agentReportMessage.textContent = `Rapport ${format.toUpperCase()} téléchargé pour ${inventories.length} agent(s).`;
  }).catch((error) => {
    agentReportMessage.textContent = `Impossible de générer le rapport : ${error.message}`;
  }).finally(() => {
    setReportLoading(false);
  });
}

function reportLines(inventories) {
  const lines = [
    "Rapport des agents - logiciels détectés comme vulnérables",
    `Généré le : ${new Date().toLocaleString("fr-FR")}`,
    `Nombre d'agents : ${inventories.length}`,
    "",
  ];
  for (const inventory of inventories) {
    lines.push(`Agent ${inventory.agent_id}${inventory.agent_name ? ` - ${inventory.agent_name}` : ""}`);
    const details = inventoryDetails(inventory);
    lines.push(...(details.length ? details : ["Informations système non disponibles"]));
    lines.push(`${inventory.software.length} logiciel(s) - ${inventory.total_detections} détection(s)`);
    if (inventory.truncated) {
      lines.push("Attention : inventaire tronqué, les résultats sont limités à 10 000 détections.");
    }
    if (inventory.software.length === 0) {
      lines.push("Aucun logiciel vulnérable trouvé.");
    } else {
      for (const software of inventory.software) {
        lines.push(`- ${software.name} ${software.version} | ${priorityLabels[software.priority] || priorityLabels.unknown} | ${software.detections} détection(s)`);
      }
    }
    lines.push("");
  }
  return lines.flatMap((line) => wrapPDFLine(line, 88));
}

function wrapPDFLine(line, width) {
  const characters = Array.from(line);
  const wrapped = [];
  while (characters.length > width) {
    let breakAt = characters.lastIndexOf(" ", width);
    if (breakAt < 1) breakAt = width;
    wrapped.push(characters.splice(0, breakAt).join(""));
    if (characters[0] === " ") characters.shift();
  }
  wrapped.push(characters.join(""));
  return wrapped;
}

function winAnsiHex(text) {
  const specialCharacters = {
    "€": 0x80, "‚": 0x82, "ƒ": 0x83, "„": 0x84, "…": 0x85, "†": 0x86,
    "‡": 0x87, "ˆ": 0x88, "‰": 0x89, "Š": 0x8a, "‹": 0x8b, "Œ": 0x8c,
    "Ž": 0x8e, "‘": 0x91, "’": 0x92, "“": 0x93, "”": 0x94, "•": 0x95,
    "–": 0x96, "—": 0x97, "˜": 0x98, "™": 0x99, "š": 0x9a, "›": 0x9b,
    "œ": 0x9c, "ž": 0x9e, "Ÿ": 0x9f,
  };
  return Array.from(text, (character) => {
    const code = character.codePointAt(0);
    const byte = specialCharacters[character] || (code <= 0xff ? code : 0x3f);
    return byte.toString(16).padStart(2, "0");
  }).join("").toUpperCase();
}

function createPDFReport(inventories) {
  const lines = reportLines(inventories);
  const pageLines = 49;
  const pages = [];
  for (let index = 0; index < lines.length; index += pageLines) {
    pages.push(lines.slice(index, index + pageLines));
  }
  const objects = [];
  const pageReferences = pages.map((_, index) => `${5 + index * 2} 0 R`).join(" ");
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${pageReferences}] /Count ${pages.length} >>`;
  objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
  objects[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>";
  pages.forEach((pageLinesForPage, index) => {
    const pageID = 5 + index * 2;
    const contentID = pageID + 1;
    const commands = pageLinesForPage.map((line, lineIndex) => {
      const y = 800 - lineIndex * 15;
      if (lineIndex === 0 && index === 0) {
        return `BT /F2 18 Tf 0.08 0.22 0.48 rg 48 ${y} Td <${winAnsiHex(line)}> Tj ET`;
      }
      if (line.startsWith("Agent ")) {
        return `q 0.08 0.22 0.48 rg 42 ${y - 5} 510 19 re f Q\nBT /F2 11 Tf 1 1 1 rg 50 ${y} Td <${winAnsiHex(line)}> Tj ET`;
      }
      const isMetadata = line.startsWith("Généré le :") || line.startsWith("Nombre d'agents :");
      const font = isMetadata ? "F1 9" : "F1 10";
      const color = isMetadata ? "0.35 0.4 0.5" : "0.15 0.18 0.24";
      return `BT /${font} Tf ${color} rg 48 ${y} Td <${winAnsiHex(line)}> Tj ET`;
    }).join("\n");
    objects[pageID] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentID} 0 R >>`;
    objects[contentID] = `<< /Length ${commands.length} >>\nstream\n${commands}\nendstream`;
  });
  let document = "%PDF-1.4\n%SOC-report\n";
  const offsets = [0];
  for (let index = 1; index < objects.length; index += 1) {
    offsets.push(document.length);
    document += `${index} 0 obj\n${objects[index]}\nendobj\n`;
  }
  const xrefOffset = document.length;
  document += `xref\n0 ${objects.length}\n0000000000 65535 f \n`;
  for (const offset of offsets.slice(1)) {
    document += `${String(offset).padStart(10, "0")} 00000 n \n`;
  }
  document += `trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
  return document;
}

async function selectAgent(agent, selectedButton) {
  if (inventoryLoading || reportLoading) return;
  inventoryLoading = true;
  agentSearch.disabled = true;
  agentSort.disabled = true;
  setAgentFilterCheckboxesDisabled(true);
  for (const button of agentList.querySelectorAll("button")) button.disabled = true;
  selectedButton.setAttribute("aria-busy", "true");
  message.textContent = `Chargement du récapitulatif de ${agent.name || agent.id}…`;
  document.querySelector("#agent-heading").textContent = `Agent ${agent.id}${agent.name ? ` — ${agent.name}` : ""}`;
  document.querySelector("#agent-details").textContent = "";
  document.querySelector("#vulnerability-count").textContent = "";
  document.querySelector("#vulnerability-warning").hidden = true;
  document.querySelector("#empty-vulnerabilities").hidden = true;
  body.replaceChildren();
  copyButton.disabled = true;
  results.showModal();
  try {
    await renderInventory(await searchVulnerabilities(agent.id));
    message.textContent = "";
  } catch (error) {
    message.textContent = error.message;
  } finally {
    inventoryLoading = false;
    agentSearch.disabled = false;
    agentSort.disabled = false;
    setAgentFilterCheckboxesDisabled(false);
    for (const button of agentList.querySelectorAll("button")) button.disabled = reportLoading;
    selectedButton.removeAttribute("aria-busy");
  }
}

function inventoryDetails(inventory) {
  const osLabel = inventory.os_name || inventory.os_platform;
  const osDetails = osLabel
    ? `OS : ${osLabel}${inventory.os_name && inventory.os_platform ? ` (${inventory.os_platform})` : ""}${inventory.os_version ? ` — ${inventory.os_version}` : ""}`
    : "";
  return [
    inventory.agent_ip ? `IP : ${inventory.agent_ip}` : "",
    osDetails,
  ].filter(Boolean);
}

function upgradeCommand(inventory) {
  const os = `${inventory.os_platform || ""} ${inventory.os_name || ""}`.toLocaleLowerCase("fr-FR");
  if (/\bwindows\b/.test(os)) {
    return {
      command: "winget upgrade --all",
      note: "Met à jour les applications gérées par winget. Les mises à jour Windows restent à effectuer via Windows Update.",
    };
  }
  if (/\b(ubuntu|debian|linux mint|pop!_os)\b/.test(os)) {
    return {
      command: "sudo apt update && sudo apt upgrade",
      note: "Met à jour les paquets de la distribution. Des droits administrateur peuvent être demandés.",
    };
  }
  if (/\bfedora\b/.test(os)) {
    return {
      command: "sudo dnf upgrade --refresh",
      note: "Met à jour les paquets Fedora. Des droits administrateur peuvent être demandés.",
    };
  }
  if (/\b(rhel|red hat|rocky|alma linux|almalinux|centos|oracle linux)\b/.test(os)) {
    return {
      command: "sudo dnf upgrade",
      note: "Met à jour les paquets de la distribution. Des droits administrateur peuvent être demandés.",
    };
  }
  if (/\b(alpine)\b/.test(os)) {
    return {
      command: "sudo apk update && sudo apk upgrade",
      note: "Met à jour les paquets Alpine. Des droits administrateur peuvent être demandés.",
    };
  }
  if (/\b(arch|manjaro)\b/.test(os)) {
    return {
      command: "sudo pacman -Syu",
      note: "Met à jour les paquets de la distribution. Des droits administrateur peuvent être demandés.",
    };
  }
  if (/\b(opensuse|suse|sles)\b/.test(os)) {
    return {
      command: "sudo zypper refresh && sudo zypper update",
      note: "Met à jour les paquets de la distribution. Des droits administrateur peuvent être demandés.",
    };
  }
  if (/\b(macos|mac os|darwin)\b/.test(os)) {
    return {
      command: "sudo softwareupdate --install --all",
      note: "Installe les mises à jour macOS disponibles. Un redémarrage peut être nécessaire.",
    };
  }
  return null;
}

function renderInventory(inventory) {
  latestInventory = inventory;
  const upgrade = upgradeCommand(inventory);
  latestUpgradeCommand = upgrade ? upgrade.command : "";
  upgradeCommandValue.textContent = latestUpgradeCommand || "Commande indisponible pour cet OS";
  upgradeCommandNote.textContent = upgrade
    ? upgrade.note
    : "La distribution n’est pas identifiée assez précisément pour proposer une commande sûre.";
  copyUpgradeCommandButton.disabled = !latestUpgradeCommand;
  body.replaceChildren();
  for (const software of inventory.software) {
    const row = document.createElement("tr");
    const name = document.createElement("td");
    name.textContent = software.name;
    const version = document.createElement("td");
    version.textContent = software.version;
    const priority = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `badge ${software.priority}`;
    badge.textContent = priorityLabels[software.priority] || priorityLabels.unknown;
    priority.append(badge);
    const detections = document.createElement("td");
    detections.textContent = String(software.detections);
    row.append(name, version, priority, detections);
    body.append(row);
  }

  const agentName = inventory.agent_name ? ` — ${inventory.agent_name}` : "";
  document.querySelector("#agent-heading").textContent = inventory.agent_id
    ? `Agent ${inventory.agent_id}${agentName}`
    : `Aucun agent trouvé pour « ${inventory.search} »`;
  document.querySelector("#agent-details").textContent = inventoryDetails(inventory).join(" · ");
  document.querySelector("#vulnerability-count").textContent =
    `${inventory.software.length} logiciel(s) · ${inventory.total_detections} détection(s)`;
  copyButton.disabled = inventory.software.length === 0;
  document.querySelector("#empty-vulnerabilities").hidden = inventory.software.length > 0;
  const warning = document.querySelector("#vulnerability-warning");
  warning.hidden = !inventory.truncated;
  warning.textContent = inventory.truncated
    ? "Résultats limités à 10 000 détections ; certains logiciels peuvent ne pas apparaître."
    : "";
  return inventory;
}

agentSearch.addEventListener("input", applyAgentFilters);
agentSort.addEventListener("change", renderAgents);
document.addEventListener("click", (event) => {
  for (const filter of document.querySelectorAll(".agent-multifilter[open], .agent-search .help-tip[open]")) {
    if (!filter.contains(event.target)) filter.open = false;
  }
});
agentPriorityOptions.addEventListener("change", (event) => {
  const checkbox = event.target;
  if (!(checkbox instanceof HTMLInputElement) || checkbox.type !== "checkbox") return;
  if (checkbox.checked) selectedAgentPriorities.add(checkbox.value);
  else selectedAgentPriorities.delete(checkbox.value);
  updateAgentFilterLabels();
  applyAgentFilters();
});
openAgentReportButton.addEventListener("click", () => {
  agentReportFormat.value = "";
  agentReportMessage.textContent = "";
  renderReportAgents();
  agentReportDialog.showModal();
});
agentReportFormat.addEventListener("change", syncReportControls);
selectAllReportAgents.addEventListener("change", () => {
  selectedAgentIDs.clear();
  if (selectAllReportAgents.checked) {
    for (const agent of agents) selectedAgentIDs.add(agent.id);
  }
  renderReportAgents();
});
downloadAgentReportButton.addEventListener("click", () => exportAgentReport(agentReportFormat.value));
document.querySelector("#close-agent-report").addEventListener("click", () => agentReportDialog.close());
document.querySelector("#cancel-agent-report").addEventListener("click", () => agentReportDialog.close());
agentReportDialog.addEventListener("cancel", (event) => {
  if (reportLoading) event.preventDefault();
});
agentReportDialog.addEventListener("click", (event) => {
  if (event.target === agentReportDialog && !reportLoading) agentReportDialog.close();
});
document.querySelector("#close-vulnerabilities").addEventListener("click", () => results.close());
results.addEventListener("click", (event) => {
  if (event.target === results) results.close();
});

loadAgents().then((result) => {
  agents = result;
  renderGroupOptions();
  renderAgents();
}).catch((error) => {
  agentListMessage.textContent = error.message;
});

copyButton.addEventListener("click", async () => {
  if (!latestInventory) return;
  const agent = latestInventory.agent_id
    ? `Agent ${latestInventory.agent_id}${latestInventory.agent_name ? ` — ${latestInventory.agent_name}` : ""}`
    : `Aucun agent trouvé pour « ${latestInventory.search} »`;
  const details = inventoryDetails(latestInventory);
  const rows = latestInventory.software.map((software) =>
    `- ${software.name} ${software.version} — ${priorityLabels[software.priority] || priorityLabels.unknown} — ${software.detections} détection(s)`,
  );
  const text = [agent, ...details, "", ...rows].join("\n");
  try {
    await navigator.clipboard.writeText(text);
    message.textContent = "Liste copiée.";
  } catch {
    message.textContent = "Impossible d’accéder au presse-papiers dans ce navigateur.";
  }
});

copyUpgradeCommandButton.addEventListener("click", async () => {
  if (!latestUpgradeCommand) return;
  try {
    await navigator.clipboard.writeText(latestUpgradeCommand);
    message.textContent = "Commande upgrade copiée.";
  } catch {
    message.textContent = "Impossible d’accéder au presse-papiers dans ce navigateur.";
  }
});
