"use strict";

const sessionKey = "soc-admin-session";
const agentSearch = document.querySelector("#agent-search");
const agentList = document.querySelector("#wazuh-agent-list");
const agentListMessage = document.querySelector("#agent-list-message");
const message = document.querySelector("#vulnerability-message");
const results = document.querySelector("#vulnerability-dialog");
const body = document.querySelector("#vulnerability-body");
const copyButton = document.querySelector("#copy-vulnerabilities");
const upgradeCommandValue = document.querySelector("#upgrade-command-value");
const upgradeCommandNote = document.querySelector("#upgrade-command-note");
const copyUpgradeCommandButton = document.querySelector("#copy-upgrade-command");
const selectVisibleAgents = document.querySelector("#select-visible-agents");
const selectedAgentCount = document.querySelector("#selected-agent-count");
const downloadAgentReportJSON = document.querySelector("#download-agent-report-json");
const downloadAgentReportPDF = document.querySelector("#download-agent-report-pdf");
const agentReportMessage = document.querySelector("#agent-report-message");
let latestInventory = null;
let latestUpgradeCommand = "";
let agents = [];
const selectedAgentIDs = new Set();
let inventoryLoading = false;
let reportLoading = false;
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
  return agents.filter((agent) =>
    [agent.name, agent.id, agent.ip].some((value) =>
      (value || "").toLocaleLowerCase("fr-FR").includes(searchTerm)),
  );
}

function renderAgents() {
  const matchingAgents = visibleAgents();
  agentList.replaceChildren();
  for (const agent of matchingAgents) {
    const item = document.createElement("li");
    item.className = "wazuh-agent-item";
    const selection = document.createElement("label");
    selection.className = "wazuh-agent-selection";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = selectedAgentIDs.has(agent.id);
    checkbox.disabled = reportLoading || inventoryLoading;
    checkbox.setAttribute("aria-label", `Inclure ${agent.name || `l’agent ${agent.id}`} dans le rapport`);
    const details = document.createElement("span");
    details.className = "wazuh-agent-details";
    const name = document.createElement("strong");
    name.textContent = agent.name || `Agent ${agent.id}`;
    const description = document.createElement("span");
    description.textContent = [
      `ID : ${agent.id}`,
      agent.ip ? `IP : ${agent.ip}` : "",
    ].filter(Boolean).join(" · ");
    details.append(name, description);
    selection.append(checkbox, details);
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) selectedAgentIDs.add(agent.id);
      else selectedAgentIDs.delete(agent.id);
      syncReportControls(matchingAgents);
    });
    const button = document.createElement("button");
    button.type = "button";
    button.className = "wazuh-agent";
    button.textContent = "Consulter";
    button.disabled = inventoryLoading || reportLoading;
    button.addEventListener("click", () => selectAgent(agent, button));
    item.append(selection, button);
    agentList.append(item);
  }
  agentListMessage.textContent = matchingAgents.length
    ? ""
    : "Aucun agent ne correspond à cette recherche.";
  syncReportControls(matchingAgents);
}

function syncReportControls(visibleAgents) {
  const selectedCount = selectedAgentIDs.size;
  selectedAgentCount.textContent = `${selectedCount} agent${selectedCount === 1 ? "" : "s"} sélectionné${selectedCount === 1 ? "" : "s"}`;
  downloadAgentReportJSON.disabled = selectedCount === 0 || reportLoading || inventoryLoading;
  downloadAgentReportPDF.disabled = selectedCount === 0 || reportLoading || inventoryLoading;
  selectVisibleAgents.disabled = visibleAgents.length === 0 || reportLoading || inventoryLoading;
  selectVisibleAgents.checked = visibleAgents.length > 0
    && visibleAgents.every((agent) => selectedAgentIDs.has(agent.id));
  selectVisibleAgents.indeterminate = visibleAgents.some((agent) => selectedAgentIDs.has(agent.id))
    && !selectVisibleAgents.checked;
}

function setReportLoading(loading) {
  reportLoading = loading;
  agentSearch.disabled = loading;
  for (const checkbox of agentList.querySelectorAll('input[type="checkbox"]')) checkbox.disabled = loading || inventoryLoading;
  for (const button of agentList.querySelectorAll("button")) button.disabled = loading || inventoryLoading;
  syncReportControls(visibleAgents());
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
  if (reportLoading || inventoryLoading || selectedAgentIDs.size === 0) return;
  setReportLoading(true);
  agentReportMessage.textContent = "";
  fetchSelectedInventories().then((inventories) => {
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
  const pageReferences = pages.map((_, index) => `${4 + index * 2} 0 R`).join(" ");
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${pageReferences}] /Count ${pages.length} >>`;
  objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
  pages.forEach((pageLinesForPage, index) => {
    const pageID = 4 + index * 2;
    const contentID = pageID + 1;
    const commands = pageLinesForPage.map((line, lineIndex) =>
      `BT /F1 10 Tf 48 ${800 - lineIndex * 15} Td <${winAnsiHex(line)}> Tj ET`,
    ).join("\n");
    objects[pageID] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentID} 0 R >>`;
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
  for (const button of agentList.querySelectorAll("button")) button.disabled = true;
  for (const checkbox of agentList.querySelectorAll('input[type="checkbox"]')) checkbox.disabled = true;
  syncReportControls(visibleAgents());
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
    for (const button of agentList.querySelectorAll("button")) button.disabled = reportLoading;
    for (const checkbox of agentList.querySelectorAll('input[type="checkbox"]')) checkbox.disabled = reportLoading;
    syncReportControls(visibleAgents());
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

agentSearch.addEventListener("input", renderAgents);
selectVisibleAgents.addEventListener("change", () => {
  for (const agent of visibleAgents()) {
    if (selectVisibleAgents.checked) selectedAgentIDs.add(agent.id);
    else selectedAgentIDs.delete(agent.id);
  }
  renderAgents();
});
downloadAgentReportJSON.addEventListener("click", () => exportAgentReport("json"));
downloadAgentReportPDF.addEventListener("click", () => exportAgentReport("pdf"));
document.querySelector("#close-vulnerabilities").addEventListener("click", () => results.close());
results.addEventListener("click", (event) => {
  if (event.target === results) results.close();
});

loadAgents().then((result) => {
  agents = result;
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
