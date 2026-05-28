const state = { scans: [], currentBom: null, currentPath: "", impactFindings: [] };

const $ = (id) => document.getElementById(id);

document.querySelectorAll("nav button").forEach((button) => {
  button.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach((item) => item.classList.remove("active"));
    document.querySelectorAll(".view").forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    $(button.dataset.view).classList.add("active");
    document.querySelector("h1").textContent = button.textContent;
  });
});

$("refreshBtn").addEventListener("click", refresh);
$("nvdBtn").addEventListener("click", refreshNvd);
$("certInBtn").addEventListener("click", refreshCertIn);
$("impactBtn").addEventListener("click", () => refreshImpact({ live: true }));
$("kevRefreshBtn").addEventListener("click", refreshKevCatalog);
$("filterInput").addEventListener("input", renderComponents);
$("scanForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("scanResult").textContent = "Running scan — generating BOM and fetching vulnerability intelligence...";
  const isOffline = $("offlineInput").checked;
  const response = await fetch("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target: $("targetInput").value,
      offline: isOffline,
      include_dependency_check: $("depcheckInput").checked,
    }),
  });
  const payload = await response.json();
  if (!response.ok) {
    $("scanResult").textContent = `Scan failed: ${payload.detail || response.statusText}`;
    return;
  }
  // Show summary counts from the server-side impact run embedded in the scan response.
  const s = payload.impact_summary;
  const summaryLine = s
    ? `components=${payload.component_count} vulns=${payload.vulnerability_count} affected=${s.affected_component_count} critical=${s.critical_count} high=${s.high_count} kev=${s.kev_match_count}`
    : `components=${payload.component_count} vulns=${payload.vulnerability_count}`;
  $("scanResult").textContent = summaryLine;
  await refresh();
  if (payload.output_path) {
    // Load the BOM and auto-run impact using the now-warm EPSS/KEV caches.
    // We pass autoImpact=true so it skips the online calls (caches are already fresh).
    await loadBom(payload.output_path, "dashboard", { autoImpact: true });
  }
});

async function refreshKevCatalog() {
  const btn = $("kevRefreshBtn");
  const statusEl = $("kevRefreshStatus");
  btn.textContent = "Downloading...";
  btn.disabled = true;
  if (statusEl) statusEl.textContent = "";
  try {
    const response = await fetch("/api/intel/kev/refresh", { method: "POST" });
    const payload = await response.json();
    if (payload.success) {
      btn.textContent = `✓ KEV: ${payload.entry_count} entries`;
      if (statusEl) statusEl.textContent = "";
    } else {
      btn.textContent = "↓ KEV Catalog";
      const detail = payload.detail || JSON.stringify(payload);
      if (statusEl) statusEl.textContent = `KEV download failed: ${detail}`;
      console.error("KEV refresh error:", detail);
    }
  } catch (err) {
    btn.textContent = "↓ KEV Catalog";
    if (statusEl) statusEl.textContent = `KEV request error: ${err.message}`;
    console.error("KEV fetch error:", err);
  } finally {
    btn.disabled = false;
    await refresh();
  }
}

async function refresh() {
  const status = await (await fetch("/api/status")).json();
  const kevCount = status.kev_entry_count ? ` | KEV: ${status.kev_entry_count} entries` : "";
  $("statusText").textContent = `${status.phase} | ${status.project_root}${kevCount}`;
  const scans = await (await fetch("/api/scans")).json();
  state.scans = scans.items || [];
  $("scanCount").textContent = state.scans.length;
  renderScans();
  await renderTargetPresets();
}

async function renderTargetPresets() {
  const list = $("targetPresets");
  if (!list) return;
  const payload = await (await fetch("/api/targets")).json();
  list.innerHTML = "";
  for (const target of payload.items || []) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = target.label;
    button.title = target.path;
    button.addEventListener("click", () => {
      $("targetInput").value = target.path;
    });
    list.appendChild(button);
  }
}

function renderScans() {
  const list = $("scanList");
  list.innerHTML = "";
  for (const scan of [...state.scans].reverse().slice(0, 12)) {
    const row = document.createElement("div");
    row.className = "row";
    row.innerHTML = `<div><strong>${escapeHtml(scan.target)}</strong><small>${escapeHtml(scan.output_path)}<br>${escapeHtml(scan.generated_at)}</small></div><button>Open</button>`;
    row.querySelector("button").addEventListener("click", () => loadBom(scan.output_path, "dashboard"));
    list.appendChild(row);
  }
}

async function loadBom(path, targetView = "viewer", { autoImpact = false } = {}) {
  const response = await fetch(`/api/xbom?path=${encodeURIComponent(path)}`);
  if (!response.ok) {
    const payload = await response.json();
    $("scanResult").textContent = `Could not open scan: ${payload.detail || response.statusText}`;
    document.querySelector('[data-view="scan"]').click();
    return;
  }
  state.currentPath = path;
  state.currentBom = await response.json();
  $("componentCount").textContent = (state.currentBom.components || []).length;
  $("vulnCount").textContent = (state.currentBom.vulnerabilities || []).length;
  renderComponents();
  renderVulnerabilities();
  renderReport();
  // autoImpact: caches were just warmed by the scan endpoint — use them directly (no extra online calls).
  // Normal open: use cached data too, so everything just appears.
  await refreshImpact({ live: false });
  document.querySelector(`[data-view="${targetView}"]`).click();
}

function renderComponents() {
  const list = $("componentList");
  const filter = $("filterInput").value.toLowerCase();
  const components = (state.currentBom?.components || []).filter((component) =>
    JSON.stringify(component).toLowerCase().includes(filter)
  );
  list.innerHTML = "";
  for (const component of components) {
    const row = document.createElement("div");
    row.className = "row";
    row.innerHTML = `<div><strong>${escapeHtml(component.name || "unknown")}</strong><small>${escapeHtml(component.version || "")} ${escapeHtml(component.purl || "")}</small></div><span>${escapeHtml(component.type || "")}</span>`;
    list.appendChild(row);
  }
}

function renderVulnerabilities() {
  const list = $("vulnerabilityList");
  const vulnerabilities = state.currentBom?.vulnerabilities || [];
  list.innerHTML = vulnerabilities.length ? "" : "No vulnerabilities loaded.";
  for (const vulnerability of vulnerabilities) {
    const row = document.createElement("div");
    row.className = "row";
    row.innerHTML = `<div><strong>${escapeHtml(vulnerability.id)}</strong><small>${escapeHtml(vulnerability.description || "")}</small></div><span>${escapeHtml(vulnerability.source?.name || "")}</span>`;
    list.appendChild(row);
  }
}

function renderReport() {
  const report = state.currentBom?.xbomReport || null;
  $("reportBox").textContent = report ? JSON.stringify(report, null, 2) : "No report in this xBOM.";
}

async function refreshNvd() {
  const list = $("nvdList");
  list.innerHTML = "Loading NVD...";
  const online = $("onlineNvdInput").checked;
  const payload = await (await fetch(`/api/threat-intel?online=${online}&days=7&limit=10`)).json();
  const items = payload.nvd || [];
  renderIntelList(list, items, payload.errors, "Enable live NVD to fetch latest NIST/NVD CVEs.");
}

async function refreshCertIn() {
  const list = $("certInList");
  list.innerHTML = "Loading CERT-In...";
  const online = $("onlineCertInInput").checked;
  const payload = await (await fetch(`/api/threat-intel/cert-in?online=${online}&year=2026&limit=20`)).json();
  renderIntelList(list, payload.cert_in || [], payload.errors, "No CERT-In notes loaded.");
}

async function refreshImpact({ live = false } = {}) {
  const list = $("impactList");
  if (!state.currentPath) {
    list.textContent = "Open or run a scan to compare its xBOM with OSV, NVD, and CERT-In intelligence.";
    return;
  }
  const online = live ? $("liveImpactInput").checked : false;
  const certInOnline = live ? $("liveImpactCertInInput").checked : false;
  const scorecardOnline = live ? $("scorecardInput").checked : false;
  // When not doing a manual live Compare, still use cached EPSS/KEV data
  // (the cache was warmed during the scan, so data will be present).
  const epssOnline = live && $("epssOnlineInput") ? $("epssOnlineInput").checked : false;
  const kevOnline = live && $("kevOnlineInput") ? $("kevOnlineInput").checked : false;
  list.textContent = online || certInOnline || scorecardOnline || epssOnline || kevOnline
    ? "Comparing loaded xBOM with live intelligence..."
    : "Comparing loaded xBOM with cached intelligence...";
  const params = new URLSearchParams({
    path: state.currentPath,
    online,
    cert_in_online: certInOnline,
    scorecard_online: scorecardOnline,
    epss_online: epssOnline,
    kev_online: kevOnline,
  });
  const payload = await (await fetch(`/api/xbom/impact?${params}`)).json();
  renderImpact(payload);
}

function renderImpact(payload) {
  const summary = payload.summary || {};
  $("affectedComponentCount").textContent = summary.affected_component_count || 0;
  $("impactFindingCount").textContent = summary.finding_count || 0;
  $("certInMatchCount").textContent = summary.cert_in_match_count || 0;
  if ($("kevMatchCount")) $("kevMatchCount").textContent = summary.kev_match_count || 0;
  state.impactFindings = payload.findings || [];

  const list = $("impactList");
  list.innerHTML = "";
  const errors = payload.errors || [];
  if (errors.length) {
    const errorBox = document.createElement("pre");
    errorBox.textContent = errors.join("\n");
    list.appendChild(errorBox);
  }
  const findings = state.impactFindings;
  if (!findings.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No mapped vulnerabilities found in the loaded xBOM. Run the scan with Offline mode disabled to refresh OSV/NVD enrichment.";
    list.appendChild(empty);
    return;
  }

  const wrapper = document.createElement("div");
  wrapper.className = "table-wrap";
  const table = document.createElement("table");
  table.innerHTML = "<thead><tr><th>Component</th><th>Current</th><th>Vulnerability</th><th>Severity</th><th>EPSS</th><th>KEV</th><th>Source</th><th>Confidence</th><th>OpenSSF Score</th><th>Supply Risk</th><th>Fixed</th><th>Patch Recommendation</th><th>Action</th></tr></thead>";
  const body = document.createElement("tbody");
  findings.forEach((finding, index) => {
    const row = document.createElement("tr");
    const certInText = (finding.cert_in || [])
      .map((item) => `${item.id} ${item.confidence}`)
      .join(", ");
    const fixed = (finding.fixed_versions || []).join(", ") || "Not provided";
    const commands = (finding.suggested_patch_commands || []).join(" | ");
    const scorecard = finding.scorecard || {};
    const score = scorecard.score === null || scorecard.score === undefined ? "Not fetched" : `${scorecard.score}/10`;
    const weakSignals = (scorecard.weak_signals || []).map((item) => `${item.name}: ${item.score}`).join(", ");
    const repoText = finding.component_repo || scorecard.repo || "";
    const primaryLink = finding.url
      ? `<a href="${escapeHtml(finding.url)}" target="_blank" rel="noreferrer">${escapeHtml(finding.id)}</a>`
      : escapeHtml(finding.id);
    // Show the CVE ID beneath the advisory ID when they differ (GHSA/GO → CVE).
    const cveId = finding.cve_id || "";
    const cveLabel = cveId && cveId !== finding.id
      ? `<a href="https://nvd.nist.gov/vuln/detail/${escapeHtml(cveId)}" target="_blank" rel="noreferrer" class="cve-alias">${escapeHtml(cveId)}</a>`
      : "";
    const vulnerabilityLink = cveLabel ? `${primaryLink}<br>${cveLabel}` : primaryLink;
    // EPSS cell
    const epssScore = finding.epss_score;
    const epssPct = finding.epss_percentile;
    const epssText = epssScore != null
      ? `${(epssScore * 100).toFixed(1)}%<small>p${epssPct != null ? Math.round(epssPct * 100) : "?"}</small>`
      : `<span class="muted">—</span>`;
    // KEV cell
    const kevBadge = finding.kev_listed
      ? `<span class="badge badge-kev" title="CISA Known Exploited Vulnerability">KEV</span>`
      : `<span class="muted">—</span>`;

    if (finding.kev_listed) row.classList.add("kev-row");

    row.innerHTML = `<td><strong>${escapeHtml(finding.component_name)}</strong><small>${escapeHtml(finding.component_purl || "")}${repoText ? `<br>${escapeHtml(repoText)}` : ""}</small></td><td>${escapeHtml(finding.component_version || "")}</td><td><strong>${vulnerabilityLink}</strong><small>${escapeHtml(finding.description || finding.match_basis || "")}${certInText ? `<br>CERT-In: ${escapeHtml(certInText)}` : ""}</small></td><td>${escapeHtml(finding.severity || "unknown")}<small>${escapeHtml(finding.priority || "")}</small></td><td>${epssText}</td><td>${kevBadge}</td><td>${escapeHtml((finding.sources || []).join("/"))}</td><td>${escapeHtml(finding.confidence || "")}</td><td>${escapeHtml(score)}<small>${escapeHtml(scorecard.date || scorecard.reason || "")}</small></td><td>${escapeHtml(scorecard.risk || "Unknown")}<small>${escapeHtml(weakSignals)}</small></td><td>${escapeHtml(fixed)}</td><td>${escapeHtml(finding.patch_recommendation || "")}<small>${escapeHtml(commands)}</small></td><td><button type="button" data-finding-index="${index}">Explain</button></td>`;
    row.querySelector("button").addEventListener("click", () => explainFinding(index, row));
    body.appendChild(row);
  });
  table.appendChild(body);
  wrapper.appendChild(table);
  list.appendChild(wrapper);
}

async function explainFinding(index, row) {
  const finding = state.impactFindings[index];
  if (!finding) return;
  const detailRow = showAdviceRow(row, "Generating patch guidance...");
  $("patchAdviceBox").textContent = "Generating patch guidance...";
  const response = await fetch("/api/xbom/impact/explain", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ finding, use_llm: $("llmExplainInput").checked }),
  });
  const advice = await response.json();
  const formatted = formatAdvice(advice);
  detailRow.querySelector("pre").textContent = formatted;
  $("patchAdviceBox").textContent = formatted;
}

function showAdviceRow(row, text) {
  document.querySelectorAll(".advice-row").forEach((item) => item.remove());
  const detailRow = document.createElement("tr");
  detailRow.className = "advice-row";
  const cell = document.createElement("td");
  cell.colSpan = row.children.length;
  cell.innerHTML = `<div class="inline-advice"><strong>Patch Explanation</strong><pre>${escapeHtml(text)}</pre></div>`;
  detailRow.appendChild(cell);
  row.insertAdjacentElement("afterend", detailRow);
  detailRow.scrollIntoView({ block: "nearest" });
  return detailRow;
}

function formatAdvice(advice) {
  const lines = [
    `Plain English: ${advice.plain_english || ""}`,
    `Why affected: ${advice.why_affected || ""}`,
    `Patch: ${advice.patch_recommendation || ""}`,
    "",
    "Suggested commands:",
    ...(advice.suggested_commands || []).map((item) => `- ${item}`),
    "",
    "Validation:",
    ...(advice.validation_steps || []).map((item) => `- ${item}`),
    "",
    `Rollback: ${advice.rollback_notes || ""}`,
    `Confidence: ${advice.confidence || ""}`,
    `Sources: ${(advice.sources_used || []).join(", ")}`,
  ];
  if (advice.model_error) lines.push(`Model note: ${advice.model_error}`);
  if (advice.model_skipped) lines.push(`Model note: ${advice.model_skipped}`);
  return lines.join("\n");
}

function renderIntelList(list, items, errors, emptyText) {
  list.innerHTML = "";
  if (!items.length) {
    list.textContent = errors?.length ? errors.join("\n") : emptyText;
    return;
  }
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "row";
    const meta = [item.source, item.severity, item.score, item.published].filter(Boolean).join(" | ");
    row.innerHTML = `<div><strong>${escapeHtml(item.id)}</strong><small>${escapeHtml(meta)}<br>${escapeHtml(item.title || item.description || "")}</small></div><a href="${escapeHtml(item.url)}" target="_blank" rel="noreferrer">Open</a>`;
    list.appendChild(row);
  }
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

refresh().then(() => {
  refreshNvd();
  refreshCertIn();
});
