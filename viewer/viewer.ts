type Severity = "critical" | "high" | "medium" | "low" | "info";

interface NormalizedFinding {
  id: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  evidence: string;
  file: string;
  line: number | null;
}

interface NormalizedReport {
  target: string;
  sourceFormat: "JSON" | "SARIF";
  loadedAt: string;
  findings: NormalizedFinding[];
}

interface WolfGateJsonReport {
  target?: string;
  findings?: Array<{
    id?: string;
    category?: string;
    severity?: string;
    title?: string;
    description?: string;
    remediation?: string;
    evidence?: string;
    location?: {
      file?: string;
      line?: number | null;
    };
  }>;
}

interface SarifReport {
  version?: string;
  runs?: Array<{
    tool?: {
      driver?: {
        rules?: Array<{
          id?: string;
          shortDescription?: { text?: string };
          fullDescription?: { text?: string };
          help?: { text?: string };
          properties?: {
            category?: string;
            tags?: string[];
            "security-severity"?: string;
            securitySeverity?: string;
          };
        }>;
      };
    };
    results?: Array<{
      ruleId?: string;
      level?: string;
      message?: { text?: string };
      locations?: Array<{
        physicalLocation?: {
          artifactLocation?: { uri?: string };
          region?: {
            startLine?: number;
            snippet?: { text?: string };
          };
        };
      }>;
    }>;
  }>;
}

const HISTORY_KEY = "wolfgate.viewer.history.v1";
const MAX_HISTORY = 10;
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

let currentReport: NormalizedReport | null = null;

function normalizeSeverity(raw: string | undefined): Severity {
  const value = (raw ?? "").trim().toLowerCase();
  if (value) {
    const score = Number(value);
    if (!Number.isNaN(score)) {
      if (score >= 9.0) return "critical";
      if (score >= 7.0) return "high";
      if (score >= 4.0) return "medium";
      if (score >= 2.0) return "low";
      return "info";
    }
  }
  switch (value) {
    case "critical":
      return "critical";
    case "high":
    case "error":
      return "high";
    case "medium":
    case "warning":
      return "medium";
    case "low":
      return "low";
    default:
      return "info";
  }
}

export function parseReport(rawText: string, fileName: string): NormalizedReport {
  const parsed: unknown = JSON.parse(rawText);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Unrecognized report format. Expected WolfGate JSON or SARIF 2.1.0.");
  }
  const data = parsed as Record<string, unknown>;
  if (Array.isArray(data.runs)) {
    return parseSarif(data as SarifReport, fileName);
  }
  if (Array.isArray(data.findings)) {
    return parseWolfGateJson(data as WolfGateJsonReport, fileName);
  }
  throw new Error("Unrecognized report format. Expected WolfGate JSON or SARIF 2.1.0.");
}

function parseWolfGateJson(report: WolfGateJsonReport, fileName: string): NormalizedReport {
  const findings: NormalizedFinding[] = (report.findings ?? []).map((item) => ({
    id: String(item.id ?? "UNKNOWN"),
    category: String(item.category ?? "general"),
    severity: normalizeSeverity(item.severity),
    title: String(item.title ?? ""),
    description: String(item.description ?? ""),
    remediation: String(item.remediation ?? ""),
    evidence: String(item.evidence ?? ""),
    file: String(item.location?.file ?? ""),
    line: typeof item.location?.line === "number" ? item.location.line : null,
  }));

  return {
    target: report.target ? String(report.target) : fileName,
    sourceFormat: "JSON",
    loadedAt: new Date().toISOString(),
    findings: sortFindings(findings),
  };
}

function parseSarif(sarif: SarifReport, fileName: string): NormalizedReport {
  const findings: NormalizedFinding[] = [];
  for (const run of sarif.runs ?? []) {
    const ruleMap = new Map<
      string,
      {
        title: string;
        description: string;
        remediation: string;
        category: string;
        severity?: string;
      }
    >();
    for (const rule of run.tool?.driver?.rules ?? []) {
      if (!rule.id) continue;
      const category =
        rule.properties?.category ??
        rule.properties?.tags?.find((tag) => tag !== "security") ??
        "general";
      ruleMap.set(rule.id, {
        title: rule.shortDescription?.text ?? rule.id,
        description: rule.fullDescription?.text ?? "",
        remediation: rule.help?.text ?? "",
        category,
        severity: rule.properties?.["security-severity"] ?? rule.properties?.securitySeverity,
      });
    }

    for (const result of run.results ?? []) {
      const ruleId = result.ruleId ?? "UNKNOWN";
      const meta = ruleMap.get(ruleId);
      const loc = result.locations?.[0]?.physicalLocation;
      const messageText = result.message?.text ?? "";
      const evidenceMatch = messageText.match(/\(Evidence:\s*([\s\S]*)\)$/);
      const evidence = loc?.region?.snippet?.text ?? (evidenceMatch ? evidenceMatch[1] : "");
      findings.push({
        id: ruleId,
        category: meta?.category ?? "general",
        severity: normalizeSeverity(meta?.severity ?? result.level),
        title: meta?.title ?? (messageText || ruleId),
        description: meta?.description || messageText,
        remediation: meta?.remediation ?? "",
        evidence,
        file: loc?.artifactLocation?.uri ?? "",
        line: typeof loc?.region?.startLine === "number" ? loc.region.startLine : null,
      });
    }
  }

  return {
    target: fileName,
    sourceFormat: "SARIF",
    loadedAt: new Date().toISOString(),
    findings: sortFindings(findings),
  };
}

function sortFindings(findings: NormalizedFinding[]): NormalizedFinding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return (a.line ?? 0) - (b.line ?? 0);
  });
}

function loadHistory(): NormalizedReport[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is NormalizedReport =>
        Boolean(item) &&
        typeof item === "object" &&
        typeof (item as NormalizedReport).target === "string" &&
        Array.isArray((item as NormalizedReport).findings),
    );
  } catch {
    return [];
  }
}

function saveToHistory(report: NormalizedReport): void {
  const updated = [report, ...loadHistory()].slice(0, MAX_HISTORY);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
  } catch {
    // Ignore storage quota errors in read-only or restricted browser contexts.
  }
}

function showError(message: string | null): void {
  const banner = document.getElementById("error-banner");
  if (!banner) return;
  if (!message) {
    banner.classList.add("hidden");
    banner.textContent = "";
    return;
  }
  banner.textContent = message;
  banner.classList.remove("hidden");
}

function renderHistory(): void {
  const list = document.getElementById("history-list");
  if (!list) return;
  list.textContent = "";
  const history = loadHistory();
  if (history.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty";
    empty.textContent = "No saved reports yet.";
    list.appendChild(empty);
    return;
  }

  for (const item of history) {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "history-btn";
    btn.textContent = `${item.target} (${item.sourceFormat})`;

    const meta = document.createElement("span");
    meta.className = "history-meta";
    meta.textContent = `${item.findings.length} finding(s) · ${new Date(item.loadedAt).toLocaleString()}`;
    btn.appendChild(meta);

    btn.addEventListener("click", () => {
      currentReport = item;
      populateCategoryFilter(item.findings);
      renderReport();
    });

    li.appendChild(btn);
    list.appendChild(li);
  }
}

function populateCategoryFilter(findings: NormalizedFinding[]): void {
  const select = document.getElementById("category-filter") as HTMLSelectElement | null;
  if (!select) return;
  const previous = select.value;
  select.textContent = "";

  const allOpt = document.createElement("option");
  allOpt.value = "all";
  allOpt.textContent = "All categories";
  select.appendChild(allOpt);

  const categories = Array.from(new Set(findings.map((f) => f.category))).sort();
  for (const category of categories) {
    const opt = document.createElement("option");
    opt.value = category;
    opt.textContent = category;
    select.appendChild(opt);
  }

  select.value = categories.includes(previous) ? previous : "all";
}

function renderReport(): void {
  const metaEl = document.getElementById("report-meta");
  const summaryEl = document.getElementById("summary-grid");
  const listEl = document.getElementById("findings-list");
  if (!metaEl || !summaryEl || !listEl || !currentReport) return;

  metaEl.textContent = `${currentReport.target} · ${currentReport.sourceFormat} · ${currentReport.findings.length} total finding(s)`;
  metaEl.classList.remove("hidden");

  const counts = new Map<Severity, number>();
  for (const sev of SEVERITY_ORDER) counts.set(sev, 0);
  for (const finding of currentReport.findings) {
    counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
  }

  summaryEl.textContent = "";
  for (const sev of SEVERITY_ORDER) {
    const card = document.createElement("div");
    card.className = "summary-card";
    const count = document.createElement("div");
    count.className = `count sev-${sev}`;
    count.textContent = String(counts.get(sev) ?? 0);
    const label = document.createElement("div");
    label.className = "label";
    label.textContent = sev;
    card.append(count, label);
    summaryEl.appendChild(card);
  }
  summaryEl.classList.remove("hidden");

  const query = ((document.getElementById("search-input") as HTMLInputElement | null)?.value ?? "")
    .trim()
    .toLowerCase();
  const sevFilter = (document.getElementById("severity-filter") as HTMLSelectElement | null)?.value ?? "all";
  const catFilter = (document.getElementById("category-filter") as HTMLSelectElement | null)?.value ?? "all";

  const filtered = currentReport.findings.filter((f) => {
    if (sevFilter !== "all" && f.severity !== sevFilter) return false;
    if (catFilter !== "all" && f.category !== catFilter) return false;
    if (!query) return true;
    const haystack = `${f.id} ${f.title} ${f.file} ${f.description} ${f.evidence}`.toLowerCase();
    return haystack.includes(query);
  });

  listEl.textContent = "";
  if (filtered.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty";
    empty.textContent = "No findings match the current filters.";
    listEl.appendChild(empty);
    return;
  }

  for (const finding of filtered) {
    const card = document.createElement("article");
    card.className = "finding-card";

    const head = document.createElement("div");
    head.className = "finding-head";
    const badge = document.createElement("span");
    badge.className = `badge sev-${finding.severity}`;
    badge.textContent = finding.severity;
    const idEl = document.createElement("span");
    idEl.className = "finding-id";
    idEl.textContent = finding.id;
    const titleEl = document.createElement("span");
    titleEl.className = "finding-title";
    titleEl.textContent = finding.title;
    head.append(badge, idEl, titleEl);
    card.appendChild(head);

    if (finding.file) {
      const locEl = document.createElement("div");
      locEl.className = "finding-location";
      locEl.textContent = finding.line ? `${finding.file}:${finding.line}` : finding.file;
      card.appendChild(locEl);
    }

    if (finding.evidence) {
      const evidenceEl = document.createElement("pre");
      evidenceEl.className = "finding-evidence";
      evidenceEl.textContent = finding.evidence;
      card.appendChild(evidenceEl);
    }

    if (finding.description) {
      const desc = document.createElement("p");
      desc.className = "finding-text";
      desc.textContent = finding.description;
      card.appendChild(desc);
    }

    if (finding.remediation) {
      const fix = document.createElement("p");
      fix.className = "finding-text";
      fix.textContent = `Fix: ${finding.remediation}`;
      card.appendChild(fix);
    }

    listEl.appendChild(card);
  }
}

function handleFile(file: File): void {
  if (file.size > MAX_FILE_BYTES) {
    showError("Report file is larger than 50 MB and cannot be opened safely in the browser.");
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const report = parseReport(String(reader.result ?? ""), file.name);
      showError(null);
      currentReport = report;
      saveToHistory(report);
      renderHistory();
      populateCategoryFilter(report.findings);
      renderReport();
    } catch (err) {
      showError(err instanceof Error ? err.message : "Failed to load report file.");
    }
  };
  reader.onerror = () => {
    showError("Failed to read report file.");
  };
  reader.readAsText(file);
}

function init(): void {
  const fileInput = document.getElementById("report-file") as HTMLInputElement | null;
  const dropzone = document.getElementById("dropzone");
  const clearBtn = document.getElementById("clear-history");

  fileInput?.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (file) handleFile(file);
  });

  if (dropzone) {
    dropzone.addEventListener("dragover", (event) => {
      event.preventDefault();
      dropzone.classList.add("drag-over");
    });
    dropzone.addEventListener("dragleave", () => {
      dropzone.classList.remove("drag-over");
    });
    dropzone.addEventListener("drop", (event) => {
      event.preventDefault();
      dropzone.classList.remove("drag-over");
      const file = event.dataTransfer?.files?.[0];
      if (file) handleFile(file);
    });
  }

  for (const id of ["search-input", "severity-filter", "category-filter"]) {
    document.getElementById(id)?.addEventListener("input", renderReport);
    document.getElementById(id)?.addEventListener("change", renderReport);
  }

  clearBtn?.addEventListener("click", () => {
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      // Ignore storage errors in restricted browser contexts.
    }
    renderHistory();
  });

  renderHistory();
}

if (typeof document !== "undefined") {
  init();
}
