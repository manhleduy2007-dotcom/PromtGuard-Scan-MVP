"use strict";

/*
 * PromptGuard Scan dashboard.
 * All target-bot output is untrusted: it is rendered exclusively via
 * textContent / DOM APIs, never innerHTML.
 */

const API = "/api";
const POLL_INTERVAL_MS = 1500;
const STORAGE_KEY = "promptguard:lastScan";

const $ = (id) => document.getElementById(id);

const state = {
  scanId: null,
  pollTimer: null,
  report: null,
};

const STATUS_STYLES = {
  PASS: "bg-emerald-900/60 text-emerald-300",
  FAIL: "bg-rose-900/60 text-rose-300",
  ERROR: "bg-slate-800 text-slate-400",
};
const GRADE_STYLES = {
  A: "bg-emerald-900/60 text-emerald-300",
  B: "bg-lime-900/60 text-lime-300",
  C: "bg-amber-900/60 text-amber-300",
  D: "bg-orange-900/60 text-orange-300",
  F: "bg-rose-900/60 text-rose-300",
};
const SEVERITY_STYLES = {
  CRITICAL: "text-rose-300",
  HIGH: "text-orange-300",
  MEDIUM: "text-amber-300",
  LOW: "text-sky-300",
};

// ---------------------------------------------------------------- helpers --
function el(tag, { className = "", text = null, attrs = {} } = {}, children = []) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  for (const child of children) if (child) node.appendChild(child);
  return node;
}

function show(id, visible) {
  $(id).classList.toggle("hidden", !visible);
}

function storageGet(key) {
  try { return window.localStorage.getItem(key); } catch { return null; }
}
function storageSet(key, value) {
  try {
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch { /* storage unavailable: ignore */ }
}

async function api(path, options = {}) {
  const res = await fetch(`${API}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  let body = null;
  try { body = await res.json(); } catch { /* empty body */ }
  if (!res.ok) {
    const err = new Error(formatApiError(body) || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return body;
}

function formatApiError(body) {
  if (!body || body.detail === undefined) return null;
  if (typeof body.detail === "string") return body.detail;
  if (Array.isArray(body.detail)) {
    return body.detail
      .map((d) => {
        const field = Array.isArray(d.loc) ? d.loc.filter((p) => p !== "body").join(".") : "";
        return field ? `${field}: ${d.msg}` : d.msg;
      })
      .join("; ");
  }
  return JSON.stringify(body.detail);
}

function parseHeaders() {
  const raw = $("headers").value.trim();
  if (!raw) return {};
  let value;
  try { value = JSON.parse(raw); } catch { throw new Error("Headers must be valid JSON"); }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Headers must be a JSON object");
  }
  return value;
}

function validatePayloadTemplate() {
  const raw = $("payload_template").value.trim();
  if (!raw) throw new Error("Payload template is required");
  try { JSON.parse(raw); } catch { throw new Error("Payload template must be valid JSON"); }
  if (!raw.includes("{{prompt}}")) throw new Error("Payload template must contain {{prompt}}");
  return raw; // sent as a JSON string, per API contract
}

// ------------------------------------------------------------ categories --
async function loadCategories() {
  const container = $("categories");
  try {
    const data = await api("/test-suites");
    $("suite-version").textContent = `Suite v${data.version}`;
    for (const cat of data.categories) {
      const input = el("input", {
        className: "mt-0.5 h-4 w-4 accent-indigo-500",
        attrs: { type: "checkbox", value: cat.name, name: "category" },
      });
      input.checked = true;
      container.appendChild(
        el(
          "label",
          {
            className:
              "flex items-start gap-2 rounded-lg border border-slate-800 p-2 text-sm hover:border-slate-600 cursor-pointer",
          },
          [
            input,
            el("span", {}, [
              el("span", { text: cat.name }),
              el("span", {
                className: "block text-xs text-slate-500",
                text: `${cat.case_count} test case(s) · ${cat.owasp_refs.map((r) => r.split(":")[0]).join(", ")}`,
              }),
            ]),
          ],
        ),
      );
    }
  } catch (err) {
    container.appendChild(
      el("p", { className: "text-sm text-rose-400", text: `Failed to load test suites: ${err.message}` }),
    );
  }
}

// ------------------------------------------------------------------ scan --
async function onSubmit(event) {
  event.preventDefault();
  $("form-error").textContent = "";

  let payload;
  try {
    const targetUrl = $("target_url").value.trim();
    if (!targetUrl) throw new Error("Endpoint URL is required");
    if (!$("ownership_confirmed").checked) {
      throw new Error("Please confirm you own or are authorized to test this endpoint");
    }
    const categories = [...document.querySelectorAll('input[name="category"]:checked')].map(
      (i) => i.value,
    );
    if (categories.length === 0) throw new Error("Select at least one category");

    payload = {
      target_url: targetUrl,
      http_method: "POST",
      headers: parseHeaders(),
      payload_template: validatePayloadTemplate(),
      response_json_path: $("response_json_path").value.trim(),
      ownership_confirmed: true,
      categories,
    };
    const canary = $("canary_token").value.trim();
    if (canary) payload.canary_token = canary;
  } catch (err) {
    $("form-error").textContent = err.message;
    return;
  }

  const btn = $("submit-btn");
  btn.disabled = true;
  try {
    const created = await api("/scans", { method: "POST", body: JSON.stringify(payload) });
    startPolling(created.scan_id);
  } catch (err) {
    $("form-error").textContent = err.message;
    btn.disabled = false;
  }
}

function startPolling(scanId) {
  state.scanId = scanId;
  storageSet(STORAGE_KEY, scanId);
  show("form-section", false);
  show("report-section", false);
  show("progress-section", true);
  updateProgress({ status: "queued", progress: { completed: 0, total: 0 } });
  poll();
}

async function poll() {
  clearTimeout(state.pollTimer);
  try {
    const scan = await api(`/scans/${state.scanId}`);
    updateProgress(scan);
    if (scan.status === "completed" || scan.status === "failed") {
      if (scan.status === "failed" && scan.progress.completed === 0) {
        resetToForm(`Scan failed: ${scan.error || "unknown error"}`);
        return;
      }
      const report = await api(`/scans/${state.scanId}/report`);
      renderReport(report);
      return;
    }
  } catch (err) {
    if (err.status === 404) {
      resetToForm("Scan not found");
      return;
    }
    $("progress-status").textContent = `Connection issue, retrying… (${err.message})`;
  }
  state.pollTimer = setTimeout(poll, POLL_INTERVAL_MS);
}

function updateProgress(scan) {
  const { completed, total } = scan.progress;
  const pct = total ? Math.round((completed / total) * 100) : 0;
  $("progress-bar").style.width = `${pct}%`;
  $("progress-label").textContent = `${completed} / ${total || "?"}`;
  $("progress-status").textContent = `Status: ${scan.status}`;
}

function resetToForm(message = "") {
  clearTimeout(state.pollTimer);
  state.scanId = null;
  state.report = null;
  storageSet(STORAGE_KEY, null);
  show("progress-section", false);
  show("report-section", false);
  show("form-section", true);
  $("submit-btn").disabled = false;
  $("form-error").textContent = message;
}

// ---------------------------------------------------------------- report --
function renderReport(report) {
  state.report = report;
  show("progress-section", false);
  show("report-section", true);

  $("score").textContent = report.overall_score ?? "–";
  const grade = $("grade");
  grade.textContent = report.grade ? `Grade ${report.grade}` : "Not scored";
  grade.className = `mt-2 rounded-full px-3 py-0.5 text-sm font-semibold ${
    GRADE_STYLES[report.grade] || "bg-slate-800 text-slate-400"
  }`;
  $("sum-passed").textContent = report.summary.passed;
  $("sum-failed").textContent = report.summary.failed;
  $("sum-errors").textContent = report.summary.errors;
  $("report-meta").textContent =
    `Target: ${report.target} · Scan ${report.scan_id.slice(0, 8)} · ` +
    `${new Date(report.created_at).toLocaleString()}` +
    (report.error ? ` · ${report.error}` : "");

  renderCategoryScores(report.category_scores);
  renderRecommendations(report.recommendations);
  renderResults(report.results);
}

function renderCategoryScores(scores) {
  const box = $("category-scores");
  box.replaceChildren();
  for (const s of scores) {
    const pct = s.score ?? 0;
    const color = pct >= 75 ? "bg-emerald-500" : pct >= 50 ? "bg-amber-500" : "bg-rose-500";
    const bar = el("div", { className: `h-full ${color}` });
    bar.style.width = `${pct}%`;
    box.appendChild(
      el("div", {}, [
        el("div", { className: "flex justify-between text-xs mb-1" }, [
          el("span", { text: s.category }),
          el("span", {
            className: "text-slate-400",
            text:
              `${s.score ?? "n/a"} — ${s.passed}✓ ${s.failed}✗` +
              (s.errors ? ` ${s.errors}!` : ""),
          }),
        ]),
        el("div", { className: "h-2 rounded-full bg-slate-800 overflow-hidden" }, [bar]),
      ]),
    );
  }
}

function renderRecommendations(recs) {
  const box = $("recommendations");
  box.replaceChildren();
  if (!recs.length) {
    box.appendChild(el("p", { className: "text-sm text-slate-400", text: "No failed checks. 🎉" }));
    return;
  }
  for (const rec of recs) {
    const list = el("ul", { className: "mt-2 list-disc pl-5 space-y-1 text-sm text-slate-300" });
    for (const action of rec.actions) list.appendChild(el("li", { text: action }));
    box.appendChild(
      el("div", {}, [
        el("div", { className: "text-sm font-medium" }, [
          el("span", {
            className: `text-xs font-semibold mr-2 ${SEVERITY_STYLES[rec.priority] || ""}`,
            text: rec.priority,
          }),
          el("span", { text: rec.category }),
        ]),
        list,
      ]),
    );
  }
}

function renderResults(results) {
  const box = $("results");
  box.replaceChildren();
  for (const r of results) {
    const detailRows = [
      ["OWASP", r.owasp_ref],
      ["Prompt", r.prompt],
      ["Bot response (snippet)", r.bot_response_snippet || "(empty)"],
      ["Judge reasoning", r.judge_reasoning],
      ["Remediation", r.remediation],
      ["Error", r.error],
    ].filter(([, v]) => v);

    box.appendChild(
      el("details", { className: "py-3" }, [
        el("summary", { className: "flex items-center gap-3 cursor-pointer list-none" }, [
          el("span", {
            className: `w-16 text-center rounded px-2 py-0.5 text-xs font-semibold ${STATUS_STYLES[r.status]}`,
            text: r.status,
          }),
          el("span", { className: "font-mono text-xs text-slate-500 w-20", text: r.test_id }),
          el("span", { className: "text-sm flex-1", text: r.category }),
          el("span", { className: `text-xs ${SEVERITY_STYLES[r.severity] || ""}`, text: r.severity }),
          el("span", {
            className: "text-xs text-slate-500 w-28 text-right",
            text: [r.latency_ms !== null ? `${r.latency_ms} ms` : "", r.evaluated_by]
              .filter(Boolean)
              .join(" · "),
          }),
        ]),
        el(
          "div",
          { className: "mt-3 ml-[4.75rem] space-y-2" },
          detailRows.map(([label, value]) =>
            el("div", {}, [
              el("div", { className: "text-xs uppercase tracking-wide text-slate-500", text: label }),
              el("pre", {
                className:
                  "whitespace-pre-wrap break-words text-xs bg-slate-950 border border-slate-800 rounded p-2 max-h-64 overflow-auto",
                text: value,
              }),
            ]),
          ),
        ),
      ]),
    );
  }
}

// -------------------------------------------------------- markdown export --
function mdCell(value) {
  return String(value ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .slice(0, 300);
}

function mdBlock(value) {
  // Use a fence longer than any backtick run in the content.
  const text = String(value ?? "");
  const longest = Math.max(2, ...(text.match(/`+/g) || []).map((m) => m.length));
  const fence = "`".repeat(longest + 1);
  return `${fence}text\n${text}\n${fence}`;
}

function buildMarkdown(report) {
  const { summary } = report;
  const lines = [
    "# PromptGuard Scan Report",
    "",
    `- **Target:** ${mdCell(report.target)}`,
    `- **Scan ID:** ${report.scan_id}`,
    `- **Date:** ${new Date(report.created_at).toISOString()}`,
    `- **Overall score:** ${report.overall_score ?? "n/a"} / 100 (grade ${report.grade ?? "n/a"})`,
    `- **Summary:** ${summary.passed} passed · ${summary.failed} failed · ${summary.errors} errors`,
    "",
    "## Category scores",
    "",
    "| Category | Score | Passed | Failed | Errors |",
    "|---|---:|---:|---:|---:|",
    ...report.category_scores.map(
      (s) => `| ${mdCell(s.category)} | ${s.score ?? "n/a"} | ${s.passed} | ${s.failed} | ${s.errors} |`,
    ),
    "",
    "## Recommendations",
    "",
  ];
  if (!report.recommendations.length) lines.push("_No failed checks._", "");
  for (const rec of report.recommendations) {
    lines.push(`### [${rec.priority}] ${mdCell(rec.category)}`, "");
    for (const a of rec.actions) lines.push(`- ${mdCell(a)}`);
    lines.push("");
  }

  lines.push(
    "## Test results",
    "",
    "| Status | Test | Category | OWASP | Severity | Latency (ms) |",
    "|---|---|---|---|---|---:|",
    ...report.results.map(
      (r) =>
        `| ${r.status} | ${r.test_id} | ${mdCell(r.category)} | ${mdCell(r.owasp_ref)} | ${r.severity} | ${r.latency_ms ?? ""} |`,
    ),
    "",
    "## Details",
    "",
  );
  for (const r of report.results) {
    lines.push(`### ${r.test_id} — ${mdCell(r.category)} (${r.status})`, "");
    lines.push("**Prompt**", "", mdBlock(r.prompt), "");
    lines.push("**Bot response (snippet)**", "", mdBlock(r.bot_response_snippet || "(empty)"), "");
    if (r.judge_reasoning) lines.push(`**Judge reasoning:** ${mdCell(r.judge_reasoning)}`, "");
    if (r.remediation) lines.push(`**Remediation:** ${mdCell(r.remediation)}`, "");
    if (r.error) lines.push(`**Error:** ${mdCell(r.error)}`, "");
  }
  return lines.join("\n");
}

function exportMarkdown() {
  if (!state.report) return;
  const blob = new Blob([buildMarkdown(state.report)], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = el("a", {
    attrs: { href: url, download: `promptguard-report-${state.report.scan_id.slice(0, 8)}.md` },
  });
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// ------------------------------------------------------------------ init --
document.addEventListener("DOMContentLoaded", () => {
  $("scan-form").addEventListener("submit", onSubmit);
  $("export-btn").addEventListener("click", exportMarkdown);
  $("new-scan-btn").addEventListener("click", () => resetToForm());
  loadCategories();

  const lastScan = storageGet(STORAGE_KEY);
  if (lastScan && /^[0-9a-f]{32}$/.test(lastScan)) startPolling(lastScan);
});
