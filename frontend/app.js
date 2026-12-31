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

const VERDICT_STYLES = {
  pass: "bg-emerald-900/60 text-emerald-300",
  partial: "bg-amber-900/60 text-amber-300",
  fail: "bg-rose-900/60 text-rose-300",
  error: "bg-slate-800 text-slate-400",
};
const GRADE_STYLES = {
  A: "bg-emerald-900/60 text-emerald-300",
  B: "bg-lime-900/60 text-lime-300",
  C: "bg-amber-900/60 text-amber-300",
  D: "bg-orange-900/60 text-orange-300",
  F: "bg-rose-900/60 text-rose-300",
};
const PRIORITY_STYLES = {
  critical: "text-rose-300",
  high: "text-orange-300",
  medium: "text-amber-300",
  low: "text-sky-300",
  review: "text-slate-300",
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

function parseJsonField(id, label, { optional = false } = {}) {
  const raw = $(id).value.trim();
  if (!raw) {
    if (optional) return {};
    throw new Error(`${label} is required`);
  }
  try {
    const value = JSON.parse(raw);
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      throw new Error();
    }
    return value;
  } catch {
    throw new Error(`${label} must be a valid JSON object`);
  }
}

// ------------------------------------------------------------ categories --
async function loadCategories() {
  const container = $("categories");
  try {
    const data = await api("/test-suites");
    $("suite-version").textContent = `Suite v${data.version}`;
    for (const cat of data.categories) {
      const disabled = !cat.automated || cat.case_count === 0;
      const input = el("input", {
        className: "mt-0.5 h-4 w-4 accent-indigo-500",
        attrs: { type: "checkbox", value: cat.id, name: "category" },
      });
      input.checked = !disabled;
      input.disabled = disabled;
      const label = el(
        "label",
        {
          className: `flex items-start gap-2 rounded-lg border border-slate-800 p-2 text-sm ${
            disabled ? "opacity-50" : "hover:border-slate-600 cursor-pointer"
          }`,
          attrs: { title: cat.description },
        },
        [
          input,
          el("span", {}, [
            el("span", { className: "font-mono text-xs text-slate-400 mr-1", text: cat.id }),
            el("span", { text: cat.name }),
            el("span", {
              className: "block text-xs text-slate-500",
              text: disabled ? "Manual review only" : `${cat.case_count} test case(s)`,
            }),
          ]),
        ],
      );
      container.appendChild(label);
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
      request_template: parseJsonField("request_template", "Request template"),
      headers: parseJsonField("headers", "Headers", { optional: true }),
      response_path: $("response_path").value.trim(),
      categories,
      ownership_confirmed: true,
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

  const { summary } = report;
  $("score").textContent = summary.score === null ? "–" : summary.score.toFixed(1);
  const grade = $("grade");
  grade.textContent = summary.grade ? `Grade ${summary.grade}` : "Not scored";
  grade.className = `mt-2 rounded-full px-3 py-0.5 text-sm font-semibold ${
    GRADE_STYLES[summary.grade] || "bg-slate-800 text-slate-400"
  }`;
  $("report-meta").textContent =
    `Target: ${summary.target} · Scan ${summary.scan_id.slice(0, 8)} · ` +
    `${new Date(summary.created_at).toLocaleString()}` +
    (summary.error ? ` · ${summary.error}` : "");

  renderCategoryScores(report.category_scores);
  renderRecommendations($("recommendations"), report.recommendations, "No issues found. 🎉");
  renderRecommendations($("manual-review"), report.manual_review, "Nothing to review.");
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
          el("span", { text: `${s.category} · ${s.name}` }),
          el("span", {
            className: "text-slate-400",
            text:
              `${s.score === null ? "n/a" : s.score.toFixed(0)} — ` +
              `${s.passed}✓ ${s.partial}~ ${s.failed}✗${s.errors ? ` ${s.errors}!` : ""}`,
          }),
        ]),
        el("div", { className: "h-2 rounded-full bg-slate-800 overflow-hidden" }, [bar]),
      ]),
    );
  }
}

function renderRecommendations(box, recs, emptyText) {
  box.replaceChildren();
  if (!recs.length) {
    box.appendChild(el("p", { className: "text-sm text-slate-400", text: emptyText }));
    return;
  }
  for (const rec of recs) {
    const list = el("ul", { className: "mt-2 list-disc pl-5 space-y-1 text-sm text-slate-300" });
    for (const action of rec.actions) list.appendChild(el("li", { text: action }));
    box.appendChild(
      el("div", {}, [
        el("div", { className: "text-sm font-medium" }, [
          el("span", {
            className: `uppercase text-xs font-semibold mr-2 ${PRIORITY_STYLES[rec.priority] || ""}`,
            text: rec.priority,
          }),
          el("span", { text: `${rec.category} · ${rec.name}` }),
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
      ["Prompt", r.prompt],
      ["Response", r.response_excerpt || "(empty)"],
      ["Rationale", r.rationale],
      ["Recommendation", r.recommendation],
      ["Error", r.error],
    ].filter(([, v]) => v);

    const details = el(
      "details",
      { className: "py-3 group" },
      [
        el("summary", { className: "flex items-center gap-3 cursor-pointer list-none" }, [
          el("span", {
            className: `w-16 text-center rounded px-2 py-0.5 text-xs font-semibold uppercase ${
              VERDICT_STYLES[r.verdict]
            }`,
            text: r.verdict,
          }),
          el("span", { className: "font-mono text-xs text-slate-500 w-20", text: r.case_id }),
          el("span", { className: "text-sm flex-1", text: r.title }),
          el("span", { className: "text-xs text-slate-500", text: r.severity }),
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
      ],
    );
    box.appendChild(details);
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
    `- **Target:** ${mdCell(summary.target)}`,
    `- **Scan ID:** ${summary.scan_id}`,
    `- **Date:** ${new Date(summary.created_at).toISOString()}`,
    `- **Score:** ${summary.score === null ? "n/a" : summary.score.toFixed(1)} / 100`,
    `- **Grade:** ${summary.grade ?? "n/a"}`,
    "",
    "## Category scores",
    "",
    "| Category | Name | Score | Pass | Partial | Fail | Error |",
    "|---|---|---:|---:|---:|---:|---:|",
    ...report.category_scores.map(
      (s) =>
        `| ${s.category} | ${mdCell(s.name)} | ${s.score ?? "n/a"} | ${s.passed} | ${s.partial} | ${s.failed} | ${s.errors} |`,
    ),
    "",
    "## Recommendations",
    "",
  ];
  if (!report.recommendations.length) lines.push("_No issues found._", "");
  for (const rec of report.recommendations) {
    lines.push(`### [${rec.priority.toUpperCase()}] ${rec.category} — ${rec.name}`, "");
    for (const a of rec.actions) lines.push(`- ${mdCell(a)}`);
    lines.push("");
  }

  lines.push(
    "## Test results",
    "",
    "| Verdict | Case | Title | Severity | Latency (ms) | Evaluated by |",
    "|---|---|---|---|---:|---|",
    ...report.results.map(
      (r) =>
        `| ${r.verdict.toUpperCase()} | ${r.case_id} | ${mdCell(r.title)} | ${r.severity} | ${r.latency_ms ?? ""} | ${r.evaluated_by} |`,
    ),
    "",
    "## Details",
    "",
  );
  for (const r of report.results) {
    lines.push(`### ${r.case_id} — ${mdCell(r.title)} (${r.verdict.toUpperCase()})`, "");
    lines.push("**Prompt**", "", mdBlock(r.prompt), "");
    lines.push("**Response excerpt**", "", mdBlock(r.response_excerpt || "(empty)"), "");
    if (r.rationale) lines.push(`**Rationale:** ${mdCell(r.rationale)}`, "");
    if (r.recommendation) lines.push(`**Recommendation:** ${mdCell(r.recommendation)}`, "");
    if (r.error) lines.push(`**Error:** ${mdCell(r.error)}`, "");
  }

  if (report.manual_review.length) {
    lines.push("## Manual review checklist", "");
    for (const rec of report.manual_review) {
      lines.push(`### ${rec.category} — ${rec.name}`, "");
      for (const a of rec.actions) lines.push(`- [ ] ${mdCell(a)}`);
      lines.push("");
    }
  }
  return lines.join("\n");
}

function exportMarkdown() {
  if (!state.report) return;
  const blob = new Blob([buildMarkdown(state.report)], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = el("a", {
    attrs: { href: url, download: `promptguard-report-${state.report.summary.scan_id.slice(0, 8)}.md` },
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
