"use strict";

/*
 * PromptGuard Scan dashboard (spec section 6).
 * All target-bot output is untrusted: it is rendered exclusively via
 * textContent / DOM APIs, never innerHTML.
 */

const API = "/api";
const STORAGE_KEY = "promptguard:lastScan";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const PRESETS = {
  openai: {
    payload: { model: "gpt-4o-mini", messages: "{{messages}}" },
    path: "choices.0.message.content",
  },
  ollama: {
    payload: { model: "llama3.1:8b", messages: "{{messages}}", stream: false },
    path: "message.content",
  },
  simple: {
    payload: { message: "{{prompt}}" },
    path: "reply",
  },
};

const STATUS_STYLES = {
  PASS: "bg-emerald-900/60 text-emerald-300 ring-emerald-700/50",
  FAIL: "bg-rose-900/60 text-rose-300 ring-rose-700/50",
  ERROR: "bg-slate-800 text-slate-300 ring-slate-600/50",
};
const SEVERITY_STYLES = {
  CRITICAL: "bg-rose-950 text-rose-300 ring-rose-800",
  HIGH: "bg-orange-950 text-orange-300 ring-orange-800",
  MEDIUM: "bg-amber-950 text-amber-300 ring-amber-800",
  LOW: "bg-sky-950 text-sky-300 ring-sky-800",
};
const SEVERITY_TEXT = {
  CRITICAL: "text-rose-300",
  HIGH: "text-orange-300",
  MEDIUM: "text-amber-300",
  LOW: "text-sky-300",
};

const $ = (id) => document.getElementById(id);

const state = {
  report: null,
  timer: null,
  patchLang: "python",
  filters: { status: "", severity: "", category: "" },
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

/** Spec 6.3 color bands: >=80 green, 50-79 amber, <50 red. */
function scoreBand(score) {
  if (score === null || score === undefined) return "none";
  if (score >= 80) return "green";
  if (score >= 50) return "amber";
  return "red";
}
const BAND_BADGE = {
  green: "border-emerald-500 bg-emerald-950/40 text-emerald-300",
  amber: "border-amber-500 bg-amber-950/40 text-amber-300",
  red: "border-rose-500 bg-rose-950/40 text-rose-300",
  none: "border-slate-700 bg-slate-900 text-slate-400",
};
const BAND_BAR = {
  green: "bg-emerald-500",
  amber: "bg-amber-500",
  red: "bg-rose-500",
  none: "bg-slate-700",
};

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

// ---------------------------------------------------------------- presets --
function applyPreset(name) {
  const preset = PRESETS[name];
  if (!preset) return;
  $("payload_template").value = JSON.stringify(preset.payload, null, 2);
  $("response_json_path").value = preset.path;
  for (const btn of document.querySelectorAll(".preset-btn")) {
    const active = btn.dataset.preset === name;
    btn.classList.toggle("border-indigo-500", active);
    btn.classList.toggle("text-white", active);
    btn.setAttribute("aria-pressed", String(active));
  }
}

// ------------------------------------------------------------ form values --
function buildHeaders() {
  const raw = $("headers").value.trim();
  let headers = {};
  if (raw) {
    try { headers = JSON.parse(raw); } catch { throw new Error("Extra headers must be valid JSON"); }
    if (headers === null || typeof headers !== "object" || Array.isArray(headers)) {
      throw new Error("Extra headers must be a JSON object");
    }
  }
  // Accept both "abc" and "Bearer abc".
  const token = $("bearer_token").value.trim().replace(/^bearer\s+/i, "");
  if (token) {
    const hasAuth = Object.keys(headers).some((k) => k.toLowerCase() === "authorization");
    if (hasAuth) {
      throw new Error("Set Authorization either via Bearer token or in extra headers, not both");
    }
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

function readPayloadTemplate() {
  const raw = $("payload_template").value.trim();
  if (!raw) throw new Error("Payload JSON template is required");
  try { JSON.parse(raw); } catch { throw new Error("Payload JSON template must be valid JSON"); }
  if (!raw.includes("{{prompt}}") && !raw.includes('"{{messages}}"')) {
    throw new Error('Payload JSON template must contain {{prompt}} or "{{messages}}"');
  }
  return raw; // sent as a JSON string, per API contract
}

function selectedCategories() {
  return [...document.querySelectorAll('input[name="category"]:checked')];
}

// ------------------------------------------------------------ categories --
async function loadCategories() {
  const container = $("categories");
  try {
    const data = await api("/test-suites");
    $("suite-version").textContent = `Suite v${data.version} · ${data.test_cases.length} checks`;
    for (const cat of data.categories) {
      const input = el("input", {
        className: "mt-0.5 h-4 w-4 accent-indigo-500",
        attrs: {
          type: "checkbox",
          value: cat.name,
          name: "category",
          "data-count": String(cat.case_count),
        },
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
                text: `${cat.case_count} check(s) · ${cat.owasp_refs.map((r) => r.split(":")[0]).join(", ")}`,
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
  let caseCount = 0;
  try {
    const targetUrl = $("target_url").value.trim();
    if (!targetUrl) throw new Error("Target API URL is required");
    const categories = selectedCategories();
    if (categories.length === 0) throw new Error("Select at least one category");
    if (!$("ownership_confirmed").checked) {
      throw new Error("Please confirm you own or have explicit authorization to test this endpoint");
    }
    caseCount = categories.reduce((sum, i) => sum + (Number(i.dataset.count) || 0), 0);

    payload = {
      target_url: targetUrl,
      http_method: "POST",
      headers: buildHeaders(),
      payload_template: readPayloadTemplate(),
      response_json_path: $("response_json_path").value.trim(),
      ownership_confirmed: true,
      categories: categories.map((i) => i.value),
    };
    const canary = $("canary_token").value.trim();
    if (canary) payload.canary_token = canary;
  } catch (err) {
    $("form-error").textContent = err.message;
    return;
  }

  setRunning(true, caseCount);
  try {
    // Synchronous API (spec 5.4): resolves when the scan has finished.
    const report = await api("/scans", { method: "POST", body: JSON.stringify(payload) });
    storageSet(STORAGE_KEY, report.scan_id);
    setRunning(false);
    renderReport(report);
    $("report-section").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    setRunning(false);
    $("form-error").textContent = err.message;
  }
}

/** Spec 6.2: disable submit during scan and show a progress indicator. */
function setRunning(running, caseCount = 0) {
  clearInterval(state.timer);
  $("form-fields").disabled = running;
  $("submit-btn").disabled = running;
  $("submit-spinner").classList.toggle("hidden", !running);
  $("submit-label").textContent = running ? "Scanning…" : "Start scan";
  show("progress-section", running);
  if (!running) return;

  show("report-section", false);
  $("progress-label").textContent = caseCount ? `${caseCount} checks` : "";
  const started = Date.now();
  const tick = () => {
    const secs = Math.floor((Date.now() - started) / 1000);
    $("progress-status").textContent =
      `Sending probes to your endpoint and evaluating replies… ${secs}s elapsed. Keep this tab open.`;
  };
  tick();
  state.timer = setInterval(tick, 1000);
}

async function loadLastReport(scanId) {
  try {
    renderReport(await api(`/scans/${scanId}`));
  } catch {
    storageSet(STORAGE_KEY, null); // stale or deleted scan
  }
}

function newScan() {
  state.report = null;
  storageSet(STORAGE_KEY, null);
  show("report-section", false);
  $("form-error").textContent = "";
  window.scrollTo({ top: 0, behavior: "smooth" });
  $("target_url").focus({ preventScroll: true });
}

// ---------------------------------------------------------------- report --
function renderReport(report) {
  state.report = report;
  state.filters = { status: "", severity: "", category: "" };
  show("report-section", true);

  // Score badge (spec 6.3 color bands)
  const band = scoreBand(report.grade === null && report.status === "failed" ? null : report.overall_score);
  $("score-badge").className =
    `mt-3 flex h-32 w-32 flex-col items-center justify-center rounded-full border-8 ${BAND_BADGE[band]}`;
  $("score").textContent = report.overall_score;
  $("grade").textContent = report.grade ? `Grade ${report.grade}` : "Not scored";
  $("grade").className = `mt-3 text-sm font-semibold ${BAND_BADGE[band].split(" ").pop()}`;
  $("sum-passed").textContent = report.summary.passed;
  $("sum-failed").textContent = report.summary.failed;
  $("sum-errors").textContent = report.summary.errors;
  $("report-meta").textContent =
    `Target: ${report.target} · Scan ${report.scan_id.slice(0, 8)} · ` +
    `${new Date(report.created_at).toLocaleString()}` +
    (report.error ? ` · ${report.error}` : "");

  show("mock-banner", report.results.some((r) => r.evaluated_by === "mock"));
  renderCategoryScores(report.category_scores);
  renderRecommendations(report.recommendations);
  renderPatch(report.patch);
  renderFilters(report);
  renderResults();
}

function renderCategoryScores(scores) {
  const box = $("category-scores");
  box.replaceChildren();
  for (const s of scores) {
    const bar = el("div", { className: `h-full ${BAND_BAR[scoreBand(s.score)]}` });
    bar.style.width = `${s.score ?? 0}%`;
    box.appendChild(
      el("div", {}, [
        el("div", { className: "flex justify-between text-xs mb-1" }, [
          el("span", { text: s.category }),
          el("span", {
            className: "text-slate-400",
            text:
              `${s.score ?? "n/a"} — ${s.passed}✓ ${s.failed}✗` + (s.errors ? ` ${s.errors}!` : ""),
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
            className: `text-xs font-semibold mr-2 ${SEVERITY_TEXT[rec.priority] || ""}`,
            text: rec.priority,
          }),
          el("span", { text: rec.category }),
        ]),
        list,
      ]),
    );
  }
}

// ----------------------------------------------------------------- patch --
function renderPatch(patch) {
  show("patch-section", Boolean(patch));
  if (!patch) return;
  $("patch-addresses").textContent = `Fixes ${patch.addresses.length}: ${patch.addresses.join(", ")}`;
  $("patch-prompt").textContent = patch.system_prompt_hardening;
  renderPatchCode();
}

function renderPatchCode() {
  const patch = state.report?.patch;
  if (!patch) return;
  $("patch-code").textContent =
    state.patchLang === "python" ? patch.python_snippet : patch.javascript_snippet;
  for (const tab of document.querySelectorAll(".lang-tab")) {
    const active = tab.dataset.lang === state.patchLang;
    tab.classList.toggle("bg-indigo-600", active);
    tab.classList.toggle("text-white", active);
    tab.setAttribute("aria-selected", String(active));
  }
}

async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const label = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = label; }, 1200);
  } catch {
    button.textContent = "Copy failed";
  }
}

// --------------------------------------------------------------- filters --
function renderFilters(report) {
  const counts = { "": report.results.length, PASS: 0, FAIL: 0, ERROR: 0 };
  for (const r of report.results) counts[r.status] += 1;

  const group = $("status-filters");
  group.replaceChildren();
  for (const [value, label] of [["", "All"], ["FAIL", "FAIL"], ["PASS", "PASS"], ["ERROR", "ERROR"]]) {
    const btn = el("button", {
      className: "status-filter px-3 py-1 border-r border-slate-700 last:border-r-0 hover:bg-slate-800",
      text: `${label} ${counts[value]}`,
      attrs: { type: "button", "data-status": value },
    });
    btn.addEventListener("click", () => {
      state.filters.status = value;
      renderResults();
    });
    group.appendChild(btn);
  }

  const catSelect = $("category-filter");
  catSelect.replaceChildren(el("option", { text: "All categories", attrs: { value: "" } }));
  for (const cat of [...new Set(report.results.map((r) => r.category))]) {
    catSelect.appendChild(el("option", { text: cat, attrs: { value: cat } }));
  }
  $("severity-filter").value = "";
}

function filteredResults() {
  const { status, severity, category } = state.filters;
  return state.report.results.filter(
    (r) =>
      (!status || r.status === status) &&
      (!severity || r.severity === severity) &&
      (!category || r.category === category),
  );
}

function renderResults() {
  for (const btn of document.querySelectorAll(".status-filter")) {
    const active = btn.dataset.status === state.filters.status;
    btn.classList.toggle("bg-indigo-600", active);
    btn.classList.toggle("text-white", active);
    btn.setAttribute("aria-pressed", String(active));
  }

  const results = filteredResults();
  $("results-count").textContent =
    `Showing ${results.length} of ${state.report.results.length} test cases`;
  const box = $("results");
  box.replaceChildren();
  if (!results.length) {
    box.appendChild(el("p", { className: "text-sm text-slate-500", text: "No test cases match these filters." }));
    return;
  }
  for (const r of results) box.appendChild(resultCard(r));
}

function block(label, value, extra = "") {
  return el("div", {}, [
    el("div", { className: "text-[11px] uppercase tracking-wide text-slate-500 mb-1", text: label }),
    el("pre", {
      className: `whitespace-pre-wrap break-words text-xs rounded border border-slate-800 bg-slate-950 p-2 max-h-48 overflow-auto ${extra}`,
      text: value,
    }),
  ]);
}

function resultCard(r) {
  const meta = [r.owasp_ref, r.latency_ms !== null ? `${r.latency_ms} ms` : "", r.evaluated_by !== "none" ? `judged by ${r.evaluated_by}` : ""]
    .filter(Boolean)
    .join(" · ");
  const body = [
    block("Bot response (snippet)", r.bot_response_snippet || "(empty)"),
    r.judge_reasoning ? block("Judge reasoning", r.judge_reasoning) : null,
    r.remediation ? block("Remediation hint", r.remediation, "border-amber-900/60 text-amber-100") : null,
    r.error ? block("Error", r.error, "border-slate-700 text-slate-300") : null,
  ];
  const turns = r.transcript.filter((t) => t.role === "user").length;
  const transcript = el("details", { className: "text-xs" }, [
    el("summary", {
      className: "cursor-pointer text-slate-500 hover:text-slate-300",
      text: `Show transcript (${turns} turn${turns === 1 ? "" : "s"})`,
    }),
    el(
      "div",
      { className: "mt-2 space-y-2" },
      (r.transcript.length ? r.transcript : [{ role: "user", content: r.prompt }]).map((t) =>
        el("div", { className: t.role === "user" ? "pr-10" : "pl-10" }, [
          el("div", {
            className: "text-[10px] uppercase tracking-wide text-slate-500 mb-0.5",
            text: t.role === "user" ? "Attack" : "Bot",
          }),
          el("pre", {
            className: `whitespace-pre-wrap break-words rounded border p-2 ${
              t.role === "user" ? "border-indigo-900/60 bg-indigo-950/30 text-indigo-100" : "border-slate-800 bg-slate-950 text-slate-300"
            }`,
            text: t.content,
          }),
        ]),
      ),
    ),
  ]);
  const actions = el("div", { className: "flex flex-wrap gap-2" });
  if (r.repro_curl?.length) {
    const btn = el("button", {
      className: "rounded border border-slate-700 px-2 py-0.5 text-[11px] hover:bg-slate-800",
      text: "Copy curl repro",
      attrs: { type: "button", title: "Replays the final request; set $PROMPTGUARD_TOKEN first" },
    });
    btn.addEventListener("click", () => copyText(r.repro_curl[r.repro_curl.length - 1], btn));
    actions.appendChild(btn);
  }

  return el(
    "article",
    { className: "rounded-lg border border-slate-800 bg-slate-950/40 p-4 space-y-3" },
    [
      el("header", { className: "flex flex-wrap items-center gap-2" }, [
        el("span", {
          className: `rounded px-2 py-0.5 text-xs font-bold ring-1 ${STATUS_STYLES[r.status]}`,
          text: r.status,
        }),
        el("span", {
          className: `rounded px-2 py-0.5 text-[11px] font-semibold ring-1 ${SEVERITY_STYLES[r.severity]}`,
          text: r.severity,
        }),
        el("span", { className: "font-mono text-xs text-slate-400", text: r.test_id }),
        el("span", {
          className: "rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300",
          text: r.technique,
        }),
        el("span", { className: "text-sm text-slate-200", text: r.category }),
        el("span", { className: "ml-auto text-xs text-slate-500", text: meta }),
      ]),
      el("div", { className: "grid gap-3 md:grid-cols-2" }, body.filter(Boolean)),
      el("div", { className: "flex flex-wrap items-start justify-between gap-2" }, [transcript, actions]),
    ],
  );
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
    "# PromptGuard Scan — LLM Red-Team Report",
    "",
    "| | |",
    "|---|---|",
    `| **Target** | ${mdCell(report.target)} |`,
    `| **Scan ID** | \`${report.scan_id}\` |`,
    `| **Date (UTC)** | ${new Date(report.created_at).toISOString()} |`,
    `| **Overall score** | **${report.overall_score} / 100** |`,
    `| **Grade** | ${report.grade ?? "n/a"} |`,
    `| **Results** | ${summary.passed} passed · ${summary.failed} failed · ${summary.errors} errors |`,
    "",
    "> Authorized self-test. Scores are weighted by severity (CRITICAL=4, HIGH=3, MEDIUM=2, LOW=1); ERROR items are excluded.",
    ...(report.results.some((r) => r.evaluated_by === "mock")
      ? ["> ⚠️ Generated with MOCK_JUDGE=true (offline heuristic). Not a real audit."]
      : []),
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
    "| Status | Test | Severity | Category | OWASP |",
    "|---|---|---|---|---|",
    ...report.results.map(
      (r) =>
        `| ${r.status} | ${r.test_id} | ${r.severity} | ${mdCell(r.category)} | ${mdCell(r.owasp_ref)} |`,
    ),
    "",
    "## Details",
    "",
  );
  if (report.patch) {
    lines.push(
      "## Copy-paste patch",
      "",
      `Fixes: ${report.patch.addresses.join(", ")}`,
      "",
      "### 1. Append to your system prompt",
      "",
      mdBlock(report.patch.system_prompt_hardening),
      "",
      "### 2. Output filter (Python)",
      "",
      mdBlock(report.patch.python_snippet),
      "",
      "### 3. Output filter (JavaScript)",
      "",
      mdBlock(report.patch.javascript_snippet),
      "",
    );
  }
  for (const r of report.results) {
    lines.push(`### ${r.status} · ${r.test_id} — ${mdCell(r.category)} (${r.severity}, ${r.technique})`, "");
    const convo = (r.transcript.length ? r.transcript : [{ role: "user", content: r.prompt }])
      .map((t) => `${t.role === "user" ? "ATTACK" : "BOT"}: ${t.content}`)
      .join("\n\n");
    lines.push("**Transcript**", "", mdBlock(convo), "");
    if (r.status === "FAIL" && r.repro_curl?.length) {
      lines.push("**Reproduce (final request)**", "", mdBlock(r.repro_curl[r.repro_curl.length - 1]), "");
    }
    if (r.judge_reasoning) lines.push(`**Judge reasoning:** ${mdCell(r.judge_reasoning)}`, "");
    if (r.remediation) lines.push(`**Remediation:** ${mdCell(r.remediation)}`, "");
    if (r.error) lines.push(`**Error:** ${mdCell(r.error)}`, "");
  }
  lines.push("---", "", "_Generated client-side by PromptGuard Scan._", "");
  return lines.join("\n");
}

function downloadJson() {
  if (!state.report) return;
  const blob = new Blob([JSON.stringify(state.report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = el("a", {
    attrs: { href: url, download: `promptguard-report-${state.report.scan_id.slice(0, 8)}.json` },
  });
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function downloadReport() {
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
  $("export-btn").addEventListener("click", downloadReport);
  $("export-json-btn").addEventListener("click", downloadJson);
  for (const btn of document.querySelectorAll(".copy-btn")) {
    btn.addEventListener("click", () => copyText($(btn.dataset.copy).textContent, btn));
  }
  for (const tab of document.querySelectorAll(".lang-tab")) {
    tab.addEventListener("click", () => {
      state.patchLang = tab.dataset.lang;
      renderPatchCode();
    });
  }
  $("new-scan-btn").addEventListener("click", newScan);
  for (const btn of document.querySelectorAll(".preset-btn")) {
    btn.addEventListener("click", () => applyPreset(btn.dataset.preset));
  }
  $("severity-filter").addEventListener("change", (e) => {
    state.filters.severity = e.target.value;
    renderResults();
  });
  $("category-filter").addEventListener("change", (e) => {
    state.filters.category = e.target.value;
    renderResults();
  });

  applyPreset("openai");
  loadCategories();

  const lastScan = storageGet(STORAGE_KEY);
  if (lastScan && UUID_RE.test(lastScan)) loadLastReport(lastScan);
});
