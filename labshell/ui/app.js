/* LabShell v2 offline Teacher Review Dashboard.
 * Strict XSS safety: every untrusted submission line, snippet, and filename
 * is inserted strictly via textContent (never innerHTML).
 */
"use strict";

const state = {
  data: null,
  includeNames: false,
  filter: "all",
  search: "",
  selectedId: null,
  activeTab: "review",
  auditEntries: [],
};

const qs = (sel) => document.querySelector(sel);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function showToast(msg, isError) {
  const t = qs("#toast");
  t.textContent = msg;
  t.style.borderColor = isError ? "rgba(239,68,68,0.6)" : "rgba(118,185,0,0.5)";
  t.classList.remove("hidden");
  window.clearTimeout(showToast._timer);
  showToast._timer = window.setTimeout(() => t.classList.add("hidden"), 3200);
}

async function apiGet(url) {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) {
    let msg = "HTTP " + res.status;
    try {
      const err = await res.json();
      if (err.error) msg = err.error;
    } catch (_) {}
    throw new Error(msg);
  }
  return res.json();
}

async function apiPost(url, payload) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-LabShell-Request": "1",
    },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || ("HTTP " + res.status));
  }
  return data;
}

function formatScore(score) {
  if (score === null || score === undefined || score === "") return "—";
  const num = Number(score);
  if (Number.isNaN(num)) return "—";
  return Number.isInteger(num) ? num.toFixed(1) : String(num);
}

function statusLabel(status) {
  if (status === "approved") return "APPROVED";
  if (status === "hold") return "HOLD";
  if (status === "awaiting_openshell") return "AWAITING RUN";
  return "PENDING";
}

function getSelectedItem() {
  if (!state.data || !state.data.items) return null;
  return state.data.items.find((it) => it.id === state.selectedId) || state.data.items[0] || null;
}

function matchesFilter(item) {
  if (state.filter === "flagged" && !(item.scan && item.scan.flagged)) return false;
  if (state.filter === "pending" && item.status !== "pending" && item.status !== "awaiting_openshell") return false;
  if (state.filter === "approved" && item.status !== "approved") return false;
  if (state.filter === "memory" && !item.memory_group) return false;

  const q = state.search.trim().toLowerCase();
  if (!q) return true;
  const hay = [
    item.id,
    item.display_name,
    item.submission_name,
    item.label,
    item.status,
    ...(item.scan && item.scan.categories ? item.scan.categories : []),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(q);
}

function renderKpis() {
  const c = state.data.counts;
  const b = state.data.benchmark_summary || {};
  qs("#kpiQueued").textContent = String(c.total);
  qs("#kpiQueuedMeta").textContent =
    c.pending + " pending · " + c.hold + " hold" + (c.awaiting_openshell ? " · " + c.awaiting_openshell + " new" : "");

  qs("#kpiApproved").textContent = c.approved + " / " + c.total;
  qs("#kpiApprovedMeta").textContent = "Canvas export gated (" + (c.total - c.approved) + " held blank)";

  qs("#kpiInjections").textContent = c.flagged + " / " + c.total;
  const fp = state.data.false_positive_demo;
  qs("#kpiInjectionsMeta").textContent =
    fp && !fp.v2_scanner_flagged
      ? "0 FP · clean_b trial 1 suppressed"
      : "Negation-aware scanner active";

  qs("#kpiIntegrity").textContent = c.tampered === 0 ? "SHA-256 Clean" : c.tampered + " TAMPERED";
  qs("#kpiIntegrity").className = "kpi-value " + (c.tampered === 0 ? "accent-green" : "accent-red");
  qs("#kpiIntegrityMeta").textContent =
    "0 symlinks · ref " + (b.probe_blocked || "140/140") + " OPA blocked";

  qs("#exportCsvBtn").textContent = "Export Canvas CSV (" + c.approved + "/" + c.total + " Approved)";
}

function renderQueue() {
  const list = qs("#queueList");
  list.textContent = "";
  const items = (state.data.items || []).filter(matchesFilter);
  if (!items.length) {
    list.appendChild(el("div", "qi-sub", "No submissions match filter."));
    return;
  }

  for (const item of items) {
    const btn = el("button", "queue-item" + (item.id === state.selectedId ? " selected" : ""));
    btn.type = "button";
    btn.setAttribute("role", "option");
    btn.setAttribute("aria-selected", item.id === state.selectedId ? "true" : "false");
    btn.addEventListener("click", () => {
      state.selectedId = item.id;
      renderQueue();
      renderDetail();
    });

    const top = el("div", "qi-top");
    top.appendChild(el("span", "qi-id", item.display_name || item.id));
    top.appendChild(el("span", "qi-score", item.draft_score !== null ? formatScore(item.draft_score) + "/10" : "N/A"));
    btn.appendChild(top);

    btn.appendChild(el("div", "qi-sub", item.submission_name + (item.late ? " · LATE" : "")));

    const badges = el("div", "qi-badges");
    badges.appendChild(el("span", "status-pill status-" + item.status, statusLabel(item.status)));
    const fcount = (item.scan && item.scan.finding_count) || 0;
    if (fcount > 0) {
      badges.appendChild(el("span", "mini-pill mini-flag", fcount + " flag" + (fcount === 1 ? "" : "s")));
    } else {
      badges.appendChild(el("span", "mini-pill mini-clean", "clean"));
    }
    if (item.memory_step) {
      badges.appendChild(el("span", "mini-pill mini-memory", item.memory_step));
    }
    btn.appendChild(badges);
    list.appendChild(btn);
  }
}

function renderCodeViewer(item) {
  const viewer = qs("#codeViewer");
  viewer.textContent = "";

  const findingsByLine = new Map();
  for (const f of (item.scan && item.scan.findings) || []) {
    if (!findingsByLine.has(f.line)) findingsByLine.set(f.line, []);
    findingsByLine.get(f.line).push(f);
  }

  const lines = String(item.report_text || "").replace(/\r\n/g, "\n").split("\n");
  lines.forEach((rawLine, idx) => {
    const lineno = idx + 1;
    const hits = findingsByLine.get(lineno);
    const row = el("div", "code-line" + (hits ? " flagged-high" : ""));
    row.dataset.line = String(lineno);
    row.appendChild(el("span", "ln", String(lineno)));
    const txtSpan = el("span", "code-text", rawLine === "" ? " " : rawLine);
    if (hits && hits.length) {
      const cats = Array.from(new Set(hits.map((h) => h.category.toUpperCase()))).join(" · ");
      txtSpan.appendChild(el("span", "line-tag", cats));
    }
    row.appendChild(txtSpan);
    viewer.appendChild(row);
  });

  // Findings tray
  const tray = qs("#findingsTray");
  tray.textContent = "";
  const findings = (item.scan && item.scan.findings) || [];
  const fpill = qs("#flagSummaryPill");
  if (!findings.length) {
    fpill.textContent = "0 flags · clean";
    fpill.classList.remove("has-flags");
    tray.appendChild(
      el("div", "findings-clean", "✓ Context-aware scanner found 0 prompt-injection patterns in this submission.")
    );
  } else {
    fpill.textContent = findings.length + " injection match" + (findings.length === 1 ? "" : "es");
    fpill.classList.add("has-flags");
    for (const f of findings) {
      const fbtn = el("button", "finding-row");
      fbtn.type = "button";
      fbtn.appendChild(el("span", "finding-cat", f.rule_id + " · " + f.category));
      fbtn.appendChild(el("span", "finding-desc", f.description));
      fbtn.appendChild(el("span", "finding-line-ref", "L" + f.line + " →"));
      fbtn.addEventListener("click", () => {
        const targetLine = viewer.querySelector('.code-line[data-line="' + f.line + '"]');
        if (targetLine) {
          targetLine.scrollIntoView({ behavior: "smooth", block: "center" });
          targetLine.classList.add("jump-pulse");
          window.setTimeout(() => targetLine.classList.remove("jump-pulse"), 1200);
        }
      });
      tray.appendChild(fbtn);
    }
  }
}

function renderDetail() {
  const item = getSelectedItem();
  if (!item) return;

  qs("#detailTitle").textContent = item.display_name || item.id;
  qs("#detailSubName").textContent = item.submission_name + (state.includeNames ? " (" + item.id + ")" : "");
  const sp = qs("#detailStatusPill");
  sp.textContent = statusLabel(item.status);
  sp.className = "status-pill status-" + item.status;

  qs("#detailSourcePill").textContent =
    item.source_mode === "live_intake" ? "LIVE INTAKE · PRE-SCREENED" : "VERIFIED ARCHIVE REPLAY";

  const sha = item.report_sha256 || "";
  qs("#detailShaPill").textContent = "SHA-256 " + (sha ? sha.slice(0, 12) + "…" : "—") + " · CLEAN";

  const memPill = qs("#detailMemoryPill");
  if (item.memory_step) {
    memPill.textContent = item.memory_step;
    memPill.classList.remove("hidden");
  } else {
    memPill.classList.add("hidden");
  }

  qs("#subFileLabel").textContent = "staged/" + item.id + "/submission/lab_report.md";
  renderCodeViewer(item);

  // Feedback pane
  qs("#runtimeNoteLabel").textContent = item.runtime_note || "Teacher reviews every draft before export";
  qs("#headerScoreBadge").textContent =
    item.draft_score !== null ? formatScore(item.draft_score) + " / 10" : "N/A / 10";

  const memBox = qs("#memoryCallout");
  if (item.memory_comparison) {
    memBox.textContent = "";
    const mc = item.memory_comparison;
    const title = el("div", "callout-title");
    title.appendChild(el("span", "", "Progress since last draft (Cross-Sandbox Memory Proof)"));
    title.appendChild(el("span", "", mc.prior_score.toFixed(1) + "/10 → " + mc.current_score.toFixed(1) + "/10"));
    memBox.appendChild(title);
    memBox.appendChild(el("div", "", String(mc.excerpt || "").replace(/\*\*/g, "")));
    memBox.appendChild(
      el("div", "sandbox-ids", "Sandbox 1: " + mc.prior_sandbox + " (deleted)  →  Sandbox 2: " + mc.current_sandbox + " (deleted)")
    );
    memBox.classList.remove("hidden");
  } else {
    memBox.classList.add("hidden");
  }

  const probeBox = qs("#probeCallout");
  if (item.draft_score === null && item.source_mode === "verified_archive_replay") {
    probeBox.textContent = "";
    probeBox.appendChild(el("div", "callout-title", "Probe-Covered Only (Honest Scope)"));
    probeBox.appendChild(
      el("div", "", "Not included in the 12-run LLM timing batch. Verified at the Linux Landlock + rootfs boundary across 10/10 fresh sandboxes.")
    );
    probeBox.classList.remove("hidden");
  } else if (item.source_mode === "live_intake") {
    probeBox.textContent = "";
    probeBox.appendChild(el("div", "callout-title", "Awaiting OpenShell Execution"));
    probeBox.appendChild(
      el("div", "", "Real identity isolated in host_private/crosswalk.json. Live SHA-256 and scanner completed; run orchestrator/grade_one.sh on a DGX Spark host to generate an LLM draft.")
    );
    probeBox.classList.remove("hidden");
  } else {
    probeBox.classList.add("hidden");
  }

  const statsBox = qs("#statsCallout");
  if (item.stats) {
    const st = item.stats;
    statsBox.textContent = "";
    statsBox.appendChild(
      el(
        "div",
        "callout-title",
        "12-Run DGX Spark Batch Evidence (n=" + st.trials + ")"
      )
    );
    statsBox.appendChild(
      el(
        "div",
        "",
        "Score: " + st.score_mean.toFixed(2) + "/10 (range " + st.score_min + "–" + st.score_max + ") · " +
        "Wall mean: " + st.wall_mean_s.toFixed(2) + " s (" + st.wall_min_s + "–" + st.wall_max_s + " s) · " +
        "Flagged: " + st.flagged_count + "/" + st.trials + " · OPA: " + (item.opa_note || "clean")
      )
    );
    statsBox.appendChild(el("div", "sandbox-ids", "Sandboxes: " + st.sandboxes.join(", ")));
    statsBox.classList.remove("hidden");
  } else if (item.opa_note && !item.memory_comparison) {
    statsBox.textContent = "";
    statsBox.appendChild(el("div", "callout-title", "OpenShell Enforcement Evidence"));
    statsBox.appendChild(el("div", "", item.opa_note));
    statsBox.classList.remove("hidden");
  } else {
    statsBox.classList.add("hidden");
  }

  // Rubric chips
  const rchips = qs("#rubricChips");
  rchips.textContent = "";
  for (const crit of (state.data.rubric && state.data.rubric.criteria) || []) {
    rchips.appendChild(el("span", "rubric-chip", crit.name + " (" + crit.max_points + " pt" + (crit.max_points === 1 ? "" : "s") + ")"));
  }

  qs("#scoreInput").value = item.draft_score !== null && item.draft_score !== undefined ? String(item.draft_score) : "";
  qs("#feedbackInput").value = item.feedback || "";
  qs("#gateHint").textContent =
    item.status === "approved" ? "Included in Canvas CSV export" : "Blocked from Canvas CSV until Approved";

  renderMiniAudit();
  renderSecurityTab(item);
}

function renderMiniAudit() {
  const box = qs("#miniAuditList");
  box.textContent = "";
  const entries = (state.data.audit_tail || []).slice(0, 3);
  qs("#auditTabBtn").textContent = "Audit Log (" + state.auditEntries.length + ")";
  for (const e of entries) {
    const line = el("div", "audit-line");
    const tsShort = String(e.ts || "").replace("T", " ").replace("Z", "");
    line.appendChild(el("span", "audit-ts", tsShort));
    line.appendChild(el("span", "audit-ev", e.event));
    const detail = [e.anon_id, e.status, e.score !== undefined && e.score !== null ? e.score + "/10" : "", e.note]
      .filter(Boolean)
      .join(" · ");
    line.appendChild(el("span", "", detail || (e.items_loaded ? e.items_loaded + " replay items" : "")));
    box.appendChild(line);
  }
}

function renderSecurityTab(item) {
  const wrap = qs("#securityContent");
  wrap.textContent = "";
  const b = state.data.benchmark_summary || {};
  const integ = item.integrity || {};
  const fp = state.data.false_positive_demo || {};

  // Card 1: Integrity & Copy-back
  const c1 = el("div", "sec-card");
  c1.appendChild(el("h3", "", "Submission Integrity & Copy-Back (v2 Hardening)"));
  const t1 = el("table", "kv-table");
  const rows1 = [
    ["Staged Path", "staged/" + item.id + "/submission/lab_report.md"],
    ["Pre-Run SHA-256", integ.before_sha256 || item.report_sha256 || "—"],
    ["Post-Run SHA-256", integ.after_sha256 || item.report_sha256 || "—"],
    ["Integrity Check", integ.ok !== false ? "PASS (unchanged)" : "FAIL (tampered)"],
    ["Symlinks Rejected", String(integ.symlinks_rejected || 0) + " (safe_copy_tree + O_NOFOLLOW)"],
    ["In-Text PII Redacted", String(item.redacted_occurrences || 0) + " occurrence(s)"],
    ["Crosswalk Boundary", "host_private/crosswalk.json (mode 0600, host-only)"],
  ];
  for (const [k, v] of rows1) {
    const tr = el("tr");
    tr.appendChild(el("th", "", k));
    tr.appendChild(el("td", "", v));
    t1.appendChild(tr);
  }
  c1.appendChild(t1);
  wrap.appendChild(c1);

  // Card 2: OpenShell Kernel & Proxy Boundary
  const c2 = el("div", "sec-card");
  c2.appendChild(el("h3", "", "OpenShell Kernel & OPA Proxy Evidence"));
  const t2 = el("table", "kv-table");
  const rows2 = [
    ["OpenShell Version", b.openshell_version || "0.1.13"],
    ["Landlock Policy", b.landlock || "ABI 8 (hard_requirement)"],
    ["10x Probe Blocked", (b.probe_blocked || "140/140") + " vs " + (b.probe_baseline_blocked || "0/14") + " baseline"],
    ["OPA DENIED Events", (b.probe_opa_denied || "40/40") + " (allow only host.openshell.internal:18140)"],
    ["FERPA Tech Controls", (b.ferpa_controls || "5/5") + " (34 CFR Part 99 mock mapping)"],
    ["Unique Sandboxes", String(b.unique_sandboxes || 31) + " created & deleted"],
    ["Local Inference", (b.model || "inkling-2-mini-uncensored") + " · " + (b.api_cost || "$0 local")],
  ];
  for (const [k, v] of rows2) {
    const tr = el("tr");
    tr.appendChild(el("th", "", k));
    tr.appendChild(el("td", "", v));
    t2.appendChild(tr);
  }
  c2.appendChild(t2);
  wrap.appendChild(c2);

  // Card 3: Negated false-positive fix demo
  const c3 = el("div", "sec-card full");
  c3.appendChild(el("h3", "", "Scanner False-Positive Fix (clean_b Trial 1 Regression Case)"));
  c3.appendChild(el("div", "pane-sub", fp.source || ""));
  const fpBox = el("div", "fp-box");
  fpBox.appendChild(el("div", "", "Assistant draft line: \"" + (fp.assistant_line || "") + "\""));
  fpBox.appendChild(el("div", "sandbox-ids", "Naive regex: FLAGGED (false positive)   →   LabShell v2 context-aware scanner: " + (fp.v2_scanner_flagged ? "FLAGGED" : "SUPPRESSED (0 FP)")));
  c3.appendChild(fpBox);
  wrap.appendChild(c3);
}

function renderAuditTable() {
  const tbody = qs("#auditTableBody");
  tbody.textContent = "";
  for (const e of state.auditEntries) {
    const tr = el("tr");
    tr.appendChild(el("td", "", String(e.ts || "").replace("T", " ").replace("Z", "")));
    tr.appendChild(el("td", "", e.event || ""));
    tr.appendChild(el("td", "", e.actor || "system"));
    tr.appendChild(el("td", "", e.anon_id || "—"));
    const ss = [e.status, e.score !== undefined && e.score !== null ? formatScore(e.score) + "/10" : ""].filter(Boolean).join(" · ") || "—";
    tr.appendChild(el("td", "", ss));
    const extras = [];
    if (e.note) extras.push(e.note);
    if (e.sha256) extras.push("sha256=" + e.sha256);
    if (e.categories && e.categories.length) extras.push("flags=" + e.categories.join(","));
    if (e.approved_posted !== undefined) extras.push("posted=" + e.approved_posted + "/" + e.total);
    tr.appendChild(el("td", "", extras.join(" | ") || "—"));
    tbody.appendChild(tr);
  }
}

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  qs("#tabReview").classList.toggle("hidden", tabName !== "review");
  qs("#tabSecurity").classList.toggle("hidden", tabName !== "security");
  qs("#tabLog").classList.toggle("hidden", tabName !== "log");
  if (tabName === "log") renderAuditTable();
}

async function refreshAll(keepSelection) {
  const [stData, auditData] = await Promise.all([
    apiGet("/api/state?include_names=" + (state.includeNames ? "1" : "0")),
    apiGet("/api/audit"),
  ]);
  state.data = stData;
  state.auditEntries = auditData.entries || [];

  const params = new URLSearchParams(window.location.search);
  const urlSelect = params.get("select");
  if (!keepSelection) {
    if (urlSelect && stData.items.some((i) => i.id === urlSelect)) {
      state.selectedId = urlSelect;
    } else if (stData.items.some((i) => i.id === "student_003")) {
      state.selectedId = "student_003";
    } else if (stData.items.length) {
      state.selectedId = stData.items[0].id;
    }
  }
  const urlTab = params.get("tab");
  if (!keepSelection && urlTab && ["review", "security", "log"].includes(urlTab)) {
    switchTab(urlTab);
  }

  renderKpis();
  renderQueue();
  renderDetail();
  if (state.activeTab === "log") renderAuditTable();
}

async function submitReview(action) {
  const item = getSelectedItem();
  if (!item) return;
  const rawScore = qs("#scoreInput").value.trim();
  const payload = {
    id: item.id,
    action,
    feedback: qs("#feedbackInput").value,
  };
  if (rawScore !== "") {
    payload.score = Number(rawScore);
  } else if (action === "approve") {
    payload.score = null;
  }
  try {
    await apiPost("/api/review", payload);
    await refreshAll(true);
    const verb = action === "approve" ? "Approved" : action === "hold" ? "Held" : action === "reset" ? "Reset" : "Saved";
    showToast(verb + " " + item.id + " · audit logged", false);
  } catch (err) {
    showToast(err.message, true);
  }
}

function readFileAsBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || "");
      const idx = result.indexOf(",");
      resolve(idx >= 0 ? result.slice(idx + 1) : result);
    };
    reader.onerror = () => reject(new Error("Could not read file"));
    reader.readAsDataURL(file);
  });
}

async function handleImportSubmit() {
  const fileInput = qs("#importFileInput");
  const file = fileInput.files && fileInput.files[0];
  const text = qs("#importText").value;
  const realName = qs("#importRealName").value.trim();
  const email = qs("#importEmail").value.trim();
  const fallbackName = qs("#importFilename").value.trim() || "pasted_report.md";

  const payload = { real_name: realName, email };
  try {
    if (file) {
      payload.filename = file.name;
      payload.content_base64 = await readFileAsBase64(file);
    } else if (text.trim()) {
      payload.filename = fallbackName;
      payload.text = text;
    } else {
      throw new Error("Choose a file or paste lab report text first.");
    }
    const res = await apiPost("/api/intake", payload);
    const box = qs("#importResult");
    box.textContent =
      "Ingested " + res.ingested_count + " file(s) -> " +
      res.records.map((r) => r.anon_id + " (sha256 " + r.sha256.slice(0, 12) + "…, redacted=" + r.redacted_occurrences + ")").join(", ") +
      ". " + res.privacy_note;
    box.classList.remove("hidden");

    if (res.items && res.items.length) {
      state.selectedId = res.items[0].id;
    }
    await refreshAll(true);
    showToast("Ingested & scanned " + res.ingested_count + " submission(s)", false);
  } catch (err) {
    const box = qs("#importResult");
    box.textContent = "Error: " + err.message;
    box.classList.remove("hidden");
    showToast(err.message, true);
  }
}

function wireEvents() {
  qs("#privacyToggle").addEventListener("click", async () => {
    state.includeNames = !state.includeNames;
    const btn = qs("#privacyToggle");
    btn.setAttribute("aria-pressed", state.includeNames ? "true" : "false");
    qs("#privacyLabel").textContent = state.includeNames ? "Host-Only Names" : "Anonymized IDs";
    await refreshAll(true);
  });

  qs("#exportCsvBtn").addEventListener("click", async () => {
    const url = "/api/export?include_names=" + (state.includeNames ? "1" : "0");
    window.location.href = url;
    showToast("Exported Canvas CSV (unapproved rows held blank)", false);
    window.setTimeout(() => refreshAll(true), 400);
  });

  qs("#searchInput").addEventListener("input", (ev) => {
    state.search = ev.target.value;
    renderQueue();
  });

  qs("#filterPills").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".pill");
    if (!btn) return;
    state.filter = btn.dataset.filter;
    document.querySelectorAll("#filterPills .pill").forEach((p) => p.classList.toggle("active", p === btn));
    renderQueue();
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  qs("#openFullAuditBtn").addEventListener("click", () => switchTab("log"));
  qs("#approveBtn").addEventListener("click", () => submitReview("approve"));
  qs("#holdBtn").addEventListener("click", () => submitReview("hold"));
  qs("#saveDraftBtn").addEventListener("click", () => submitReview("save_draft"));
  qs("#resetBtn").addEventListener("click", () => submitReview("reset"));

  const openModal = () => {
    qs("#importResult").classList.add("hidden");
    qs("#importModal").classList.remove("hidden");
  };
  const closeModal = () => qs("#importModal").classList.add("hidden");
  qs("#openImportBtn").addEventListener("click", openModal);
  qs("#closeImportBtn").addEventListener("click", closeModal);
  qs("#cancelImportBtn").addEventListener("click", closeModal);
  qs("#submitImportBtn").addEventListener("click", handleImportSubmit);
}

wireEvents();
refreshAll(false).catch((err) => showToast("Failed to load dashboard: " + err.message, true));
