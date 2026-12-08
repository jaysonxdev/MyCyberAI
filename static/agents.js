/**
 * MyCyberAI Unified Three-Agent Architecture & Continuous Learning Frontend Controller
 */

document.addEventListener("DOMContentLoaded", () => {
  // State
  let currentSystemState = null;

  // DOM Elements
  const activeModePill = document.getElementById("active-mode-pill");
  const statCurrentMode = document.getElementById("stat-current-mode");
  const statPermLevel = document.getElementById("stat-perm-level");
  const statQueueCount = document.getElementById("stat-queue-count");
  const statKillSwitch = document.getElementById("stat-kill-switch");

  const cardAssistant = document.getElementById("card-mode-assistant");
  const cardPentester = document.getElementById("card-mode-pentester");
  const cardResearcher = document.getElementById("card-mode-researcher");

  const btnSelectAssistant = document.getElementById("btn-select-assistant");
  const btnSelectPentester = document.getElementById("btn-select-pentester");
  const btnSelectResearcher = document.getElementById("btn-select-researcher");

  const btnKillSwitch = document.getElementById("btn-kill-switch");
  const btnRefreshResources = document.getElementById("btn-refresh-resources");
  const btnRefreshJobs = document.getElementById("btn-refresh-jobs");
  const btnRunLearningCycle = document.getElementById("btn-run-learning-cycle");
  const btnVerifyChain = document.getElementById("btn-verify-chain");
  const btnCopyReport = document.getElementById("btn-copy-report");

  // Gauges
  const gaugeVramText = document.getElementById("gauge-vram-text");
  const gaugeVramBar = document.getElementById("gauge-vram-bar");
  const gaugeRamText = document.getElementById("gauge-ram-text");
  const gaugeRamBar = document.getElementById("gauge-ram-bar");
  const gaugeSlotText = document.getElementById("gauge-slot-text");
  const gaugeSlotBar = document.getElementById("gauge-slot-bar");
  const admissionStatus = document.getElementById("admission-status");

  // Learning metrics
  const learnCyclesCount = document.getElementById("learn-cycles-count");
  const learnHeldOutAcc = document.getElementById("learn-held-out-acc");
  const learnFpRate = document.getElementById("learn-fp-rate");
  const learnContamStatus = document.getElementById("learn-contam-status");

  // Report & Audit
  const reportViewContainer = document.getElementById("report-view-container");
  const auditListContainer = document.getElementById("audit-list-container");
  const chainStatusText = document.getElementById("chain-status-text");

  // Modals
  const modalQueryAssistant = document.getElementById("modal-query-assistant");
  const modalNewAssessment = document.getElementById("modal-new-assessment");
  const modalNewResearch = document.getElementById("modal-new-research");
  const modalKillSwitch = document.getElementById("modal-kill-switch");

  function authorizationUnavailable() {
    if (currentSystemState?.visibility !== "LOCAL_STOP_STATUS") currentSystemState = null;
    const message = "Agent controls disabled: no verified action authority is configured.";
    [activeModePill, statCurrentMode, statPermLevel, admissionStatus].forEach(element => {
      if (element) element.textContent = message;
    });
    if (statKillSwitch && !currentSystemState) statKillSwitch.textContent = "UNAVAILABLE";
    [btnSelectAssistant, btnSelectPentester, btnSelectResearcher,
     document.getElementById("btn-submit-query"), document.getElementById("btn-new-assessment"),
     document.getElementById("btn-submit-assessment"), document.getElementById("btn-new-research"),
     document.getElementById("btn-submit-research"), document.getElementById("btn-confirm-kill-switch")].forEach(element => {
      if (element) { element.disabled = true; element.title = message; }
    });
    if (btnKillSwitch) {
      btnKillSwitch.disabled = false;
      btnKillSwitch.title = "Local emergency engagement only. Remote release remains disabled.";
    }
    if (reportViewContainer) reportViewContainer.textContent = message;
    if (auditListContainer) auditListContainer.textContent = "Audit unavailable: authorization required.";
    const jobs = document.getElementById("jobs-table-body");
    if (jobs) jobs.textContent = "Job state unavailable: authorization required.";
  }

  async function agentFetch(url, options) {
    const response = await fetch(url, options);
    if (response.status === 401 || response.status === 403) {
      authorizationUnavailable();
      throw new Error("Agent operation disabled: no verified action authority is configured.");
    }
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response;
  }

  // 1. Fetch System Overview
  async function fetchOverview() {
    try {
      const res = await agentFetch("/api/agents/overview");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      renderOverview(data);
    } catch (err) {
      renderLocalStopStatus({ state_available: false, kill_switch_active: true });
      console.warn("Could not fetch agents overview:", err);
    }
  }

  function renderLocalStopStatus(data) {
    authorizationUnavailable();
    const available = data.state_available === true;
    const engaged = !available || data.kill_switch_active !== false;
    currentSystemState = { visibility: "LOCAL_STOP_STATUS", state_available: available, kill_switch_active: engaged };
    if (statKillSwitch) {
      statKillSwitch.textContent = !available ? "UNAVAILABLE (FAIL CLOSED)" : (engaged ? "ENGAGED" : "NOT ENGAGED");
      statKillSwitch.style.color = engaged ? "#ef4444" : "#f59e0b";
    }
    if (activeModePill) activeModePill.textContent = "LOCAL STOP STATUS ONLY";
    if (btnKillSwitch) btnKillSwitch.textContent = engaged ? "STOP ENGAGED / UNAVAILABLE ? RELEASE DISABLED" : "ENGAGE EMERGENCY STOP";
    if (statQueueCount) statQueueCount.textContent = "Unavailable: authorization required";
    [gaugeVramText, gaugeRamText, gaugeSlotText].forEach(element => {
      if (element) element.textContent = "Unavailable: authorization required";
    });
  }

  function renderOverview(data) {
    if (data.visibility === "LOCAL_STOP_STATUS") renderLocalStopStatus(data);
    else renderLocalStopStatus({ state_available: false, kill_switch_active: true });
  }

  function updateModeCards(activeMode) {
    [cardAssistant, cardPentester, cardResearcher].forEach(c => c && c.classList.remove("active-mode"));

    if (activeMode === "ASSISTANT") {
      cardAssistant?.classList.add("active-mode");
      if (btnSelectAssistant) { btnSelectAssistant.textContent = "Active Mode"; btnSelectAssistant.classList.add("btn-action-active"); }
      if (btnSelectPentester) { btnSelectPentester.textContent = "Switch to Pentester"; btnSelectPentester.classList.remove("btn-action-active"); }
      if (btnSelectResearcher) { btnSelectResearcher.textContent = "Switch to Researcher"; btnSelectResearcher.classList.remove("btn-action-active"); }
    } else if (activeMode === "PENTESTER") {
      cardPentester?.classList.add("active-mode");
      if (btnSelectAssistant) { btnSelectAssistant.textContent = "Switch to Assistant"; btnSelectAssistant.classList.remove("btn-action-active"); }
      if (btnSelectPentester) { btnSelectPentester.textContent = "Active Mode"; btnSelectPentester.classList.add("btn-action-active"); }
      if (btnSelectResearcher) { btnSelectResearcher.textContent = "Switch to Researcher"; btnSelectResearcher.classList.remove("btn-action-active"); }
    } else if (activeMode === "RESEARCHER") {
      cardResearcher?.classList.add("active-mode");
      if (btnSelectAssistant) { btnSelectAssistant.textContent = "Switch to Assistant"; btnSelectAssistant.classList.remove("btn-action-active"); }
      if (btnSelectPentester) { btnSelectPentester.textContent = "Switch to Pentester"; btnSelectPentester.classList.remove("btn-action-active"); }
      if (btnSelectResearcher) { btnSelectResearcher.textContent = "Active Mode"; btnSelectResearcher.classList.add("btn-action-active"); }
    }
  }

  function renderAuditReceipts(receipts) {
    if (!receipts || receipts.length === 0) return;
    auditListContainer.innerHTML = "";
    receipts.slice(-6).reverse().forEach(r => {
      const item = document.createElement("div");
      item.className = "audit-item";
      const statusColor = r.status === "ALLOWED" ? "#10b981" : "#ef4444";
      item.innerHTML = `
        <div>
          <strong>${r.action}</strong> · <span style="color: ${statusColor};">${r.status}</span>
          <div style="font-size: 0.7rem; color: var(--text-muted);">${r.timestamp} · target: ${r.target || 'internal'}</div>
        </div>
        <span class="audit-hash">${(r.receipt_hash || '').substring(0, 16)}…</span>
      `;
      auditListContainer.appendChild(item);
    });
  }

  // 2. Mode Switching
  async function switchMode(targetMode) {
    try {
      const res = await agentFetch("/api/agents/mode", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: targetMode, operator: "web_studio" })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await fetchOverview();
    } catch (err) {
      alert(`Failed to switch mode: ${err.message}`);
    }
  }

  btnSelectAssistant?.addEventListener("click", () => switchMode("ASSISTANT"));
  btnSelectPentester?.addEventListener("click", () => switchMode("PENTESTER"));
  btnSelectResearcher?.addEventListener("click", () => switchMode("RESEARCHER"));

  // 3. Fetch Jobs Queue
  async function fetchJobs() {
    try {
      const res = await agentFetch("/api/agents/jobs");
      if (!res.ok) return;
      const jobs = await res.json();
      renderJobsTable(jobs);
    } catch (err) {
      console.warn("Could not fetch jobs:", err);
    }
  }

  function renderJobsTable(jobs) {
    const tbody = document.getElementById("jobs-table-body");
    if (!tbody) return;

    if (!jobs || jobs.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 20px;">
            No active or past agent jobs. Use the mode cards above to initiate a task.
          </td>
        </tr>`;
      return;
    }

    tbody.innerHTML = "";
    jobs.forEach(job => {
      const tr = document.createElement("tr");
      const statusClass = `status-${job.status}`;
      tr.innerHTML = `
        <td style="font-family: monospace;">${job.job_id.substring(0, 8)}…</td>
        <td><span class="mode-badge badge-${job.agent_mode.toLowerCase()}">${job.agent_mode}</span></td>
        <td><strong>${escapeHtml(job.title)}</strong><br><small style="color: var(--text-muted);">${escapeHtml(job.objective || '')}</small></td>
        <td><span class="status-badge ${statusClass}">${job.status}</span></td>
        <td>${job.progress_percent || 0}%</td>
        <td style="font-size: 0.75rem; color: var(--text-muted);">${(job.created_at || '').substring(11, 19)}</td>
        <td>
          <div style="display: flex; gap: 4px;">
            ${job.status === 'running' ? `<button class="btn-secondary btn-pause-job" data-id="${job.job_id}" style="padding: 2px 6px; font-size: 0.75rem;">⏸</button>` : ''}
            ${job.status === 'paused' ? `<button class="btn-secondary btn-resume-job" data-id="${job.job_id}" style="padding: 2px 6px; font-size: 0.75rem;">▶</button>` : ''}
            ${(job.status === 'running' || job.status === 'queued') ? `<button class="btn-secondary btn-cancel-job" data-id="${job.job_id}" style="padding: 2px 6px; font-size: 0.75rem; color: #ef4444;">✕</button>` : ''}
          </div>
        </td>
      `;
      tbody.appendChild(tr);
    });

    // Wire Job control buttons
    document.querySelectorAll(".btn-pause-job").forEach(b => {
      b.addEventListener("click", async () => {
        await agentFetch(`/api/agents/jobs/${b.dataset.id}/pause`, { method: "POST" });
        await fetchJobs();
        await fetchOverview();
      });
    });
    document.querySelectorAll(".btn-resume-job").forEach(b => {
      b.addEventListener("click", async () => {
        await agentFetch(`/api/agents/jobs/${b.dataset.id}/resume`, { method: "POST" });
        await fetchJobs();
        await fetchOverview();
      });
    });
    document.querySelectorAll(".btn-cancel-job").forEach(b => {
      b.addEventListener("click", async () => {
        await agentFetch(`/api/agents/jobs/${b.dataset.id}/cancel`, { method: "POST" });
        await fetchJobs();
        await fetchOverview();
      });
    });
  }

  // 4. Continuous Learning Engine
  async function fetchLearningMetrics() {
    if (learnHeldOutAcc) learnHeldOutAcc.textContent = "Not evaluated";
    if (learnFpRate) learnFpRate.textContent = "Not evaluated";
    if (learnCyclesCount) learnCyclesCount.textContent = "Unavailable";
    if (learnContamStatus) learnContamStatus.textContent = "Not checked";
    try {
      const res = await fetch("/api/learning-engine/status");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (learnCyclesCount && Number.isInteger(data.simulated_cycles_completed) && data.simulated_cycles_completed >= 0) {
        learnCyclesCount.textContent = data.simulated_cycles_completed;
      }
      if (learnContamStatus) {
        learnContamStatus.textContent = data.contamination_detected === true ? "Duplicate detected" :
          (data.contamination_detected === false ? "No duplicate detected in fixture data" : "Not checked");
      }
    } catch (err) {
      console.warn("Could not fetch fixture evaluation status:", err);
    }
  }

  btnRunLearningCycle?.addEventListener("click", async () => {
    btnRunLearningCycle.disabled = true;
    btnRunLearningCycle.textContent = "Running Study & Eval Cycle…";
    try {
      const res = await fetch("/api/learning-engine/cycle", { method: "POST" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await fetchLearningMetrics();
      alert("Fixture rubric evaluation recorded. No model was evaluated, trained or changed.");
    } catch (err) {
      alert(`Learning cycle failed: ${err.message}`);
    } finally {
      btnRunLearningCycle.disabled = false;
      btnRunLearningCycle.textContent = "Run Fixture Evaluation";
    }
  });

  // 5. Audit Chain Verification
  btnVerifyChain?.addEventListener("click", async () => {
    try {
      const res = await agentFetch("/api/agents/audit/verify");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (chainStatusText) {
        if (data.chain_valid) {
          chainStatusText.textContent = `Audit Chain Cryptographically Verified (${data.total_receipts} receipts, 0 errors)`;
          chainStatusText.style.color = "#10b981";
        } else {
          chainStatusText.textContent = `ALERT: Chain Tamper Detected at index ${data.tampered_index}!`;
          chainStatusText.style.color = "#ef4444";
        }
      }
    } catch (err) {
      alert(`Verification failed: ${err.message}`);
    }
  });

  // 6. Latest Report
  async function fetchLatestReport() {
    try {
      const res = await agentFetch("/api/agents/report/latest");
      if (!res.ok) return;
      const data = await res.json();
      if (data && data.report && reportViewContainer) {
        reportViewContainer.textContent = data.report;
      }
    } catch (err) {
      console.warn("Could not fetch latest report:", err);
    }
  }

  btnCopyReport?.addEventListener("click", () => {
    if (reportViewContainer) {
      navigator.clipboard.writeText(reportViewContainer.textContent);
      alert("Report copied to clipboard!");
    }
  });

  // 7. Modals and Action Submissions
  function openModal(modal) {
    if (modal) modal.classList.add("active");
  }

  function closeModal(modal) {
    if (modal) modal.classList.remove("active");
  }

  document.querySelectorAll(".btn-close-modal").forEach(b => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".modal-overlay").forEach(m => m.classList.remove("active"));
    });
  });

  // Query Assistant Modal
  document.getElementById("btn-query-assistant")?.addEventListener("click", () => openModal(modalQueryAssistant));
  document.getElementById("btn-submit-query")?.addEventListener("click", async () => {
    const topic = document.getElementById("query-topic").value.trim();
    const level = document.getElementById("query-level").value;
    const simp = parseInt(document.getElementById("query-simplification").value, 10);
    closeModal(modalQueryAssistant);

    try {
      const res = await agentFetch("/api/agents/assistant/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: topic, level: level, simplification_level: simp })
      });
      const data = await res.json();
      if (reportViewContainer) {
        reportViewContainer.textContent = `# Mode A Assistant Response: ${topic}\n\n${data.content}\n\n` +
          `Follow-ups:\n` + (data.follow_ups || []).map(f => `• ${f}`).join("\n");
      }
    } catch (err) {
      alert(`Assistant query failed: ${err.message}`);
    }
  });

  // Assessment Modal
  document.getElementById("btn-new-assessment")?.addEventListener("click", () => openModal(modalNewAssessment));
  document.getElementById("btn-submit-assessment")?.addEventListener("click", async () => {
    const target = document.getElementById("assessment-target").value.trim();
    const objective = document.getElementById("assessment-objective").value.trim();
    closeModal(modalNewAssessment);

    try {
      const res = await agentFetch("/api/agents/jobs/start-assessment", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: target,
          objective: objective,
          operator: "web_studio"
        })
      });
      const data = await res.json();
      await fetchJobs();
      await fetchOverview();
      await fetchLatestReport();
      alert(`Assessment launched and completed! Report updated.`);
    } catch (err) {
      alert(`Assessment failed: ${err.message}`);
    }
  });

  // Research Modal
  document.getElementById("btn-new-research")?.addEventListener("click", () => openModal(modalNewResearch));
  document.getElementById("btn-submit-research")?.addEventListener("click", async () => {
    const objective = document.getElementById("research-objective").value.trim();
    const title = document.getElementById("research-title").value.trim();
    closeModal(modalNewResearch);

    try {
      const res = await agentFetch("/api/agents/jobs/start-research", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: title,
          objective: objective,
          operator: "web_studio"
        })
      });
      const data = await res.json();
      await fetchJobs();
      await fetchOverview();
      await fetchLatestReport();
      alert(`Research cycle launched and simulated! Journal updated.`);
    } catch (err) {
      alert(`Research launch failed: ${err.message}`);
    }
  });

  // Kill Switch
  btnKillSwitch?.addEventListener("click", () => {
    if (currentSystemState?.kill_switch_active) {
      alert('Emergency stop remains engaged. Remote reset is disabled: no authenticated release authority is configured. Separately authenticated local administrative recovery is required.');
    } else {
      openModal(modalKillSwitch);
    }
  });

  document.getElementById("btn-confirm-kill-switch")?.addEventListener("click", async () => {
    const reason = document.getElementById("kill-switch-reason").value.trim();
    closeModal(modalKillSwitch);
    try {
      await agentFetch("/api/agents/kill-switch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: reason })
      });
      await fetchOverview();
      await fetchJobs();
      alert("Emergency stop engaged. Remote release remains disabled. Audit or job-state persistence may be unavailable; check local status.");
    } catch (err) {
      alert(`Failed to trigger kill switch: ${err.message}`);
    }
  });

  btnRefreshResources?.addEventListener("click", () => fetchOverview());
  btnRefreshJobs?.addEventListener("click", () => fetchJobs());

  // Helper
  function escapeHtml(str) {
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  // Initial Load
  fetchOverview();
  fetchJobs();
  fetchLearningMetrics();
  fetchLatestReport();
});
