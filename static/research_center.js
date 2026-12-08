/**
 * MyCyberAI - Cybersecurity Research Center
 * Client Controller
 */

document.addEventListener("DOMContentLoaded", () => {
  const state = {
    currentTab: "tab-jobs",
    jobs: [],
    selectedJobId: null,
    evidence: [],
    auditLogs: [],
    filterStatus: ""
  };

  let reportRequestVersion = 0;

  // Tab Switching
  const tabButtons = document.querySelectorAll(".tab-btn");
  const tabPanels = document.querySelectorAll(".tab-panel");

  tabButtons.forEach(btn => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      tabButtons.forEach(b => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });
      tabPanels.forEach(p => p.classList.toggle("active", p.id === target));
      state.currentTab = target;

      if (target === "tab-jobs") loadJobs();
      else if (target === "tab-reports") loadReports();
      else if (target === "tab-evidence") loadEvidence();
      else if (target === "tab-audit") loadAudit();
    });
  });

  /* =========================================================================
     TAB 1: JOBS CONTROLLER
     ========================================================================= */

  const formSubmitResearch = document.getElementById("form-submit-research");
  const inputQuestion = document.getElementById("input-research-question");
  const selectMaxSources = document.getElementById("select-max-sources");
  const jobsListContainer = document.getElementById("jobs-list");

  formSubmitResearch.addEventListener("submit", async e => {
    e.preventDefault();
    const q = inputQuestion.value.trim();
    if (!q) return;

    inputQuestion.disabled = true;
    document.getElementById("btn-submit-job").textContent = "Planning & Analyzing...";

    try {
      const res = await fetch("/api/research/jobs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          research_question: q,
          max_sources: parseInt(selectMaxSources.value, 10),
          run_immediately: true
        })
      });
      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.detail || `HTTP ${res.status}`);
      }
      inputQuestion.value = "";
      await loadJobs();
    } catch (err) {
      alert(`Research Submission Error: ${err.message}`);
    } finally {
      inputQuestion.disabled = false;
      document.getElementById("btn-submit-job").textContent = "Start Autonomous Research";
    }
  });

  // Filter Buttons
  document.querySelectorAll(".filter-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      state.filterStatus = btn.getAttribute("data-status");
      renderJobsList();
    });
  });

  async function loadJobs() {
    try {
      const res = await fetch("/api/research/jobs");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.jobs = await res.json();
      renderJobsList();
    } catch (err) {
      jobsListContainer.innerHTML = `<div class="error-msg">Failed to load jobs: ${escapeHtml(err.message)}</div>`;
    }
  }

  function renderJobsList() {
    jobsListContainer.innerHTML = "";
    const filtered = state.filterStatus
      ? state.jobs.filter(j => j.status === state.filterStatus)
      : state.jobs;

    if (filtered.length === 0) {
      jobsListContainer.innerHTML = "<div class='empty-state'>No research jobs found matching filter.</div>";
      return;
    }

    filtered.forEach(job => {
      const card = document.createElement("div");
      card.className = "job-card";
      card.innerHTML = `
        <div class="job-info">
          <h4>${escapeHtml(job.research_question)}</h4>
          <div class="job-meta-row">
            <span class="status-badge ${escapeHtml(job.status)}">${escapeHtml(job.status)}</span>
            <span>ID: <code>${escapeHtml(job.job_id)}</code></span>
            <span>Created: ${new Date(job.created_at).toLocaleTimeString()}</span>
            ${job.error_message ? `<span style="color: var(--accent-red);">${escapeHtml(job.error_message)}</span>` : ""}
          </div>
        </div>
        <div class="job-actions">
          ${job.report ? `<button type="button" class="btn-secondary btn-view-report" data-id="${escapeHtml(job.job_id)}">View Report</button>` : ""}
          ${job.status === "RUNNING" ? `<button type="button" class="btn-secondary btn-cancel-job" data-id="${escapeHtml(job.job_id)}">Cancel</button>` : ""}
          ${job.status === "PAUSED" ? `<button type="button" class="btn-primary btn-resume-job" data-id="${escapeHtml(job.job_id)}">Resume</button>` : ""}
        </div>
      `;

      const viewBtn = card.querySelector(".btn-view-report");
      if (viewBtn) {
        viewBtn.addEventListener("click", () => {
          state.selectedJobId = job.job_id;
          document.querySelector(".tab-btn[data-tab='tab-reports']").click();
          renderSelectedReport(job.job_id);
        });
      }

      const cancelBtn = card.querySelector(".btn-cancel-job");
      if (cancelBtn) {
        cancelBtn.addEventListener("click", async () => {
          try {
            const res = await fetch(`/api/research/jobs/${encodeURIComponent(job.job_id)}/cancel`, { method: "POST" });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            await loadJobs();
          } catch (err) { alert(`Research cancel Error: ${err.message}`); }
        });
      }

      const resumeBtn = card.querySelector(".btn-resume-job");
      if (resumeBtn) {
        resumeBtn.addEventListener("click", async () => {
          try {
            const res = await fetch(`/api/research/jobs/${encodeURIComponent(job.job_id)}/resume`, { method: "POST" });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            await loadJobs();
          } catch (err) { alert(`Research resume Error: ${err.message}`); }
        });
      }

      jobsListContainer.appendChild(card);
    });
  }


  /* =========================================================================
     TAB 2: REPORTS & HUMAN REVIEW GATE
     ========================================================================= */

  const sidebarReportsList = document.getElementById("sidebar-reports-list");
  const reportsCountBadge = document.getElementById("reports-count-badge");
  const reportWrapper = document.getElementById("report-content-wrapper");
  const reportEmptyState = document.getElementById("report-empty-state");

  async function loadReports() {
    try {
      const res = await fetch("/api/research/jobs?status=COMPLETED");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const completedJobs = await res.json();
      const withReports = completedJobs.filter(j => j.report);

      reportsCountBadge.textContent = `${withReports.length} Reports`;
      sidebarReportsList.innerHTML = "";

      if (withReports.length === 0) {
        sidebarReportsList.innerHTML = "<div class='empty-state'>No completed research reports available.</div>";
        reportWrapper.hidden = true;
        reportEmptyState.hidden = false;
        return;
      }

      withReports.forEach((j, idx) => {
        const item = document.createElement("div");
        item.className = `report-nav-item ${state.selectedJobId === j.job_id ? 'active' : ''}`;
        item.innerHTML = `
          <div class="report-nav-title">${escapeHtml(j.research_question)}</div>
          <div class="job-meta-row">
            <span class="status-badge ${escapeHtml(j.report.review_status)}">${escapeHtml(j.report.review_status)}</span>
            <span>${j.report.findings ? j.report.findings.length : 0} findings</span>
          </div>
        `;
        item.addEventListener("click", () => {
          document.querySelectorAll(".report-nav-item").forEach(el => el.classList.remove("active"));
          item.classList.add("active");
          state.selectedJobId = j.job_id;
          renderSelectedReport(j.job_id);
        });
        sidebarReportsList.appendChild(item);
      });

      if (!state.selectedJobId && withReports.length > 0) {
        state.selectedJobId = withReports[0].job_id;
        renderSelectedReport(withReports[0].job_id);
      } else if (state.selectedJobId) {
        renderSelectedReport(state.selectedJobId);
      }
    } catch (err) {
      sidebarReportsList.innerHTML = `<div class="error-msg">${escapeHtml(err.message)}</div>`;
    }
  }

  async function renderSelectedReport(jobId) {
    const requestVersion = ++reportRequestVersion;
    document.getElementById("btn-approve-report").disabled = true;
    document.getElementById("btn-reject-report").disabled = true;
    reportEmptyState.hidden = true;
    reportWrapper.hidden = false;

    try {
      const res = await fetch(`/api/research/jobs/${encodeURIComponent(jobId)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const job = await res.json();
      if (requestVersion !== reportRequestVersion) return;
      const report = job.report;
      if (!report) return;

      document.getElementById("rep-id-display").textContent = report.report_id;
      const reviewBadge = document.getElementById("rep-review-badge");
      reviewBadge.textContent = report.review_status;
      reviewBadge.className = `status-badge ${report.review_status}`;

      document.getElementById("rep-watermark-pill").textContent = report.watermark;
      document.getElementById("rep-title-display").textContent = report.research_objective;
      document.getElementById("rep-hash-code").textContent = report.report_hash || "Calculated at validation";
      document.getElementById("rep-exec-summary").textContent = report.executive_summary;
      document.getElementById("rep-limitations").textContent = report.confidence_and_limitations;

      // Findings
      const findingsList = document.getElementById("rep-findings-list");
      findingsList.innerHTML = "";
      (report.findings || []).forEach(f => {
        const fCard = document.createElement("div");
        fCard.className = `finding-card ${escapeHtml(f.confidence)}`;
        fCard.innerHTML = `
          <div class="finding-header">
            <span class="finding-claim">${escapeHtml(f.claim)}</span>
            <span class="status-badge ${escapeHtml(f.confidence)}">${escapeHtml(f.confidence)}</span>
          </div>
          <div style="font-size: 0.85rem; color: #cbd5e1; margin-top: 4px;">${escapeHtml(f.reasoning)}</div>
          <div class="finding-meta">
            <span>Evidence Hashes: ${f.evidence_hashes ? f.evidence_hashes.map(h => `<code>${escapeHtml(h.substring(0, 10))}...</code>`).join(", ") : "None"}</span>
            ${f.uncertainty_notes ? `<div><strong>Caveat:</strong> ${escapeHtml(f.uncertainty_notes)}</div>` : ""}
          </div>
        `;
        findingsList.appendChild(fCard);
      });

      // Contradictions
      const contradictionsList = document.getElementById("rep-contradictions-list");
      contradictionsList.innerHTML = "";
      const contradictionsBox = document.getElementById("rep-contradictions-box");
      if (!report.conflicting_evidence || report.conflicting_evidence.length === 0) {
        contradictionsBox.hidden = true;
      } else {
        contradictionsBox.hidden = false;
        report.conflicting_evidence.forEach(c => {
          const cCard = document.createElement("div");
          cCard.className = "contradiction-card";
          cCard.innerHTML = `
            <div class="contradiction-topic">⚠️ ${escapeHtml(c.topic)}</div>
            <div class="contradiction-claims">
              <div><strong>Claim A [${escapeHtml(c.source_a_ref)}]:</strong> ${escapeHtml(c.claim_a)}</div>
              <div><strong>Claim B [${escapeHtml(c.source_b_ref)}]:</strong> ${escapeHtml(c.claim_b)}</div>
            </div>
            <div style="font-size: 0.85rem; color: #fde68a;"><strong>Analytical Resolution:</strong> ${escapeHtml(c.resolution_or_uncertainty)}</div>
          `;
          contradictionsList.appendChild(cCard);
        });
      }

      // Sources
      const sourcesList = document.getElementById("rep-sources-list");
      sourcesList.innerHTML = "";
      (report.source_references || []).forEach(s => {
        const sCard = document.createElement("div");
        sCard.className = "source-card";
        sCard.innerHTML = `
          <div class="source-title">${escapeHtml(s.title)} <span style="font-size: 0.75rem; color: var(--accent-cyan);">[${escapeHtml(s.source_type)}]</span></div>
          <div class="source-excerpt">"${escapeHtml(s.excerpt)}"</div>
          <div class="source-hash">SHA-256: <code>${escapeHtml(s.content_hash)}</code> · Ref: ${escapeHtml(s.original_doc_ref)}</div>
        `;
        sourcesList.appendChild(sCard);
      });

      // Follow-ups
      const followupsList = document.getElementById("rep-followups-list");
      followupsList.innerHTML = "";
      (report.recommended_followups || []).forEach(fu => {
        const li = document.createElement("li");
        li.textContent = fu;
        followupsList.appendChild(li);
      });

      // Human Review Panel setup
      setupHumanReviewControls(jobId, report);
    } catch (err) {
      if (requestVersion !== reportRequestVersion) return;
      const notice = document.getElementById("review-status-notice");
      notice.hidden = false;
      notice.textContent = `Report loading error: ${err.message}`;
    }
  }

  function setupHumanReviewControls(jobId, report) {
    const btnApprove = document.getElementById("btn-approve-report");
    const btnReject = document.getElementById("btn-reject-report");
    const inputReviewer = document.getElementById("input-reviewer-id");
    const inputNotes = document.getElementById("input-review-notes");
    const notice = document.getElementById("review-status-notice");

    if (!report.findings?.length || !report.source_references?.length || report.review_status === "CHANGES_REQUESTED") {
      notice.hidden = false;
      notice.textContent = report.review_notes || "No complete, sealed evidence report is available for approval.";
      btnApprove.disabled = true;
      btnReject.disabled = false;
    } else if (report.review_status === "APPROVED") {
      notice.hidden = false;
      notice.innerHTML = `<strong style="color: var(--accent-green);">✓ Local report review recorded by (not publication authority) ${escapeHtml(report.reviewer_id || 'UNATTRIBUTED LOCAL LABEL')} on ${new Date(report.reviewed_at).toLocaleString()}</strong><br>Notes: ${escapeHtml(report.review_notes || 'No notes')}`;
      btnApprove.disabled = true;
      btnReject.disabled = false;
    } else if (report.review_status === "REJECTED") {
      notice.hidden = false;
      notice.innerHTML = `<strong style="color: var(--accent-red);">✗ Report Rejected by ${escapeHtml(report.reviewer_id || 'UNATTRIBUTED LOCAL LABEL')}</strong><br>Reason: ${escapeHtml(report.review_notes || 'No explanation')}`;
      btnApprove.disabled = false;
      btnReject.disabled = true;
    } else {
      notice.hidden = true;
      btnApprove.disabled = false;
      btnReject.disabled = false;
    }

    btnApprove.onclick = async () => {
      const reviewer = inputReviewer.value.trim();
      if (!reviewer) { alert("Explicit reviewer label required; no publication authority is granted."); return; }
      const notes = inputNotes.value.trim() || "Approved after review.";
      try {
        const res = await fetch(`/api/research/jobs/${encodeURIComponent(jobId)}/approve`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reviewer_id: reviewer, notes: notes, expected_report_hash: report.report_hash, expected_review_version: report.review_version || 0 })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        await loadReports();
        renderSelectedReport(jobId);
      } catch (err) {
        alert(`Approval Error: ${err.message}`);
      }
    };

    btnReject.onclick = async () => {
      const reviewer = inputReviewer.value.trim();
      if (!reviewer) { alert("Explicit reviewer label required; no publication authority is granted."); return; }
      const notes = inputNotes.value.trim();
      if (!notes) {
        alert("Please provide rejection notes / changes requested before rejecting.");
        return;
      }
      try {
        const res = await fetch(`/api/research/jobs/${encodeURIComponent(jobId)}/reject`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reviewer_id: reviewer, notes: notes, expected_report_hash: report.report_hash, expected_review_version: report.review_version || 0 })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        await loadReports();
        renderSelectedReport(jobId);
      } catch (err) {
        alert(`Rejection Error: ${err.message}`);
      }
    };
  }


  /* =========================================================================
     TAB 3: EVIDENCE LIBRARY CONTROLLER
     ========================================================================= */

  const evidenceGrid = document.getElementById("evidence-catalog-grid");
  const inputEvidenceSearch = document.getElementById("input-evidence-search");
  const btnSearchEvidence = document.getElementById("btn-search-evidence");

  btnSearchEvidence.addEventListener("click", () => {
    loadEvidence(inputEvidenceSearch.value.trim());
  });

  inputEvidenceSearch.addEventListener("keydown", e => {
    if (e.key === "Enter") loadEvidence(inputEvidenceSearch.value.trim());
  });

  async function loadEvidence(query = "") {
    try {
      const url = query ? `/api/research/evidence?query=${encodeURIComponent(query)}` : "/api/research/evidence";
      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.evidence = await res.json();

      evidenceGrid.innerHTML = "";
      if (state.evidence.length === 0) {
        evidenceGrid.innerHTML = "<div class='empty-state'>No evidence matching query.</div>";
        return;
      }

      state.evidence.forEach(ev => {
        const card = document.createElement("div");
        card.className = "evidence-item-card";
        card.innerHTML = `
          <div>
            <span class="status-badge ${escapeHtml(ev.confidence)}">${escapeHtml(ev.confidence)}</span>
            <span style="font-size: 0.75rem; color: var(--accent-cyan); margin-left: 6px;">${escapeHtml(ev.source_type)}</span>
            <h4 style="margin: 8px 0 4px;">${escapeHtml(ev.title)}</h4>
            <p>"${escapeHtml(ev.excerpt)}"</p>
          </div>
          <div class="evidence-meta">
            <div>Ref: <strong>${escapeHtml(ev.original_doc_ref)}</strong></div>
            <div>SHA-256: <code>${escapeHtml(ev.content_hash.substring(0, 16))}...</code></div>
            <div>Limitations: ${escapeHtml(ev.limitations)}</div>
          </div>
        `;
        evidenceGrid.appendChild(card);
      });
    } catch (err) {
      evidenceGrid.innerHTML = `<div class="error-msg">${escapeHtml(err.message)}</div>`;
    }
  }


  /* =========================================================================
     TAB 4: AUDIT TRAIL CONTROLLER
     ========================================================================= */

  const auditBody = document.getElementById("audit-table-body");
  const btnRefreshAudit = document.getElementById("btn-refresh-audit");
  btnRefreshAudit.addEventListener("click", () => loadAudit());

  async function loadAudit() {
    try {
      const res = await fetch("/api/research/audit");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.auditLogs = await res.json();

      auditBody.innerHTML = "";
      if (state.auditLogs.length === 0) {
        auditBody.innerHTML = "<tr><td colspan='5' class='empty-state'>No audit events recorded yet.</td></tr>";
        return;
      }

      state.auditLogs.forEach(ev => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td>${new Date(ev.timestamp).toLocaleString()}</td>
          <td><code>${escapeHtml(ev.job_id || 'system')}</code></td>
          <td><strong style="color: var(--accent-cyan);">${escapeHtml(ev.actor)}</strong></td>
          <td>${escapeHtml(ev.action)}</td>
          <td><code>${escapeHtml(JSON.stringify(ev.details))}</code></td>
        `;
        auditBody.appendChild(tr);
      });
    } catch (err) {
      auditBody.innerHTML = `<tr><td colspan='5' class='error-msg'>${escapeHtml(err.message)}</td></tr>`;
    }
  }


  // Helpers
  function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
  }

  // Initial load
  loadJobs();
});
