/**
 * MyCyberAI — Cybersecurity Investigation Lab Frontend Controller (Phase 9F)
 */

(function () {
  "use strict";

  // Application State
  const state = {
    scenarios: [],
    activeScenario: null,
    activeSession: null,
    activeArtifactId: null,
    activeStepId: "triage",
  };

  // DOM Elements
  const els = {
    browserView: document.getElementById("scenario-browser-view"),
    workspaceView: document.getElementById("investigation-workspace-view"),
    scenariosContainer: document.getElementById("scenarios-container"),
    scenarioTitle: document.getElementById("active-scenario-title"),
    scenarioBadge: document.getElementById("active-scenario-badge"),
    sessionStatus: document.getElementById("session-status-text"),
    btnPause: document.getElementById("btn-pause-session"),
    btnRestart: document.getElementById("btn-restart-session"),
    btnViewReport: document.getElementById("btn-view-report"),
    btnBackToCatalog: document.getElementById("btn-back-to-catalog"),
    stepper: document.getElementById("steps-stepper"),
    artifactTabs: document.getElementById("artifact-tabs-container"),
    artifactSourceTag: document.getElementById("artifact-source-tag"),
    artifactTypeTag: document.getElementById("artifact-type-tag"),
    artifactDesc: document.getElementById("artifact-desc"),
    artifactContent: document.getElementById("artifact-content-display"),
    artifactNotesInput: document.getElementById("artifact-notes-input"),
    btnSaveNotes: document.getElementById("btn-save-notes"),
    btnCollectArtifact: document.getElementById("btn-collect-artifact"),
    evidenceCountBadge: document.getElementById("evidence-count-badge"),
    binderCount: document.getElementById("binder-count"),
    binderList: document.getElementById("binder-list"),
    stepNumberDisplay: document.getElementById("step-number-display"),
    stepTitleDisplay: document.getElementById("step-title-display"),
    stepObjectiveDisplay: document.getElementById("step-objective-display"),
    stepPromptDisplay: document.getElementById("step-prompt-display"),
    hypothesisBox: document.getElementById("hypothesis-selection-box"),
    hypothesesRadioGroup: document.getElementById("hypotheses-radio-group"),
    findingForm: document.getElementById("finding-submission-form"),
    findingClaimInput: document.getElementById("finding-claim-input"),
    evidenceCheckboxes: document.getElementById("evidence-checkbox-group"),
    containmentGroup: document.getElementById("containment-input-group"),
    containmentInput: document.getElementById("containment-action-input"),
    defensiveGroup: document.getElementById("defensive-input-group"),
    defensiveInput: document.getElementById("defensive-recs-input"),
    evalResultCard: document.getElementById("step-evaluation-result"),
    evalTitle: document.getElementById("eval-title"),
    evalScoreBadge: document.getElementById("eval-score-badge"),
    evalFeedback: document.getElementById("eval-feedback-content"),
    btnNextStep: document.getElementById("btn-next-step"),
    btnRetryStep: document.getElementById("btn-retry-step"),
    tutorMessages: document.getElementById("tutor-chat-messages"),
    tutorForm: document.getElementById("tutor-chat-form"),
    tutorInput: document.getElementById("tutor-chat-input"),
    btnQuickXx: document.getElementById("btn-quick-xx"),
    btnQuickGoBack: document.getElementById("btn-quick-goback"),
    reportModal: document.getElementById("investigation-report-modal"),
    reportModalBody: document.getElementById("report-modal-body"),
    btnCloseReport: document.getElementById("btn-close-report"),
    btnPrintReport: document.getElementById("btn-print-report"),
  };

  // Init
  document.addEventListener("DOMContentLoaded", init);

  async function init() {
    bindEvents();
    await loadScenarios();
  }

  function bindEvents() {
    els.btnBackToCatalog.addEventListener("click", showScenarioBrowser);
    els.btnCollectArtifact.addEventListener("click", collectCurrentArtifact);
    els.btnSaveNotes.addEventListener("click", saveArtifactNotes);
    els.findingForm.addEventListener("submit", handleFindingSubmit);
    els.btnNextStep.addEventListener("click", advanceToNextStep);
    els.btnRetryStep.addEventListener("click", retryCurrentStep);
    els.tutorForm.addEventListener("submit", handleTutorSubmit);
    els.btnQuickXx.addEventListener("click", () => sendTutorMessage("x.x"));
    els.btnQuickGoBack.addEventListener("click", () => sendTutorMessage("go back"));
    els.btnPause.addEventListener("click", togglePauseSession);
    els.btnRestart.addEventListener("click", restartSession);
    els.btnViewReport.addEventListener("click", showReportModal);
    els.btnCloseReport.addEventListener("click", () => els.reportModal.setAttribute("hidden", ""));
    els.btnPrintReport.addEventListener("click", () => window.print());
  }

  // API Callers
  async function loadScenarios() {
    try {
      const res = await fetch("/api/investigation/scenarios");
      if (!res.ok) throw new Error("Failed to load scenarios");
      const data = await res.json();
      state.scenarios = data.scenarios || [];
      renderScenarioCards();
    } catch (err) {
      els.scenariosContainer.innerHTML = `<div class="empty-hint">Error loading scenarios: ${escapeHtml(err.message)}</div>`;
    }
  }

  function renderScenarioCards() {
    els.scenariosContainer.innerHTML = "";
    if (!state.scenarios.length) {
      els.scenariosContainer.innerHTML = '<div class="empty-hint">No scenarios found.</div>';
      return;
    }

    state.scenarios.forEach((s) => {
      const card = document.createElement("div");
      card.className = "scenario-card";
      card.innerHTML = `
        <div class="card-top">
          <span class="difficulty-badge ${escapeHtml(s.difficulty)}">${escapeHtml(s.difficulty)}</span>
          <span class="duration-pill">⏱️ ${s.estimated_duration_minutes} mins</span>
        </div>
        <h3 class="scenario-title">${escapeHtml(s.title)}</h3>
        <p class="scenario-brief">${escapeHtml(s.brief)}</p>
        <ul class="objectives-list">
          ${(s.learning_objectives || []).slice(0, 3).map((obj) => `<li>${escapeHtml(obj)}</li>`).join("")}
        </ul>
        <button class="btn-primary btn-start-scenario" data-id="${escapeHtml(s.id)}">Start Investigation ➔</button>
      `;
      card.querySelector(".btn-start-scenario").addEventListener("click", () => startScenario(s.id));
      els.scenariosContainer.appendChild(card);
    });
  }

  async function startScenario(scenarioId) {
    try {
      // 1. Fetch scenario detail
      const sRes = await fetch(`/api/investigation/scenarios/${encodeURIComponent(scenarioId)}`);
      if (!sRes.ok) throw new Error("Could not fetch scenario detail");
      state.activeScenario = await sRes.json();

      // 2. Start session
      const startRes = await fetch("/api/investigation/session/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario_id: scenarioId }),
      });
      if (!startRes.ok) throw new Error("Could not initialize investigation session");
      const startData = await startRes.json();
      state.activeSession = startData.session;
      state.activeStepId = state.activeSession.current_step_id || "triage";

      renderWorkspace();
    } catch (err) {
      alert(`Failed to start scenario: ${err.message}`);
    }
  }

  function renderWorkspace() {
    els.browserView.classList.remove("active");
    els.browserView.setAttribute("hidden", "");
    els.workspaceView.removeAttribute("hidden");
    els.workspaceView.classList.add("active");

    const s = state.activeScenario;
    els.scenarioTitle.textContent = s.title;
    els.scenarioBadge.textContent = s.difficulty;
    els.scenarioBadge.className = `badge ${s.difficulty}`;
    els.sessionStatus.textContent = state.activeSession.status === "paused" ? "Paused" : "In Progress";
    els.btnPause.textContent = state.activeSession.status === "paused" ? "▶️ Resume" : "⏸️ Pause";

    if (state.activeSession.status === "completed") {
      els.btnViewReport.removeAttribute("hidden");
    } else {
      els.btnViewReport.setAttribute("hidden", "");
    }

    renderStepper();
    renderArtifactTabs();
    renderActiveStep();
    updateEvidenceBinder();
  }

  function showScenarioBrowser() {
    els.workspaceView.classList.remove("active");
    els.workspaceView.setAttribute("hidden", "");
    els.browserView.removeAttribute("hidden");
    els.browserView.classList.add("active");
  }

  // Stepper
  function renderStepper() {
    els.stepper.innerHTML = "";
    const steps = state.activeScenario.guided_steps || [];
    steps.forEach((step, idx) => {
      const chip = document.createElement("div");
      const isCompleted = state.activeSession.submitted_findings && state.activeSession.submitted_findings[step.step_id];
      const isActive = step.step_id === state.activeStepId;

      chip.className = `step-chip ${isActive ? "active" : ""} ${isCompleted ? "completed" : ""}`;
      chip.innerHTML = `
        <span class="step-index-num">${idx + 1}</span>
        <span>${escapeHtml(step.title)}</span>
      `;
      chip.addEventListener("click", () => {
        state.activeStepId = step.step_id;
        renderActiveStep();
        renderStepper();
      });
      els.stepper.appendChild(chip);
    });
  }

  // Artifacts
  function renderArtifactTabs() {
    els.artifactTabs.innerHTML = "";
    const arts = state.activeScenario.artifacts || [];
    if (!arts.length) return;

    if (!state.activeArtifactId || !arts.some((a) => a.id === state.activeArtifactId)) {
      state.activeArtifactId = arts[0].id;
    }

    arts.forEach((art) => {
      const tab = document.createElement("button");
      const isCollected = (state.activeSession.collected_evidence_ids || []).includes(art.id);
      tab.className = `art-tab-btn ${art.id === state.activeArtifactId ? "active" : ""}`;
      tab.textContent = `${isCollected ? "🔖 " : ""}${art.id}`;
      tab.title = art.title;
      tab.addEventListener("click", () => {
        state.activeArtifactId = art.id;
        renderArtifactTabs();
        renderActiveArtifact();
      });
      els.artifactTabs.appendChild(tab);
    });

    renderActiveArtifact();
  }

  function renderActiveArtifact() {
    const art = (state.activeScenario.artifacts || []).find((a) => a.id === state.activeArtifactId);
    if (!art) return;

    els.artifactSourceTag.textContent = `source: ${art.source}`;
    els.artifactTypeTag.textContent = art.artifact_type;
    els.artifactDesc.textContent = art.description;
    els.artifactContent.textContent = art.content;

    const notes = (state.activeSession.evidence_notes || {})[art.id] || "";
    els.artifactNotesInput.value = notes;

    const isCollected = (state.activeSession.collected_evidence_ids || []).includes(art.id);
    els.btnCollectArtifact.textContent = isCollected ? "✅ In Evidence Binder" : "🔖 Collect Evidence";
  }

  async function collectCurrentArtifact() {
    if (!state.activeArtifactId || !state.activeSession) return;
    try {
      const notes = els.artifactNotesInput.value.trim();
      const res = await fetch(`/api/investigation/session/${state.activeSession.session_id}/inspect`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ artifact_id: state.activeArtifactId, notes }),
      });
      if (!res.ok) throw new Error("Could not inspect artifact");
      const data = await res.json();
      state.activeSession.collected_evidence_ids = data.collected_evidence;
      if (notes) {
        state.activeSession.evidence_notes = state.activeSession.evidence_notes || {};
        state.activeSession.evidence_notes[state.activeArtifactId] = notes;
      }
      renderArtifactTabs();
      updateEvidenceBinder();
      renderEvidenceCheckboxes();
      els.btnCollectArtifact.textContent = "✅ In Evidence Binder";
    } catch (err) {
      alert(`Error collecting evidence: ${err.message}`);
    }
  }

  async function saveArtifactNotes() {
    await collectCurrentArtifact();
    alert("Analyst notes saved to evidence.");
  }

  function updateEvidenceBinder() {
    const collected = state.activeSession.collected_evidence_ids || [];
    els.evidenceCountBadge.textContent = `${collected.length} Collected`;
    els.binderCount.textContent = collected.length;
    els.binderList.innerHTML = "";

    if (!collected.length) {
      els.binderList.innerHTML = '<li class="empty-hint">No artifacts collected yet. Click <strong>Collect Evidence</strong> while inspecting.</li>';
      return;
    }

    collected.forEach((artId) => {
      const art = (state.activeScenario.artifacts || []).find((a) => a.id === artId);
      const li = document.createElement("li");
      li.className = "binder-item";
      li.innerHTML = `
        <span><strong>${escapeHtml(artId)}</strong>: ${escapeHtml(art ? art.title : "")}</span>
        <button class="btn-text btn-view-art" data-id="${escapeHtml(artId)}">View</button>
      `;
      li.querySelector(".btn-view-art").addEventListener("click", () => {
        state.activeArtifactId = artId;
        renderArtifactTabs();
        renderActiveArtifact();
      });
      els.binderList.appendChild(li);
    });
  }

  // Active Step Rendering
  function renderActiveStep() {
    const steps = state.activeScenario.guided_steps || [];
    const step = steps.find((s) => s.step_id === state.activeStepId) || steps[0];
    if (!step) return;

    els.stepNumberDisplay.textContent = `Step ${step.order} of ${steps.length}`;
    els.stepTitleDisplay.textContent = step.title;
    els.stepObjectiveDisplay.textContent = `🎯 Objective: ${step.objective}`;
    els.stepPromptDisplay.textContent = step.prompt;

    // Show/hide hypothesis selector
    if (step.step_id === "hypothesis_eval") {
      els.hypothesisBox.removeAttribute("hidden");
      renderHypotheses();
    } else {
      els.hypothesisBox.setAttribute("hidden", "");
    }

    // Show/hide containment and defensive fields
    if (step.step_id === "containment") {
      els.containmentGroup.removeAttribute("hidden");
    } else {
      els.containmentGroup.setAttribute("hidden", "");
    }

    if (step.step_id === "recommendations") {
      els.defensiveGroup.removeAttribute("hidden");
    } else {
      els.defensiveGroup.setAttribute("hidden", "");
    }

    // Populate existing findings if already submitted
    const existing = (state.activeSession.submitted_findings || {})[step.step_id];
    if (existing) {
      els.findingClaimInput.value = existing.claim_text || "";
      if (existing.containment_selection) els.containmentInput.value = existing.containment_selection;
      if (existing.defensive_recommendation) els.defensiveInput.value = existing.defensive_recommendation;
    } else {
      els.findingClaimInput.value = "";
      els.containmentInput.value = "";
      els.defensiveInput.value = "";
    }

    renderEvidenceCheckboxes();

    // Check if evaluation exists
    const evalData = (state.activeSession.step_evaluations || {})[step.step_id];
    if (evalData) {
      renderEvaluationCard(evalData, step.order >= steps.length);
    } else {
      els.evalResultCard.setAttribute("hidden", "");
    }
  }

  function renderHypotheses() {
    els.hypothesesRadioGroup.innerHTML = "";
    const hyps = state.activeScenario.hypotheses || [];
    hyps.forEach((h) => {
      const item = document.createElement("label");
      item.className = "hypothesis-item";
      item.innerHTML = `
        <input type="radio" name="selected_hypothesis" value="${escapeHtml(h.id)}">
        <div class="hypothesis-text">
          <strong>${escapeHtml(h.id)}: ${escapeHtml(h.statement)}</strong>
          <small class="text-muted">${escapeHtml(h.plausibility_rationale)}</small>
        </div>
      `;
      const existing = (state.activeSession.submitted_findings || {})["hypothesis_eval"];
      if (existing && existing.selected_hypothesis_id === h.id) {
        item.querySelector("input").checked = true;
      }
      els.hypothesesRadioGroup.appendChild(item);
    });
  }

  function renderEvidenceCheckboxes() {
    els.evidenceCheckboxes.innerHTML = "";
    const arts = state.activeScenario.artifacts || [];
    const step = (state.activeScenario.guided_steps || []).find((s) => s.step_id === state.activeStepId);
    const existingFinding = (state.activeSession.submitted_findings || {})[state.activeStepId];
    const existingCitations = existingFinding ? existingFinding.cited_evidence_ids || [] : [];

    arts.forEach((art) => {
      const label = document.createElement("label");
      label.className = "evidence-checkbox-label";
      const isRequired = (step && step.required_evidence_ids || []).includes(art.id);
      const isChecked = existingCitations.includes(art.id);

      label.innerHTML = `
        <input type="checkbox" name="cited_art" value="${escapeHtml(art.id)}" ${isChecked ? "checked" : ""}>
        <span>${escapeHtml(art.id)} (${escapeHtml(art.title)})${isRequired ? " ⭐" : ""}</span>
      `;
      els.evidenceCheckboxes.appendChild(label);
    });
  }

  // Findings Submission
  async function handleFindingSubmit(e) {
    e.preventDefault();
    const claimText = els.findingClaimInput.value.trim();
    if (!claimText) return;

    const checkedBoxes = Array.from(els.evidenceCheckboxes.querySelectorAll("input[name='cited_art']:checked"));
    const citedIds = checkedBoxes.map((cb) => cb.value);

    let selectedHyp = null;
    const hypRadio = els.hypothesesRadioGroup.querySelector("input[name='selected_hypothesis']:checked");
    if (hypRadio) selectedHyp = hypRadio.value;

    const payload = {
      step_id: state.activeStepId,
      selected_hypothesis_id: selectedHyp,
      claim_text: claimText,
      cited_evidence_ids: citedIds,
      containment_selection: els.containmentInput.value.trim() || null,
      defensive_recommendation: els.defensiveInput.value.trim() || null,
    };

    try {
      const res = await fetch(`/api/investigation/session/${state.activeSession.session_id}/finding`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) throw new Error("Could not evaluate finding");
      const data = await res.json();

      state.activeSession = data.session_state;
      renderEvaluationCard(data.evaluation, data.is_final_step);
      renderStepper();

      if (data.is_final_step && data.evaluation.is_passing) {
        els.btnViewReport.removeAttribute("hidden");
      }
    } catch (err) {
      alert(`Submission error: ${err.message}`);
    }
  }

  function renderEvaluationCard(evaluation, isFinal) {
    els.evalResultCard.removeAttribute("hidden");
    els.evalScoreBadge.textContent = `${evaluation.score_percent}%`;
    els.evalScoreBadge.className = `score-badge ${evaluation.is_passing ? "passing" : "failing"}`;
    els.evalTitle.textContent = evaluation.is_passing ? "Step Completed & Evaluated" : "Evaluation: Revision Required";

    // Simple markdown rendering
    els.evalFeedback.innerHTML = formatMarkdown(evaluation.feedback);

    if (evaluation.is_passing) {
      if (!isFinal) {
        els.btnNextStep.removeAttribute("hidden");
        els.btnRetryStep.setAttribute("hidden", "");
      } else {
        els.btnNextStep.setAttribute("hidden", "");
        els.btnRetryStep.setAttribute("hidden", "");
        els.btnViewReport.removeAttribute("hidden");
      }
    } else {
      els.btnNextStep.setAttribute("hidden", "");
      els.btnRetryStep.removeAttribute("hidden");
    }
  }

  function advanceToNextStep() {
    const steps = state.activeScenario.guided_steps || [];
    const currentIdx = steps.findIndex((s) => s.step_id === state.activeStepId);
    if (currentIdx !== -1 && currentIdx + 1 < steps.length) {
      state.activeStepId = steps[currentIdx + 1].step_id;
      renderActiveStep();
      renderStepper();
    }
  }

  function retryCurrentStep() {
    els.evalResultCard.setAttribute("hidden", "");
    els.findingClaimInput.focus();
  }

  // Adaptive Tutor Assistant
  async function handleTutorSubmit(e) {
    e.preventDefault();
    const msg = els.tutorInput.value.trim();
    if (!msg) return;
    els.tutorInput.value = "";
    await sendTutorMessage(msg);
  }

  async function sendTutorMessage(msg) {
    appendTutorMessage("user", msg);
    try {
      const res = await fetch(`/api/investigation/session/${state.activeSession.session_id}/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: msg }),
      });
      if (!res.ok) throw new Error("Assistant response failed");
      const data = await res.json();
      appendTutorMessage("bot", data.response);
      if (data.session) state.activeSession = data.session;
    } catch (err) {
      appendTutorMessage("bot", `Error contacting assistant: ${err.message}`);
    }
  }

  function appendTutorMessage(sender, text) {
    const div = document.createElement("div");
    div.className = `tutor-msg ${sender}`;
    div.innerHTML = formatMarkdown(text);
    els.tutorMessages.appendChild(div);
    els.tutorMessages.scrollTop = els.tutorMessages.scrollHeight;
  }

  // Session Control (Pause, Resume, Restart)
  async function togglePauseSession() {
    const isPaused = state.activeSession.status === "paused";
    const endpoint = isPaused ? "resume" : "pause";
    try {
      const res = await fetch(`/api/investigation/session/${state.activeSession.session_id}/${endpoint}`, {
        method: "POST",
      });
      if (!res.ok) throw new Error(`Could not ${endpoint} session`);
      state.activeSession.status = isPaused ? "in_progress" : "paused";
      els.sessionStatus.textContent = isPaused ? "In Progress" : "Paused";
      els.btnPause.textContent = isPaused ? "⏸️ Pause" : "▶️ Resume";
    } catch (err) {
      alert(`Error: ${err.message}`);
    }
  }

  async function restartSession() {
    if (!confirm("Are you sure you want to restart this investigation from Step 1? Existing findings will be cleared.")) return;
    try {
      const res = await fetch(`/api/investigation/session/${state.activeSession.session_id}/restart`, {
        method: "POST",
      });
      if (!res.ok) throw new Error("Could not restart session");
      const data = await res.json();
      state.activeSession = data.session;
      state.activeStepId = state.activeSession.current_step_id;
      renderWorkspace();
    } catch (err) {
      alert(`Error restarting: ${err.message}`);
    }
  }

  // Incident Report View
  async function showReportModal() {
    try {
      const res = await fetch(`/api/investigation/session/${state.activeSession.session_id}/report`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ investigator_notes: "Completed via Cybersecurity Investigation Lab" }),
      });
      if (!res.ok) throw new Error("Could not generate report");
      const data = await res.json();
      const rep = data.report;

      els.reportModalBody.innerHTML = `
        <div class="report-paper">
          <div class="report-title-block">
            <h2>SIMULATED ${data.report_status === "draft" ? "DRAFT " : ""}INVESTIGATION REPORT: ${escapeHtml(rep.scenario_title)}</h2>
            <div class="report-meta-grid">
              <div><strong>Report ID:</strong> ${escapeHtml(rep.report_id)}</div>
              <div><strong>Date:</strong> ${escapeHtml(rep.created_at)}</div>
              <div><strong>Heuristic exercise score:</strong> <span class="report-grade-badge">${escapeHtml(rep.investigation_grade)} (${rep.overall_score_percent}%)</span></div>
            </div>
          </div>

          <div class="report-section">
            <h4>1. Executive Summary</h4>
            <p>${escapeHtml(rep.executive_summary)}</p>
          </div>

          <div class="report-section">
            <h4>2. Root Cause Analysis</h4>
            <p>${escapeHtml(rep.root_cause_analysis)}</p>
          </div>

          <div class="report-section">
            <h4>3. Incident Timeline</h4>
            <ul>
              ${(rep.incident_timeline || []).map((t) => `<li>${escapeHtml(t)}</li>`).join("")}
            </ul>
          </div>

          <div class="report-section">
            <h4>4. Evidence Citations & Chain of Custody</h4>
            <ul>
              ${(rep.evidence_citations || []).map((c) => `<li><strong>${escapeHtml(c.artifact_id)}</strong> (${escapeHtml(c.title)} - ${escapeHtml(c.source)}): ${escapeHtml(c.notes)}</li>`).join("")}
            </ul>
          </div>

          <div class="report-section">
            <h4>5. Containment Actions Taken</h4>
            <ul>
              ${(rep.containment_actions_taken || []).map((a) => `<li>${escapeHtml(a)}</li>`).join("")}
            </ul>
          </div>

          <div class="report-section">
            <h4>6. Strategic Defensive Recommendations</h4>
            <ul>
              ${(rep.defensive_recommendations || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("")}
            </ul>
          </div>
        </div>
      `;

      els.reportModal.removeAttribute("hidden");
    } catch (err) {
      alert(`Report generation error: ${err.message}`);
    }
  }

  // Helpers
  function escapeHtml(str) {
    if (typeof str !== "string") return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function formatMarkdown(text) {
    if (!text) return "";
    let html = escapeHtml(text);
    html = html.replace(/^### (.*$)/gim, "<h3>$1</h3>");
    html = html.replace(/\*\*(.*?)\*\*/gim, "<strong>$1</strong>");
    html = html.replace(/\*(.*?)\*/gim, "<em>$1</em>");
    html = html.replace(/`([^`]+)`/gim, "<code>$1</code>");
    html = html.replace(/\n\n/g, "</p><p>");
    html = html.replace(/\n/g, "<br>");
    return `<p>${html}</p>`;
  }
})();
