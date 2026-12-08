/**
 * MyCyberAI — Supervised Cybersecurity Lab Frontend Controller (Phase 10G)
 */

(function () {
  "use strict";

  const state = {
    exercises: [],
    activeSession: null,
    activeExercise: null,
    activeProposal: null,
  };

  const els = {
    catalogView: document.getElementById("exercise-catalog-view"),
    labView: document.getElementById("active-lab-view"),
    exercisesContainer: document.getElementById("exercises-container"),
    btnBackExercises: document.getElementById("btn-back-exercises"),
    sessionExerciseTitle: document.getElementById("session-exercise-title"),
    sessionStatusBadge: document.getElementById("session-status-badge"),
    sessionIdDisplay: document.getElementById("session-id-display"),
    sessionActionQuota: document.getElementById("session-action-quota"),
    sessionTimerDisplay: document.getElementById("session-timer-display"),
    btnPauseSession: document.getElementById("btn-pause-session"),
    btnCancelSession: document.getElementById("btn-cancel-session"),
    btnTerminateSession: document.getElementById("btn-terminate-session"),
    scopeHostsVal: document.getElementById("scope-hosts-val"),
    scopePathsVal: document.getElementById("scope-paths-val"),
    scopeForbiddenVal: document.getElementById("scope-forbidden-val"),
    predefinedActionsContainer: document.getElementById("predefined-actions-container"),
    proposalCard: document.getElementById("proposal-review-card"),
    propRiskBadge: document.getElementById("proposal-risk-badge"),
    propTitleVal: document.getElementById("prop-title-val"),
    propTargetVal: document.getElementById("prop-target-val"),
    propCmdVal: document.getElementById("prop-cmd-val"),
    propTtlVal: document.getElementById("prop-ttl-val"),
    propTokenRow: document.getElementById("prop-token-row"),
    propTokenVal: document.getElementById("prop-token-val"),
    pendingControls: document.getElementById("pending-controls"),
    approvedControls: document.getElementById("approved-controls"),
    btnApproveAction: document.getElementById("btn-approve-action"),
    btnDenyAction: document.getElementById("btn-deny-action"),
    btnExecuteSimulation: document.getElementById("btn-execute-simulation"),
    btnRevokeApproval: document.getElementById("btn-revoke-approval"),
    decisionNotice: document.getElementById("decision-status-notice"),
    terminalDisplay: document.getElementById("terminal-output-display"),
    btnVerifyAudit: document.getElementById("btn-verify-audit"),
    auditVerifyStatus: document.getElementById("audit-verify-status"),
    auditTbody: document.getElementById("audit-records-tbody"),
    tutorChatLog: document.getElementById("tutor-chat-log"),
    tutorForm: document.getElementById("tutor-form"),
    tutorMsgInput: document.getElementById("tutor-msg-input"),
    btnTutorXx: document.getElementById("btn-tutor-xx"),
    btnTutorGoBack: document.getElementById("btn-tutor-goback"),
  };

  document.addEventListener("DOMContentLoaded", init);

  async function init() {
    bindEvents();
    await loadExercises();
  }

  function bindEvents() {
    els.btnBackExercises.addEventListener("click", showCatalogView);
    els.btnPauseSession.addEventListener("click", togglePauseSession);
    els.btnCancelSession.addEventListener("click", cancelSession);
    els.btnTerminateSession.addEventListener("click", terminateSession);
    els.btnApproveAction.addEventListener("click", () => decideAction(true));
    els.btnDenyAction.addEventListener("click", () => decideAction(false));
    els.btnExecuteSimulation.addEventListener("click", executeSimulation);
    els.btnRevokeApproval.addEventListener("click", revokeApproval);
    els.btnVerifyAudit.addEventListener("click", verifyAuditChain);
    els.tutorForm.addEventListener("submit", handleTutorSubmit);
    els.btnTutorXx.addEventListener("click", () => sendTutorMessage("x.x"));
    els.btnTutorGoBack.addEventListener("click", () => sendTutorMessage("go back"));
  }

  async function loadExercises() {
    try {
      const res = await fetch("/api/supervised/exercises");
      if (!res.ok) throw new Error("Could not load exercises");
      const data = await res.json();
      state.exercises = data.exercises || [];
      renderExerciseCards();
    } catch (err) {
      els.exercisesContainer.innerHTML = `<div class="empty-hint">Error: ${escapeHtml(err.message)}</div>`;
    }
  }

  function renderExerciseCards() {
    els.exercisesContainer.innerHTML = "";
    if (!state.exercises.length) {
      els.exercisesContainer.innerHTML = '<div class="empty-hint">No exercises available.</div>';
      return;
    }

    state.exercises.forEach((ex) => {
      const card = document.createElement("div");
      card.className = "exercise-card";
      card.innerHTML = `
        <div class="card-top">
          <span class="difficulty-badge ${escapeHtml(ex.difficulty)}">${escapeHtml(ex.difficulty)}</span>
          <span class="category-tag">${escapeHtml(ex.category)}</span>
        </div>
        <h3 class="exercise-title">${escapeHtml(ex.title)}</h3>
        <p class="exercise-desc">${escapeHtml(ex.description)}</p>
        <div class="scope-mini-box">
          <strong>Authorized Hosts:</strong> ${escapeHtml((ex.scope.allowed_hosts || []).join(", ") || "Local node")}
        </div>
        <button class="btn-primary btn-start-session" data-id="${escapeHtml(ex.exercise_id)}">Open Supervised Session ➔</button>
      `;
      card.querySelector(".btn-start-session").addEventListener("click", () => startSession(ex.exercise_id));
      els.exercisesContainer.appendChild(card);
    });
  }

  async function startSession(exerciseId) {
    try {
      // 1. Fetch full exercise
      const exRes = await fetch(`/api/supervised/exercises/${encodeURIComponent(exerciseId)}`);
      if (!exRes.ok) throw new Error("Could not load exercise details");
      state.activeExercise = await exRes.json();

      // 2. Create session
      const sessRes = await fetch("/api/supervised/session/create", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ exercise_id: exerciseId, duration_minutes: 60 }),
      });
      if (!sessRes.ok) throw new Error("Could not create supervised session");
      const sessData = await sessRes.json();
      state.activeSession = sessData.session;
      state.activeProposal = null;

      renderLabWorkspace();
      await refreshAuditTrail();
    } catch (err) {
      alert(`Error starting session: ${err.message}`);
    }
  }

  function renderLabWorkspace() {
    els.catalogView.classList.remove("active");
    els.catalogView.setAttribute("hidden", "");
    els.labView.removeAttribute("hidden");
    els.labView.classList.add("active");

    const s = state.activeSession;
    const ex = state.activeExercise;

    els.sessionExerciseTitle.textContent = ex.title;
    els.sessionStatusBadge.textContent = s.status;
    els.sessionStatusBadge.className = `status-badge ${s.status.toLowerCase()}`;
    els.sessionIdDisplay.textContent = s.session_id;
    els.sessionActionQuota.textContent = `Actions: ${s.action_count} / ${s.max_actions}`;
    els.btnPauseSession.textContent = s.status === "PAUSED" ? "▶️ Resume" : "⏸️ Pause";

    // Render Scope Banner
    els.scopeHostsVal.textContent = (s.scope.allowed_hosts || []).join(", ") || "None specified";
    els.scopePathsVal.textContent = (s.scope.allowed_paths || []).join(", ") || (s.scope.allowed_cidrs || []).join(", ") || "Local";
    els.scopeForbiddenVal.textContent = (s.scope.forbidden_targets || []).join(", ") || "None";

    // Render Predefined Actions
    renderPredefinedActions();

    // Reset proposal card
    els.proposalCard.setAttribute("hidden", "");
    state.activeProposal = null;
  }

  function showCatalogView() {
    els.labView.classList.remove("active");
    els.labView.setAttribute("hidden", "");
    els.catalogView.removeAttribute("hidden");
    els.catalogView.classList.add("active");
  }

  function renderPredefinedActions() {
    els.predefinedActionsContainer.innerHTML = "";
    const actions = state.activeExercise.predefined_actions || [];

    actions.forEach((act) => {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "action-item-btn";
      item.innerHTML = `
        <div class="action-info">
          <strong>${escapeHtml(act.title)}</strong>
          <span>${escapeHtml(act.description)}</span>
        </div>
        <span class="action-cmd-preview">${escapeHtml(act.command_preview)}</span>
      `;
      item.addEventListener("click", () => proposePredefinedAction(act));
      els.predefinedActionsContainer.appendChild(item);
    });
  }

  async function proposePredefinedAction(actionDef) {
    if (!state.activeSession) return;
    try {
      const res = await fetch(`/api/supervised/session/${state.activeSession.session_id}/propose`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action_type: actionDef.action_type,
          title: actionDef.title,
          command_preview: actionDef.command_preview,
          target: actionDef.target,
          parameters: actionDef.parameters,
          risk_level: actionDef.risk_level,
          ttl_minutes: 10,
        }),
      });

      if (!res.ok) {
        const errData = await res.json();
        throw new Error(errData.detail || "Proposal rejected");
      }

      const data = await res.json();
      state.activeProposal = data.proposal;
      renderProposalCard();
      await refreshAuditTrail();
    } catch (err) {
      alert(`Action Proposal Failed: ${err.message}`);
    }
  }

  function renderProposalCard() {
    const p = state.activeProposal;
    if (!p) {
      els.proposalCard.setAttribute("hidden", "");
      return;
    }

    els.proposalCard.removeAttribute("hidden");
    els.propTitleVal.textContent = p.title;
    els.propTargetVal.textContent = p.target;
    els.propCmdVal.textContent = p.command_preview;
    els.propTtlVal.textContent = `Valid until: ${new Date(p.valid_until).toLocaleTimeString()}`;

    els.propRiskBadge.textContent = `RISK: ${p.risk_level}`;
    els.propRiskBadge.className = `risk-badge ${p.risk_level.toLowerCase()}`;

    if (p.approval_status === "PENDING") {
      els.pendingControls.removeAttribute("hidden");
      els.approvedControls.setAttribute("hidden", "");
      els.propTokenRow.setAttribute("hidden", "");
      els.decisionNotice.setAttribute("hidden", "");
    } else if (p.approval_status === "APPROVED") {
      els.pendingControls.setAttribute("hidden", "");
      els.approvedControls.removeAttribute("hidden");
      els.propTokenRow.removeAttribute("hidden");
      els.propTokenVal.textContent = p.approval_token;
      els.decisionNotice.setAttribute("hidden", "");
    } else {
      els.pendingControls.setAttribute("hidden", "");
      els.approvedControls.setAttribute("hidden", "");
      els.propTokenRow.setAttribute("hidden", "");
      els.decisionNotice.removeAttribute("hidden");
      els.decisionNotice.textContent = `Status: ${p.approval_status} (${p.decision_reason || ""})`;
    }
  }

  async function decideAction(approved) {
    if (!state.activeProposal || !state.activeSession) return;
    try {
      const res = await fetch(`/api/supervised/session/${state.activeSession.session_id}/approve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          proposal_id: state.activeProposal.proposal_id,
          approved: approved,
          reason: approved ? "Approved via web interface" : "Denied by user",
        }),
      });

      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.detail || "Decision failed");
      }

      const data = await res.json();
      state.activeProposal = data.proposal;
      renderProposalCard();
      await refreshAuditTrail();
    } catch (err) {
      alert(`Approval Error: ${err.message}`);
    }
  }

  async function revokeApproval() {
    if (!state.activeProposal || !state.activeSession) return;
    try {
      const res = await fetch(`/api/supervised/session/${state.activeSession.session_id}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          proposal_id: state.activeProposal.proposal_id,
          reason: "Revoked by user",
        }),
      });
      if (!res.ok) throw new Error("Revocation failed");
      const data = await res.json();
      state.activeProposal = data.proposal;
      renderProposalCard();
      await refreshAuditTrail();
    } catch (err) {
      alert(`Error revoking: ${err.message}`);
    }
  }

  async function executeSimulation() {
    if (!state.activeProposal || !state.activeSession) return;
    try {
      const res = await fetch(`/api/supervised/session/${state.activeSession.session_id}/execute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          proposal_id: state.activeProposal.proposal_id,
          approval_token: state.activeProposal.approval_token,
        }),
      });

      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.detail || "Simulation execution failed");
      }

      const data = await res.json();
      const output = data.result.simulated_output;

      // Render terminal
      els.terminalDisplay.innerHTML = `<pre class="terminal-pre">${escapeHtml(output)}</pre>`;
      els.terminalDisplay.scrollTop = els.terminalDisplay.scrollHeight;

      // Refresh session
      state.activeSession.action_count += 1;
      els.sessionActionQuota.textContent = `Actions: ${state.activeSession.action_count} / ${state.activeSession.max_actions}`;

      // Proposal is consumed
      state.activeProposal.approval_status = "CONSUMED";
      renderProposalCard();
      await refreshAuditTrail();
    } catch (err) {
      alert(`Execution Error: ${err.message}`);
    }
  }

  async function refreshAuditTrail() {
    if (!state.activeSession) return;
    try {
      const res = await fetch(`/api/supervised/session/${state.activeSession.session_id}/audit`);
      if (!res.ok) return;
      const data = await res.json();
      renderAuditRecords(data.records || []);
    } catch (err) {
      console.error("Audit load error:", err);
    }
  }

  function renderAuditRecords(records) {
    els.auditTbody.innerHTML = "";
    if (!records.length) {
      els.auditTbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No audit entries yet.</td></tr>';
      return;
    }

    records.forEach((r) => {
      const tr = document.createElement("tr");
      const shortHash = r.entry_hash ? r.entry_hash.substring(0, 10) + "..." : "";
      const timeStr = new Date(r.timestamp).toLocaleTimeString();
      tr.innerHTML = `
        <td><strong>#${r.sequence_number}</strong></td>
        <td>${escapeHtml(timeStr)}</td>
        <td><code>${escapeHtml(r.action)}</code></td>
        <td>${escapeHtml(r.reason_code)}</td>
        <td class="mono text-muted" title="${escapeHtml(r.entry_hash)}">${escapeHtml(shortHash)}</td>
      `;
      els.auditTbody.appendChild(tr);
    });
  }

  async function verifyAuditChain() {
    try {
      const res = await fetch("/api/supervised/audit/verify");
      if (!res.ok) throw new Error("Verification endpoint error");
      const data = await res.json();
      els.auditVerifyStatus.removeAttribute("hidden");
      if (data.is_valid && !data.tampered) {
        els.auditVerifyStatus.textContent = `✅ Chain Intact: ${data.total_records} cryptographic audit entries verified.`;
        els.auditVerifyStatus.style.borderColor = "#10b981";
        els.auditVerifyStatus.style.color = "#34d399";
      } else if (!data.tampered) {
        els.auditVerifyStatus.textContent = `UNVERIFIED AUDIT: ${data.mismatch_details || "Actor integrity unavailable; review required."}`;
        els.auditVerifyStatus.style.borderColor = "#f59e0b";
      } else {
        els.auditVerifyStatus.textContent = `❌ TAMPER DETECTED: Chain broken at seq #${data.tampered_sequence_number}: ${data.mismatch_details}`;
        els.auditVerifyStatus.style.borderColor = "#ef4444";
        els.auditVerifyStatus.style.color = "#f87171";
      }
    } catch (err) {
      alert(`Verification error: ${err.message}`);
    }
  }

  async function togglePauseSession() {
    if (!state.activeSession) return;
    const isPaused = state.activeSession.status === "PAUSED";
    const endpoint = isPaused ? "resume" : "pause";
    try {
      const res = await fetch(`/api/supervised/session/${state.activeSession.session_id}/${endpoint}`, {
        method: "POST",
      });
      if (!res.ok) throw new Error(`Could not ${endpoint} session`);
      const data = await res.json();
      state.activeSession = data.session;
      renderLabWorkspace();
      await refreshAuditTrail();
    } catch (err) {
      alert(`Error: ${err.message}`);
    }
  }

  async function cancelSession() {
    if (!confirm("Are you sure you want to cancel this supervised session?")) return;
    try {
      const res = await fetch(`/api/supervised/session/${state.activeSession.session_id}/cancel`, {
        method: "POST",
      });
      if (!res.ok) throw new Error("Could not cancel session");
      const data = await res.json();
      state.activeSession = data.session;
      renderLabWorkspace();
      await refreshAuditTrail();
    } catch (err) {
      alert(`Error: ${err.message}`);
    }
  }

  async function terminateSession() {
    if (!confirm("Are you sure you want to terminate this session immediately?")) return;
    try {
      const res = await fetch(`/api/supervised/session/${state.activeSession.session_id}/terminate`, {
        method: "POST",
      });
      if (!res.ok) throw new Error("Could not terminate session");
      const data = await res.json();
      state.activeSession = data.session;
      renderLabWorkspace();
      await refreshAuditTrail();
    } catch (err) {
      alert(`Error: ${err.message}`);
    }
  }

  // Tutor Chat
  async function handleTutorSubmit(e) {
    e.preventDefault();
    const msg = els.tutorMsgInput.value.trim();
    if (!msg) return;
    els.tutorMsgInput.value = "";
    await sendTutorMessage(msg);
  }

  async function sendTutorMessage(msg) {
    appendTutorMessage("user", msg);
    if (!state.activeSession) return;
    try {
      const res = await fetch(`/api/supervised/session/${state.activeSession.session_id}/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: msg }),
      });
      if (!res.ok) throw new Error("Assistant response failed");
      const data = await res.json();
      appendTutorMessage("bot", data.response);
    } catch (err) {
      appendTutorMessage("bot", `Error: ${err.message}`);
    }
  }

  function appendTutorMessage(sender, text) {
    const div = document.createElement("div");
    div.className = `tutor-bubble ${sender}`;
    div.innerHTML = formatMarkdown(text);
    els.tutorChatLog.appendChild(div);
    els.tutorChatLog.scrollTop = els.tutorChatLog.scrollHeight;
  }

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
