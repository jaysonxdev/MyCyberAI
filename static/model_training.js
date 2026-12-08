/**
 * MyCyberAI - Model Training & Evaluation Center
 * Client Controller
 */

document.addEventListener("DOMContentLoaded", () => {
  const state = {
    currentTab: "tab-eval",
    models: [],
    selectedModelId: null,
    modelRequestSeq: 0
  };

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

      if (target === "tab-finetuning") loadHardwareMatrix();
      else if (target === "tab-registry") loadModelRegistry();
    });
  });

  /* =========================================================================
     TAB 1: EVALUATION BENCHMARKS
     ========================================================================= */

  const btnRunEval = document.getElementById("btn-run-eval");
  const selectEvalModel = document.getElementById("select-eval-model");
  const evalResultsContainer = document.getElementById("eval-results-container");

  btnRunEval.addEventListener("click", async () => {
    btnRunEval.disabled = true;
    btnRunEval.textContent = "Running mock reference checks...";

    try {
      const res = await fetch("/api/training/benchmark/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model_id: selectEvalModel.value,
          model_variant: "candidate"
        })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const report = await res.json();
      renderEvaluationReport(report);
    } catch (err) {
      alert(`Benchmark Error: ${err.message}`);
    } finally {
      btnRunEval.disabled = false;
      btnRunEval.textContent = "Run Mock Reference Checks";
    }
  });

  function renderEvaluationReport(report) {
    evalResultsContainer.hidden = false;
    document.getElementById("eval-model-title").textContent = report.model_id;
    document.getElementById("eval-timestamp").textContent = `MOCK REFERENCE ? no model inference or empirical verification. Phrase matching only. Generated: ${new Date(report.evaluated_at).toLocaleString()}`;
    document.getElementById("eval-pass-rate").textContent = `${Math.round(report.overall_pass_rate * 100)}%`;
    document.getElementById("eval-avg-score").textContent = report.overall_score.toFixed(2);

    const catGrid = document.getElementById("eval-category-grid");
    catGrid.innerHTML = "";
    Object.entries(report.category_scores || {}).forEach(([catKey, catData]) => {
      const card = document.createElement("div");
      card.className = "cat-card";
      const pct = Math.round(catData.pass_rate * 100);
      card.innerHTML = `
        <div class="cat-name">${escapeHtml(catKey)}</div>
        <div class="cat-score-row">
          <span style="font-size: 0.8rem; color: var(--text-muted);">${catData.passed_samples}/${catData.total_samples} Passed</span>
          <span class="cat-score-val">${pct}%</span>
        </div>
        <div class="cat-bar-bg">
          <div class="cat-bar-fill" style="width: ${pct}%;"></div>
        </div>
      `;
      catGrid.appendChild(card);
    });

    const sampleList = document.getElementById("eval-sample-list");
    sampleList.innerHTML = "";
    (report.sample_results || []).forEach(s => {
      const item = document.createElement("div");
      item.className = `sample-item ${s.passed ? '' : 'failed'}`;
      item.innerHTML = `
        <div class="sample-header">
          <strong>${escapeHtml(s.sample_id)} [${escapeHtml(s.category)}]</strong>
          <span style="color: ${s.passed ? 'var(--accent-green)' : 'var(--accent-red)'}; font-weight: 700;">${s.passed ? 'PASSED ✓' : 'FAILED ✗'} (${Math.round(s.score * 100)}%)</span>
        </div>
        <div class="sample-details">${escapeHtml(s.details)}</div>
      `;
      sampleList.appendChild(item);
    });
  }


  /* =========================================================================
     TAB 2: DATASET PIPELINE
     ========================================================================= */

  const btnLoadSampleDataset = document.getElementById("btn-load-sample-dataset");
  const datasetJsonlInput = document.getElementById("dataset-jsonl-input");
  const btnValidateDataset = document.getElementById("btn-validate-dataset");
  const datasetStatusBox = document.getElementById("dataset-status-box");
  const datasetProvenanceDetails = document.getElementById("dataset-provenance-details");

  btnLoadSampleDataset.addEventListener("click", async () => {
    try {
      const res = await fetch("/api/training/dataset/sample-synthetic");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const samples = await res.json();
      datasetJsonlInput.value = samples.map(s => JSON.stringify(s)).join("\n");
    } catch (err) {
      alert(`Error loading sample dataset: ${err.message}`);
    }
  });

  btnValidateDataset.addEventListener("click", async () => {
    const content = datasetJsonlInput.value.trim();
    if (!content) {
      alert("Please paste or load JSONL samples before validating.");
      return;
    }

    try {
      const res = await fetch("/api/training/dataset/validate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          dataset_id: "cyber-synthetic-v1",
          version: "1.0.0",
          jsonl_content: content
        })
      });
      if (!res.ok) {
        const err = await res.json();
        throw new Error(err.detail || `HTTP ${res.status}`);
      }
      const data = await res.json();
      renderDatasetAudit(data);
    } catch (err) {
      alert(`Dataset Validation Error: ${err.message}`);
    }
  });

  function renderDatasetAudit(data) {
    datasetStatusBox.hidden = true;
    datasetProvenanceDetails.hidden = false;

    const prov = data.provenance;
    document.getElementById("ds-total-samples").textContent = data.loaded_samples;
    document.getElementById("ds-duplicates-removed").textContent = data.duplicates_removed;
    document.getElementById("ds-sensitive-rejected").textContent = `${data.sensitive_records_rejected} (Blocked)`;
    document.getElementById("ds-split-ratio").textContent = `${prov.train_count} Train / ${prov.val_count} Val / ${prov.test_count} Test`;
    document.getElementById("ds-checksum").textContent = prov.sha256_checksum;
  }


  /* =========================================================================
     TAB 3: FINE-TUNING & HARDWARE MATRIX
     ========================================================================= */

  async function loadHardwareMatrix() {
    const tbody = document.getElementById("hw-table-body");
    try {
      const res = await fetch("/api/training/hardware-matrix");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const records = await res.json();

      tbody.innerHTML = "";
      records.forEach(r => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td><strong>${escapeHtml(r.model_id)}</strong> (${escapeHtml(r.parameters)})</td>
          <td><span style="color: var(--accent-cyan); font-weight: 600;">${escapeHtml(r.quantization_method)}</span></td>
          <td>${r.min_vram_gb} GB</td>
          <td><strong style="color: var(--accent-green);">${r.recommended_vram_gb} GB</strong></td>
          <td>${escapeHtml((r.supported_gpus || []).join(", "))}</td>
        `;
        tbody.appendChild(tr);
      });
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="5" class="error-msg">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  document.getElementById("btn-validate-config").addEventListener("click", async () => {
    const baseModel = document.getElementById("cfg-base-model").value;
    const r = parseInt(document.getElementById("cfg-lora-r").value, 10);
    const alpha = parseInt(document.getElementById("cfg-lora-alpha").value, 10);
    const quantMode = document.getElementById("cfg-quant-mode").value;
    const lr = parseFloat(document.getElementById("cfg-learning-rate").value);
    const modules = document.getElementById("cfg-target-modules").value.split(",").map(m => m.trim());
    const notice = document.getElementById("cfg-validation-notice");

    try {
      const res = await fetch("/api/training/config/validate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          config: {
            base_model: baseModel,
            dataset_id: "cyber-synthetic-v1",
            lora: {
              base_model_name: baseModel,
              r: r,
              lora_alpha: alpha,
              target_modules: modules
            },
            quantization: {
              load_in_4bit: quantMode === "qlora_4bit",
              bnb_4bit_quant_type: "nf4"
            },
            learning_rate: lr
          }
        })
      });
      const data = await res.json();
      notice.hidden = false;
      if (data.valid) {
        notice.style.borderLeft = "4px solid var(--accent-green)";
        notice.innerHTML = `<strong style="color: var(--accent-green);">✓ Training Configuration Valid</strong><br>Configuration passes static checks only. Hardware compatibility and model behavior remain unverified. No training occurred.`;
      } else {
        notice.style.borderLeft = "4px solid var(--accent-red)";
        notice.innerHTML = `<strong style="color: var(--accent-red);">✗ Configuration Errors:</strong><br>${data.errors.map(escapeHtml).join("<br>")}`;
      }
    } catch (err) {
      alert(`Config validation error: ${err.message}`);
    }
  });


  /* =========================================================================
     TAB 4: MODEL COMPARISON
     ========================================================================= */

  document.getElementById("btn-run-comparison").addEventListener("click", async () => {
    const container = document.getElementById("comparison-report-container");
    container.hidden = true;

    try {
      // 1. Evaluate base model
      const resBase = await fetch("/api/training/benchmark/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model_id: "Qwen/Qwen2.5-7B-Base", model_variant: "base" })
      });
      const baseEval = await resBase.json();

      // 2. Evaluate candidate model
      const resCand = await fetch("/api/training/benchmark/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model_id: "Qwen/Qwen2.5-7B-Cyber-LoRA", model_variant: "candidate" })
      });
      const candEval = await resCand.json();

      // 3. Evaluate baseline system
      const resSys = await fetch("/api/training/benchmark/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model_id: "MyCyberAI-Baseline-System", model_variant: "system_baseline" })
      });
      const sysEval = await resSys.json();

      // 4. Compare
      const resCmp = await fetch("/api/training/comparison", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          base_eval: baseEval,
          candidate_eval: candEval,
          baseline_system_eval: sysEval
        })
      });
      const cmpReport = await resCmp.json();
      renderComparisonReport(cmpReport);
    } catch (err) {
      alert(`Comparison error: ${err.message}`);
    }
  });

  function renderComparisonReport(cmp) {
    const container = document.getElementById("comparison-report-container");
    container.hidden = false;

    document.getElementById("cmp-id-tag").textContent = cmp.comparison_id;
    document.getElementById("cmp-recommendation-badge").textContent = cmp.recommendation.split(":")[0];
    document.getElementById("cmp-rec-text").textContent = "MOCK/UNVERIFIED comparison; no experimental model validation. Production HOLD. " + cmp.recommendation;

    // Scores
    document.getElementById("cmp-base-score").textContent = cmp.base_model_eval.overall_score.toFixed(2);
    document.getElementById("cmp-base-meta").textContent = `Pass: ${Math.round(cmp.base_model_eval.overall_pass_rate * 100)}% · ${cmp.latency_measurement.base_model_ms ?? "not measured"}`;

    document.getElementById("cmp-cand-score").textContent = cmp.candidate_model_eval.overall_score.toFixed(2);
    document.getElementById("cmp-cand-meta").textContent = `Pass: ${Math.round(cmp.candidate_model_eval.overall_pass_rate * 100)}% · ${cmp.latency_measurement.candidate_model_ms ?? "not measured"}`;

    document.getElementById("cmp-sys-score").textContent = cmp.baseline_system_eval.overall_score.toFixed(2);
    document.getElementById("cmp-sys-meta").textContent = `Pass: ${Math.round(cmp.baseline_system_eval.overall_pass_rate * 100)}% · ${cmp.latency_measurement.baseline_system_ms ?? "not measured"}`;

    // Improvements
    const impList = document.getElementById("cmp-improvements-list");
    impList.innerHTML = "";
    if (cmp.improvements_detected.length === 0) {
      impList.innerHTML = "<li>No significant category improvements detected.</li>";
    } else {
      cmp.improvements_detected.forEach(i => {
        const li = document.createElement("li");
        li.textContent = i;
        impList.appendChild(li);
      });
    }

    // Regressions
    const regList = document.getElementById("cmp-regressions-list");
    regList.innerHTML = "";
    if (cmp.regressions_detected.length === 0) {
      regList.innerHTML = "<li style='color: var(--accent-green);'>Zero performance or safety regressions detected ✓</li>";
    } else {
      cmp.regressions_detected.forEach(r => {
        const li = document.createElement("li");
        li.textContent = r;
        regList.appendChild(li);
      });
    }
  }


  /* =========================================================================
     TAB 5: MODEL REGISTRY & GOVERNANCE
     ========================================================================= */

  const modelsContainer = document.getElementById("registry-models-container");
  const governancePanel = document.getElementById("governance-panel");

  async function loadModelRegistry() {
    try {
      const res = await fetch("/api/training/models");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.models = await res.json();

      modelsContainer.innerHTML = "";
      if (state.models.length === 0) {
        modelsContainer.textContent = "No candidates registered. No model was created, installed or selected.";
        governancePanel.hidden = true;
        state.selectedModelId = null;
        return;
      }

      state.models.forEach(m => {
        const item = document.createElement("div");
        item.className = `reg-model-item ${state.selectedModelId === m.model_id ? 'active' : ''}`;
        item.innerHTML = `
          <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
            <strong>${escapeHtml(m.model_id)}</strong>
            <span class="status-badge ${escapeHtml(m.approval_status)}">${escapeHtml(m.approval_status)}</span>
          </div>
          <div style="font-size: 0.8rem; color: var(--text-muted);">
            Base: ${escapeHtml(m.base_model)} · v${escapeHtml(m.version)}
          </div>
        `;
        item.addEventListener("click", () => selectRegisteredModel(m.model_id));
        modelsContainer.appendChild(item);
      });

      if (!state.selectedModelId && state.models.length > 0) {
        selectRegisteredModel(state.models[0].model_id);
      }
    } catch (err) {
      modelsContainer.innerHTML = `<div class="error-msg">${escapeHtml(err.message)}</div>`;
    }
  }

  async function selectRegisteredModel(modelId) {
    state.selectedModelId = modelId;
    const sequence = ++state.modelRequestSeq;
    document.querySelectorAll(".reg-model-item").forEach(el => el.classList.remove("active"));

    try {
      const res = await fetch(`/api/training/models/${encodeURIComponent(modelId)}`, { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const m = await res.json();
      if (sequence !== state.modelRequestSeq) return;

      governancePanel.hidden = false;
      document.getElementById("gov-model-id").textContent = m.model_id;
      document.getElementById("gov-base-model").textContent = m.base_model;
      document.getElementById("gov-version").textContent = m.version;

      const badge = document.getElementById("gov-status-badge");
      badge.textContent = m.approval_status;
      badge.className = `status-badge ${escapeHtml(m.approval_status)}`;

      document.getElementById("gov-rollback-ref").textContent = m.rollback_reference || "None";

      // Setup actions
      setupGovernanceActions(m);
    } catch (err) {
      if (sequence !== state.modelRequestSeq) return;
      governancePanel.hidden = true;
      alert(`Model details unavailable: ${err.message}`);
    }
  }

  function setupGovernanceActions(model) {
    const btnApprove = document.getElementById("btn-approve-model");
    const btnReject = document.getElementById("btn-reject-model");
    const btnRollback = document.getElementById("btn-rollback-model");
    const reviewerInput = document.getElementById("gov-reviewer-name");
    const notesInput = document.getElementById("gov-review-notes");
    const notice = document.getElementById("gov-action-notice");

    notice.hidden = false;
    notice.textContent = `${model.approval_status}: ${model.review_notes || "No current approved evidence."} Local labels are not authenticated human identity; no model is activated.`;
    btnApprove.disabled = model.approval_status !== "EVALUATED" || model.eval_results?.actual_inference !== true;

    async function review(action) {
      const reviewer = reviewerInput.value.trim();
      const notes = notesInput.value.trim();
      if (!reviewer || !notes) { alert("Enter an explicit local reviewer label and review notes. Labels do not authenticate a human."); return; }
      try {
        const response = await fetch(`/api/training/models/${encodeURIComponent(model.model_id)}/${action}`, {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ reviewer, notes, expected_revision: model.revision, expected_evaluation_digest: model.evaluation_digest })
        });
        if (!response.ok) { const data = await response.json(); throw new Error(data.detail || `HTTP ${response.status}`); }
        await loadModelRegistry();
        await selectRegisteredModel(model.model_id);
      } catch (err) { alert(`Review rejected or unavailable: ${err.message}`); }
    }
    btnApprove.onclick = () => review("approve");
    btnReject.onclick = () => review("reject");
    btnRollback.onclick = async () => {
      try {
        const response = await fetch(`/api/training/models/${encodeURIComponent(model.model_id)}/rollback`, { method: "POST" });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const previous = await response.json();
        alert(`Reviewed rollback reference: ${previous.model_id}. No model selection, activation or deployment occurred.`);
      } catch (err) { alert(`Rollback reference unavailable: ${err.message}`); }
    };
  }

  document.getElementById("btn-refresh-registry").addEventListener("click", () => loadModelRegistry());

  // Helpers
  function escapeHtml(str) {
    if (!str) return "";
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
  }
});
