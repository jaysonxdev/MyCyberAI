/**
 * MyCyberAI — Cybersecurity Tools Hub Client Logic
 * Handles catalog discovery, search/filtering, offline simulation demonstrations,
 * simplification ladder (x.x / x.x.x), and storage plan inspection.
 */

(function () {
  'use strict';

  // State
  let allTools = [];
  let currentTab = 'github-tab';
  let activeTool = null;
  let activeDemoLevel = 'standard';
  let manifestData = null;
  let storagePlanData = null;

  // DOM Elements
  const searchInput = document.getElementById('tool-search-input');
  const clearSearchBtn = document.getElementById('btn-clear-search');
  const categorySelect = document.getElementById('category-select');
  const prioritySelect = document.getElementById('priority-select');
  const noticeBox = document.getElementById('th-notice');

  const githubGrid = document.getElementById('github-tools-grid');
  const kaliGrid = document.getElementById('kali-tools-grid');

  const modal = document.getElementById('tool-modal');
  const modalClose = document.getElementById('modal-close');
  const btnRunSimulation = document.getElementById('btn-run-simulation');

  // Initialize
  document.addEventListener('DOMContentLoaded', () => {
    initNavigationTabs();
    initModalTabs();
    initFilters();
    initDemonstrationControls();
    loadOverview();
    loadTools();
    loadStoragePlan();
    loadManifest();
  });

  // Top Section Tabs
  function initNavigationTabs() {
    const tabBtns = document.querySelectorAll('.th-section-tabs .tab-btn');
    tabBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        tabBtns.forEach(b => {
          b.classList.remove('active');
          b.setAttribute('aria-selected', 'false');
        });
        btn.classList.add('active');
        btn.setAttribute('aria-selected', 'true');

        const targetId = btn.getAttribute('data-tab');
        currentTab = targetId;

        document.querySelectorAll('.th-tab-panel').forEach(panel => {
          if (panel.id === targetId) {
            panel.classList.add('active');
            panel.removeAttribute('hidden');
          } else {
            panel.classList.remove('active');
            panel.setAttribute('hidden', 'true');
          }
        });

        // Hide filter toolbar on storage and manifest tabs
        const toolbar = document.getElementById('filter-toolbar');
        if (toolbar) {
          toolbar.style.display = (targetId === 'storage-tab' || targetId === 'manifest-tab') ? 'none' : 'flex';
        }
      });
    });
  }

  // Modal Sub-Tabs
  function initModalTabs() {
    const modalTabs = document.querySelectorAll('.modal-tabs .modal-tab');
    modalTabs.forEach(tab => {
      tab.addEventListener('click', () => {
        modalTabs.forEach(t => t.classList.remove('active'));
        tab.classList.add('active');

        const targetPanelId = tab.getAttribute('data-modaltab');
        document.querySelectorAll('.modal-panel').forEach(p => {
          if (p.id === targetPanelId) {
            p.classList.add('active');
            p.removeAttribute('hidden');
          } else {
            p.classList.remove('active');
            p.setAttribute('hidden', 'true');
          }
        });

        if (targetPanelId === 'tab-history' && activeTool) {
          loadAuditHistory(activeTool.tool_id);
        }
      });
    });

    if (modalClose) {
      modalClose.addEventListener('click', closeModal);
    }
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !modal.hasAttribute('hidden')) {
        closeModal();
      }
    });
    modal.addEventListener('click', (e) => {
      if (e.target === modal) {
        closeModal();
      }
    });
  }

  // Search and Filter Controls
  function initFilters() {
    if (searchInput) {
      searchInput.addEventListener('input', () => {
        clearSearchBtn.hidden = !searchInput.value;
        filterAndRenderTools();
      });
    }

    if (clearSearchBtn) {
      clearSearchBtn.addEventListener('click', () => {
        searchInput.value = '';
        clearSearchBtn.hidden = true;
        filterAndRenderTools();
      });
    }

    if (categorySelect) {
      categorySelect.addEventListener('change', filterAndRenderTools);
    }

    if (prioritySelect) {
      prioritySelect.addEventListener('change', filterAndRenderTools);
    }
  }

  // Demonstration Level Controls
  function initDemonstrationControls() {
    const demoBtns = document.querySelectorAll('.demo-btn-group .btn-demo');
    demoBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        demoBtns.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        activeDemoLevel = btn.getAttribute('data-demolevel');
        updateDemonstrationView();
      });
    });

    if (btnRunSimulation) {
      btnRunSimulation.addEventListener('click', triggerSimulationRun);
    }
  }

  // API Requests
  async function loadOverview() {
    try {
      const res = await fetch('/api/tools-hub/overview');
      if (!res.ok) return;
      const data = await res.json();

      document.getElementById('stat-total-tools').textContent = data.total_tools || 39;
      document.getElementById('stat-github-tools').textContent = data.github_tools_count || 32;
      document.getElementById('stat-kali-tools').textContent = data.kali_tools_count || 7;

      if (data.storage) {
        document.getElementById('stat-disk-usage').textContent =
          `${data.storage.manifest_estimated_gb} / ${data.storage.free_space_gb} GB`;
      }

      // Populate Category Filter
      if (categorySelect && data.categories) {
        categorySelect.innerHTML = '<option value="all">All Categories</option>';
        data.categories.forEach(cat => {
          const opt = document.createElement('option');
          opt.value = cat;
          opt.textContent = cat;
          categorySelect.appendChild(opt);
        });
      }
    } catch (err) {
      console.warn('Overview API fetch failed (offline static fallback):', err);
    }
  }

  async function loadTools() {
    try {
      const res = await fetch('/api/tools-hub/tools');
      if (res.ok) {
        allTools = await res.json();
      }
    } catch (err) {
      console.warn('Tools API fetch failed; using fallback fixtures:', err);
    }
    filterAndRenderTools();
  }

  async function loadStoragePlan() {
    try {
      const res = await fetch('/api/tools-hub/storage-plan');
      if (res.ok) {
        storagePlanData = await res.json();
        document.getElementById('sp-mount').textContent = storagePlanData.mount_point;
        document.getElementById('sp-uuid').textContent = storagePlanData.disk_uuid;
        document.getElementById('sp-label').textContent = storagePlanData.label;
        document.getElementById('sp-fs').textContent = storagePlanData.filesystem;
        document.getElementById('sp-alloc').textContent = `${storagePlanData.allocated_disk_gb} GiB`;
        document.getElementById('sp-free').textContent = `~${storagePlanData.free_space_gb} GiB`;
        document.getElementById('fstab-instruction').textContent = storagePlanData.fstab_mount_entry;
      }
    } catch (err) {
      console.warn('Storage plan API fetch failed:', err);
    }
  }

  async function loadManifest() {
    try {
      const res = await fetch('/api/tools-hub/manifest');
      if (res.ok) {
        manifestData = await res.json();
        renderManifestTable(manifestData.repositories || []);
      }
    } catch (err) {
      console.warn('Manifest API fetch failed:', err);
    }
  }

  // Filter & Render
  function filterAndRenderTools() {
    const q = (searchInput?.value || '').toLowerCase().trim();
    const cat = categorySelect?.value || 'all';
    const prio = prioritySelect?.value || 'all';

    const filtered = allTools.filter(t => {
      if (cat !== 'all' && t.category_display !== cat && t.category !== cat) return false;
      if (prio !== 'all' && t.integration_priority !== prio) return false;
      if (q) {
        const text = `${t.id} ${t.name} ${t.purpose} ${t.category_display} ${t.dependencies}`.toLowerCase();
        if (!text.includes(q)) return false;
      }
      return true;
    });

    const githubList = filtered.filter(t => t.source === 'GITHUB_REPO');
    const kaliList = filtered.filter(t => t.source === 'KALI_NATIVE');

    renderGrid(githubGrid, githubList, 'No GitHub repositories match your search.');
    renderGrid(kaliGrid, kaliList, 'No Kali native tools match your search.');
  }

  function renderGrid(container, tools, emptyMsg) {
    if (!container) return;
    container.innerHTML = '';

    if (tools.length === 0) {
      container.innerHTML = `<div class="empty-state">${emptyMsg}</div>`;
      return;
    }

    tools.forEach(tool => {
      const card = document.createElement('article');
      card.className = 'tool-card';
      card.setAttribute('data-id', tool.id);

      const sourceBadgeClass = tool.source === 'GITHUB_REPO' ? 'badge-source' : 'badge-kali';
      const sourceLabel = tool.source === 'GITHUB_REPO' ? 'GITHUB REPO' : 'KALI NATIVE';
      const aptBadge = tool.installation_status === 'INSTALLED_APT'
        ? '<span class="badge badge-custom">Catalog APT eligibility (not observed)</span>'
        : '<span class="badge badge-custom">Installation unverified</span>';

      card.innerHTML = `
        <div class="card-top">
          <div class="card-badges">
            <span class="badge ${sourceBadgeClass}">${sourceLabel}</span>
            ${aptBadge}
            <span class="badge badge-priority">${tool.integration_priority || 'P1'}</span>
          </div>
          <div class="tool-title-row">
            <h3 class="tool-title">${escapeHtml(tool.name)}</h3>
          </div>
          <span class="tool-category-name">${escapeHtml(tool.category_display)}</span>
          <p class="tool-purpose">${escapeHtml(tool.purpose)}</p>
        </div>
        <div class="card-bottom">
          <div class="card-meta">
            <div><strong>License:</strong> ${escapeHtml(tool.license || 'Open Source')}</div>
            <div><strong>Storage:</strong> ~${tool.estimated_storage_mb || 250} MB</div>
          </div>
          <button type="button" class="btn-inspect" data-id="${tool.id}">Inspect &amp; Demonstrate</button>
        </div>
      `;

      card.querySelector('.btn-inspect').addEventListener('click', () => {
        openToolDetail(tool.id);
      });

      container.appendChild(card);
    });
  }

  function renderManifestTable(repos) {
    const tbody = document.getElementById('manifest-table-body');
    if (!tbody) return;
    tbody.innerHTML = '';

    repos.forEach(r => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><code>${escapeHtml(r.repo_id)}</code></td>
        <td><strong>${escapeHtml(r.name)}</strong></td>
        <td>${escapeHtml(r.category)}</td>
        <td><code>${escapeHtml(r.pinned_revision)}</code></td>
        <td>${escapeHtml(r.license)}</td>
        <td>${r.estimated_total_mb} MB</td>
        <td>${escapeHtml(r.kali_compatibility)}</td>
        <td><code>${escapeHtml(r.rollback_instructions)}</code></td>
      `;
      tbody.appendChild(tr);
    });
  }

  // Tool Detail Modal
  async function openToolDetail(toolId) {
    try {
      const res = await fetch(`/api/tools-hub/tools/${toolId}`);
      if (!res.ok) throw new Error('Tool not found');
      activeTool = await res.json();
    } catch (err) {
      console.warn('Failed to fetch full tool detail:', err);
      // Fallback from in-memory list
      const basic = allTools.find(t => t.id === toolId);
      if (!basic) return;
      activeTool = createFallbackDetail(basic);
    }

    renderModalContent();
    activeDemoLevel = 'standard';
    updateDemonstrationView();

    // Reset to overview tab
    document.querySelectorAll('.modal-tab').forEach((t, i) => {
      t.classList.toggle('active', i === 0);
    });
    document.querySelectorAll('.modal-panel').forEach((p, i) => {
      p.classList.toggle('active', i === 0);
      if (i === 0) p.removeAttribute('hidden');
      else p.setAttribute('hidden', 'true');
    });

    modal.removeAttribute('hidden');
  }

  function closeModal() {
    modal.setAttribute('hidden', 'true');
    activeTool = null;
  }

  function renderModalContent() {
    if (!activeTool) return;

    document.getElementById('modal-tool-name').textContent = activeTool.name;
    document.getElementById('modal-category').textContent = activeTool.category_display;
    document.getElementById('modal-purpose').textContent = activeTool.purpose;
    document.getElementById('modal-license').textContent = activeTool.license;
    document.getElementById('modal-kali-status').textContent = activeTool.installation_status;
    document.getElementById('modal-dependencies').textContent = activeTool.dependencies;
    document.getElementById('modal-risk').textContent = activeTool.risk_classification;
    document.getElementById('modal-storage').textContent = `~${activeTool.estimated_storage_mb} MB`;
    document.getElementById('modal-install-guide').textContent = activeTool.installation_guide;

    const urlElem = document.getElementById('modal-url');
    if (activeTool.official_repo_url) {
      urlElem.innerHTML = `<a href="${escapeHtml(activeTool.official_repo_url)}" target="_blank" rel="noopener">${escapeHtml(activeTool.official_repo_url)}</a>`;
    } else {
      urlElem.textContent = 'None / Built-in';
    }

    // Learn Tab
    document.getElementById('modal-beginner').textContent = activeTool.beginner_explanation;
    document.getElementById('modal-intermediate').textContent = activeTool.intermediate_explanation;
    document.getElementById('modal-advanced').textContent = activeTool.advanced_explanation;
    document.getElementById('modal-mechanics').textContent = activeTool.internal_mechanics;
    document.getElementById('modal-ethics').textContent = activeTool.legal_ethical_boundaries;

    const defUl = document.getElementById('modal-defensive-list');
    defUl.innerHTML = '';
    (activeTool.defensive_applications || []).forEach(d => {
      const li = document.createElement('li');
      li.textContent = d;
      defUl.appendChild(li);
    });

    // Demonstrate Tab Initial Setup
    document.getElementById('modal-command-preview').textContent = activeTool.safe_command_syntax;
    document.getElementById('modal-terminal-output').textContent = activeTool.simulated_output;

    // Options Table
    const optTbody = document.getElementById('modal-options-tbody');
    optTbody.innerHTML = '';
    if (activeTool.options && activeTool.options.length > 0) {
      document.getElementById('modal-options-section').style.display = 'block';
      activeTool.options.forEach(o => {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td><code>${escapeHtml(o.flag)}</code></td>
          <td>${escapeHtml(o.description)}</td>
          <td><code>${escapeHtml(o.usage)}</code></td>
          <td>${escapeHtml(o.safety_notes)}</td>
        `;
        optTbody.appendChild(tr);
      });
    } else {
      document.getElementById('modal-options-section').style.display = 'none';
    }

    // Line breakdown
    renderLineBreakdown(activeTool.output_lines || []);

    // Documentation Tab
    const docsUl = document.getElementById('modal-docs-list');
    docsUl.innerHTML = '';
    (activeTool.documentation_urls || []).forEach(doc => {
      const li = document.createElement('li');
      li.innerHTML = `<a href="${escapeHtml(doc)}" target="_blank" rel="noopener">${escapeHtml(doc)}</a>`;
      docsUl.appendChild(li);
    });

    const prereqsUl = document.getElementById('modal-prereqs-list');
    prereqsUl.innerHTML = '';
    (activeTool.prerequisites || []).forEach(p => {
      const li = document.createElement('li');
      li.textContent = p;
      prereqsUl.appendChild(li);
    });

    const troublesList = document.getElementById('modal-troubleshooting-list');
    troublesList.innerHTML = '';
    (activeTool.troubleshooting || []).forEach(tr => {
      const item = document.createElement('div');
      item.className = 'troubleshoot-item';
      item.innerHTML = `
        <div class="trouble-err"><strong>Error:</strong> <code>${escapeHtml(tr.error)}</code></div>
        <div class="trouble-cause"><strong>Cause:</strong> ${escapeHtml(tr.cause)}</div>
        <div class="trouble-sol"><strong>Solution:</strong> ${escapeHtml(tr.solution)}</div>
      `;
      troublesList.appendChild(item);
    });
  }

  function updateDemonstrationView() {
    if (!activeTool) return;
    const banner = document.getElementById('simplification-banner');
    const simpTitle = document.getElementById('simp-title');
    const simpText = document.getElementById('simp-text');

    if (activeDemoLevel === 'xx_simpler') {
      banner.removeAttribute('hidden');
      simpTitle.textContent = '💡 Progressive Simplification (x.x Reteach)';
      simpText.textContent = activeTool.xx_simplification;
    } else if (activeDemoLevel === 'xxx_eli5') {
      banner.removeAttribute('hidden');
      simpTitle.textContent = '🧸 Explain Like I\'m 5 (x.x.x ELI5)';
      simpText.textContent = activeTool.xxx_eli5;
    } else {
      banner.setAttribute('hidden', 'true');
    }
  }

  async function triggerSimulationRun() {
    if (!activeTool) return;
    btnRunSimulation.disabled = true;
    btnRunSimulation.textContent = 'Running Offline Simulation...';

    try {
      const res = await fetch('/api/tools-hub/demonstrations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tool_id: activeTool.tool_id,
          level: activeDemoLevel,
        })
      });

      if (!res.ok) throw new Error('Simulation failed');
      const result = await res.json();

      document.getElementById('modal-terminal-output').textContent = result.simulated_output;
      renderLineBreakdown(result.line_by_line || []);
      showNotice(`Simulated demonstration completed for ${activeTool.name}. (Audit ID: ${result.audit_id})`);
    } catch (err) {
      console.warn('Simulation API failed:', err);
      showNotice('Simulation was not recorded. Audit unavailable; preserve history and resolve the error.');
    } finally {
      btnRunSimulation.disabled = false;
      btnRunSimulation.textContent = '▶ Run Offline Simulation';
    }
  }

  function renderLineBreakdown(lines) {
    const container = document.getElementById('modal-line-breakdown');
    container.innerHTML = '';

    if (!lines || lines.length === 0) {
      container.innerHTML = '<p class="text-dim">No line-by-line notes available for this preview.</p>';
      return;
    }

    lines.forEach(l => {
      const item = document.createElement('div');
      item.className = `line-item ${l.observation_type || 'direct_observation'}`;
      item.innerHTML = `
        <span class="line-text">${escapeHtml(l.output_text)}</span>
        <span class="line-expl">${escapeHtml(l.explanation)}</span>
      `;
      container.appendChild(item);
    });
  }

  async function loadAuditHistory(toolId) {
    const tbody = document.getElementById('modal-history-tbody');
    tbody.replaceChildren();
    const message = text => { const tr=document.createElement('tr');const td=document.createElement('td');td.colSpan=5;td.textContent=text;tr.appendChild(td);tbody.appendChild(tr); };
    try {
      const res = await fetch(`/api/tools-hub/history?tool_id=${encodeURIComponent(toolId)}`);
      if (!res.ok) throw new Error('History unavailable; no verification claimed');
      const records = await res.json();
      if (!records.length) { message('No local history. No experiment verified.');return; }
      for (const r of records) {
        const tr=document.createElement('tr');
        // This offline UI cannot authenticate any experimental or reviewer assertion.
        const kind=['SIMULATED_EXAMPLE','TEACHING_TEXT_ONLY'].includes(r.epistemic_status)?r.epistemic_status:'UNVERIFIED';
        const status=`UNVERIFIED ? ${kind}; claimed: ${r.claimed_epistemic_status || r.epistemic_status}`;
        const reason=`${r.notes || ''}\nUnverified operator label: ${r.operator || 'UNATTRIBUTED'} (not authenticated).\n${r.verification_reason || 'No independent authenticated execution evidence.'}`;
        for (const value of [r.timestamp,r.action,status,r.command,reason]) {
          const td=document.createElement('td');td.textContent=String(value ?? '');tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    } catch (err) { message('Audit history unavailable. No verified result is claimed.'); }
  }

  function showNotice(msg) {
    if (!noticeBox) return;
    noticeBox.textContent = msg;
    noticeBox.removeAttribute('hidden');
    setTimeout(() => {
      noticeBox.setAttribute('hidden', 'true');
    }, 4000);
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  function createFallbackDetail(tool) {
    return {
      tool_id: tool.id,
      name: tool.name,
      source: tool.source,
      category: tool.category,
      category_display: tool.category_display,
      purpose: tool.purpose,
      official_repo_url: tool.official_repo_url,
      documentation_urls: [tool.official_repo_url || 'https://kali.org'],
      license: tool.license || 'Open Source',
      dependencies: tool.dependencies || 'Standard runtime',
      installation_status: tool.installation_status,
      installation_guide: `Review manifest for ${tool.id}`,
      risk_classification: tool.risk_classification || 'SAFE_STATIC_READONLY',
      suitability: tool.suitability || 'OFFLINE_ANALYSIS',
      integration_priority: tool.integration_priority || 'P1',
      estimated_storage_mb: tool.estimated_storage_mb || 250,
      prerequisites: ['Authorized lab environment'],
      beginner_explanation: `${tool.name} is used for ${tool.category_display}.`,
      intermediate_explanation: `Conducts analysis safely offline.`,
      advanced_explanation: `Operates in accordance with risk class ${tool.risk_classification}.`,
      internal_mechanics: `Inspects artifacts using static parsing engines.`,
      defensive_applications: [`Defensive posture auditing: ${tool.purpose}`],
      legal_ethical_boundaries: 'Authorized testing only.',
      xx_simplification: `💡 Simplified: ${tool.name} scans files safely without running them.`,
      xxx_eli5: `🧸 ELI5: ${tool.name} is like a detective flashlight!`,
      safe_command_syntax: `${tool.id} --help`,
      options: [],
      simulated_output: `[SIMULATED OUTPUT - not executed]\n$ ${tool.id} --help\nUsage: ${tool.id} [options]`,
      output_lines: [],
      troubleshooting: [],
    };
  }

  document.getElementById('btn-copy-mount')?.addEventListener('click', () => window.copyToClipboard('fstab-instruction'));

  // Global helper for clipboard
  window.copyToClipboard = function (elemId) {
    const text = document.getElementById(elemId)?.textContent;
    if (text) {
      navigator.clipboard.writeText(text).then(() => {
        showNotice('Copied persistent fstab mount entry to clipboard!');
      });
    }
  };

})();
