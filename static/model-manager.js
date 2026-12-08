'use strict';
(function() {
  const $ = id => document.getElementById(id);

  function setNotice(text, isError = false) {
    const el = $('model-manager-notice');
    if (!el) return;
    el.textContent = text;
    el.className = isError ? 'notice-error' : 'notice-success';
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return 'Unknown size';
    const gb = bytes / (1024 * 1024 * 1024);
    return gb.toFixed(1) + ' GB';
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: { 'Content-Type': 'application/json', ...options.headers }
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.detail || `Request failed (${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async function loadModelManager() {
    const activeEl = $('model-active-card');
    const installedEl = $('model-installed-list');
    const candidatesEl = $('model-candidates-list');
    if (!activeEl || !installedEl || !candidatesEl) return;

    try {
      setNotice('Loading models...');
      const data = await api('/api/models');
      setNotice('');

      const active = data.active_model;
      const isExp = data.is_experimental;
      const label = data.active_label || active;

      // Render Active Model Card
      activeEl.replaceChildren();
      const activeCard = document.createElement('div');
      activeCard.className = 'model-card is-active';
      activeCard.innerHTML = `
        <div class="model-card-header">
          <div>
            <div class="model-name">${escapeHtml(active)}</div>
            <div class="model-meta">${escapeHtml(label)}</div>
          </div>
          <span class="model-badge badge-active">ACTIVE</span>
        </div>
        <div class="model-badges">
          ${isExp ? '<span class="model-badge badge-experimental">EXPERIMENTAL / COMMUNITY</span>' : ''}
          <span class="model-badge">${escapeHtml(data.active_tier || 'standard')}</span>
        </div>
        <p class="model-desc">Current local model actively handling prompts and lessons. Model selection is pinned during generation.</p>
      `;
      activeEl.appendChild(activeCard);

      // Render Installed Models
      installedEl.replaceChildren();
      const installedGrid = document.createElement('div');
      installedGrid.className = 'model-grid';

      if (!data.installed || data.installed.length === 0) {
        installedEl.innerHTML = '<p class="lesson-help">No models found in local Ollama instance. Run <code>ollama serve</code> or pull a model.</p>';
      } else {
        data.installed.forEach(m => {
          const card = document.createElement('div');
          const isCurrent = m.tag === active;
          card.className = 'model-card' + (isCurrent ? ' is-active' : '');

          const badgesHtml = [
            isCurrent ? '<span class="model-badge badge-active">CURRENT</span>' : '',
            m.is_experimental ? '<span class="model-badge badge-experimental">EXPERIMENTAL</span>' : '',
            m.tier === 'preferred' ? '<span class="model-badge badge-preferred">PREFERRED</span>' : '',
            m.tier === 'fallback' ? '<span class="model-badge badge-fallback">FALLBACK</span>' : '',
            `<span class="model-badge">${escapeHtml(m.quantization || 'Q4')}</span>`
          ].filter(Boolean).join(' ');

          const paramsText = m.parameter_size || 'Unknown params';
          const sizeText = formatBytes(m.size_bytes);

          card.innerHTML = `
            <div class="model-card-header">
              <span class="model-name">${escapeHtml(m.tag)}</span>
            </div>
            <div class="model-badges">${badgesHtml}</div>
            <div class="model-meta">Parameters: ${escapeHtml(paramsText)} · Size: ${sizeText} · Format: ${escapeHtml(m.details?.format || 'gguf')}</div>
            <div class="model-actions">
              <button type="button" class="${isCurrent ? '' : 'primary'}" ${isCurrent ? 'disabled' : ''} data-select-model="${escapeHtml(m.tag)}">
                ${isCurrent ? 'Active Model' : 'Switch to this model'}
              </button>
            </div>
          `;

          const btn = card.querySelector('button[data-select-model]');
          if (btn && !isCurrent) {
            btn.onclick = () => selectModel(m.tag);
          }
          installedGrid.appendChild(card);
        });
        installedEl.appendChild(installedGrid);
      }

      // Render Candidates Catalog
      candidatesEl.replaceChildren();
      const candidatesGrid = document.createElement('div');
      candidatesGrid.className = 'model-grid';

      (data.candidate_catalog || []).forEach(c => {
        const card = document.createElement('div');
        const isCurrent = c.id === active;
        card.className = 'model-card' + (isCurrent ? ' is-active' : '');

        const badgesHtml = [
          isCurrent ? '<span class="model-badge badge-active">CURRENT</span>' : '',
          c.is_installed ? '<span class="model-badge badge-installed">INSTALLED</span>' : '<span class="model-badge badge-missing">NOT INSTALLED</span>',
          c.is_experimental ? '<span class="model-badge badge-experimental">EXPERIMENTAL / COMMUNITY</span>' : '',
          c.tier === 'preferred' ? '<span class="model-badge badge-preferred">PREFERRED CANDIDATE</span>' : '',
          c.tier === 'fallback' ? '<span class="model-badge badge-fallback">FALLBACK CANDIDATE</span>' : ''
        ].filter(Boolean).join(' ');

        card.innerHTML = `
          <div class="model-card-header">
            <div>
              <span class="model-name">${escapeHtml(c.id)}</span>
              <div class="model-meta">${escapeHtml(c.label)}</div>
            </div>
          </div>
          <div class="model-badges">${badgesHtml}</div>
          <p class="model-desc">${escapeHtml(c.description || '')}</p>
          <div class="model-meta">Recommended context: ${escapeHtml(String(c.recommended_ctx || 8192))} tokens</div>
          ${!c.is_installed ? `
            <p class="lesson-help">To install manually in your terminal:</p>
            <div class="model-command">ollama run ${escapeHtml(c.id)}</div>
          ` : ''}
          <div class="model-actions">
            ${c.is_installed ? `
              <button type="button" class="${isCurrent ? '' : 'primary'}" ${isCurrent ? 'disabled' : ''} data-candidate-select="${escapeHtml(c.id)}">
                ${isCurrent ? 'Active Model' : 'Switch to this model'}
              </button>
            ` : `
              <button type="button" disabled title="Install via Ollama CLI first">Not installed locally</button>
            `}
          </div>
        `;

        const btn = card.querySelector('button[data-candidate-select]');
        if (btn && !isCurrent) {
          btn.onclick = () => selectModel(c.id);
        }
        candidatesGrid.appendChild(card);
      });
      candidatesEl.appendChild(candidatesGrid);

    } catch (err) {
      setNotice(`Failed to load model overview: ${err.message}`, true);
    }
  }

  async function selectModel(tag) {
    if (!tag) return;
    try {
      setNotice(`Selecting model ${tag}...`);
      const res = await api('/api/models/select', {
        method: 'POST',
        body: JSON.stringify({ model: tag })
      });
      setNotice(`Switched active model to ${res.active_model}. (${res.status})`);
      await loadModelManager();
      if (typeof window.status === 'function') {
        window.status();
      }
    } catch (err) {
      if (err.status === 400 && err.data && err.data.detail) {
        setNotice(`Model selection failed: ${err.data.detail}`, true);
      } else if (err.status === 409) {
        setNotice('Cannot switch models while a response is generating. Please wait.', true);
      } else {
        setNotice(`Model selection error: ${err.message}`, true);
      }
    }
  }

  async function rollbackToDefault() {
    try {
      setNotice('Rolling back to default fallback model...');
      const res = await api('/api/models/rollback', {
        method: 'POST'
      });
      setNotice(`Rolled back active model to ${res.active_model}.`);
      await loadModelManager();
      if (typeof window.status === 'function') {
        window.status();
      }
    } catch (err) {
      setNotice(`Rollback failed: ${err.message}`, true);
    }
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  window.initModelManager = function() {
    const refreshBtn = $('model-refresh');
    if (refreshBtn) refreshBtn.onclick = loadModelManager;

    const rollbackBtn = $('model-rollback');
    if (rollbackBtn) rollbackBtn.onclick = rollbackToDefault;

    const panel = $('model-manager-panel');
    if (panel) {
      panel.addEventListener('toggle', (e) => {
        if (e.target.open) loadModelManager();
      });
    }

    window.addEventListener('mycyberai-status', (e) => {
      const panel = $('model-manager-panel');
      if (panel && panel.open) {
        loadModelManager();
      }
    });
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', window.initModelManager);
  } else {
    window.initModelManager();
  }
})();
