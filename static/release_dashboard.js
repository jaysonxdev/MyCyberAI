/* Evidence collector UI: no execution, inferred PASS values or offline success fallback. */
(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  const text = (id, value) => { byId(id).textContent = String(value); };
  async function request(path, options) {
    const response = await fetch(path, options);
    if (!response.ok) throw new Error(`Request failed (${response.status}); no verification performed.`);
    return response.json();
  }
  function rows(container, values) {
    container.replaceChildren();
    for (const value of values) {
      const row = document.createElement('pre');
      row.className = 'code-box';
      row.textContent = JSON.stringify(value, null, 2);
      container.appendChild(row);
    }
  }
  async function loadManifest() {
    text('decision-text', 'HOLD: Loading evidence; no verification claimed.');
    try {
      const data = await request('/api/release/manifest');
      text('decision-text', data.readiness_decision);
      text('manifest-json-display', JSON.stringify(data, null, 2));
      const body = byId('phases-tbody'); body.replaceChildren();
      for (const phase of Object.values(data.phase_records)) {
        const tr = document.createElement('tr');
        for (const key of ['phase_number','phase_name','source_commit','current_state','test_count','human_review_status','real_model_validation','browser_validation','android_validation']) {
          const td = document.createElement('td'); td.textContent = String(phase[key]); tr.appendChild(td);
        }
        body.appendChild(tr);
      }
      rows(byId('findings-container'), data.security_findings);
    } catch (error) {
      text('decision-text', `HOLD: Evidence unavailable. ${error.message}`);
      text('manifest-json-display', 'Unavailable; historical values are not substituted.');
      byId('phases-tbody').replaceChildren();
      text('findings-container', 'No current static inspection available.');
    }
  }
  async function loadChecklist() {
    try { const data = await request('/api/release/checklist'); rows(byId('checklist-container'), data.items); }
    catch (error) { text('checklist-container', error.message); }
  }
  document.querySelectorAll('.tab-btn').forEach(button => {
    button.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(item => { item.classList.remove('active'); item.setAttribute('aria-selected','false'); });
      document.querySelectorAll('.tab-pane').forEach(item => item.classList.remove('active'));
      button.classList.add('active'); button.setAttribute('aria-selected','true');
      byId(button.getAttribute('data-tab')).classList.add('active');
    });
  });
  document.querySelectorAll('[data-rollback]').forEach(button => {
    button.addEventListener('click', async () => {
      const output = byId('rollback-output-box'); output.style.display = 'block';
      output.textContent = 'Requesting a plan only. No restoration will run.'; button.disabled = true;
      try {
        const data = await request('/api/release/rollback-dryrun', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({subsystem:button.dataset.rollback,target_version:button.dataset.version})});
        output.textContent = 'SIMULATED PLAN ONLY ? NOT EXECUTED OR VERIFIED\n' + JSON.stringify(data,null,2);
      } catch (error) { output.textContent = `Plan unavailable: ${error.message}`; }
      finally { button.disabled = false; }
    });
  });
  byId('btn-refresh-manifest').addEventListener('click', () => { loadManifest(); loadChecklist(); });
  byId('btn-run-audit').addEventListener('click', async () => {
    try { rows(byId('findings-container'), await request('/api/release/security-audit')); }
    catch (error) { text('findings-container', `Static inspection unavailable: ${error.message}`); }
  });
  loadManifest(); loadChecklist();
})();
