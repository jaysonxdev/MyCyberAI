/* Inert simulation renderer. No iframe, arbitrary URL, terminal or lab calls.
Supports both practical offline laboratory demonstrations (11 lessons) and
conceptual security demonstrations (7 topics).
*/
(() => {
  const panel = document.getElementById('demo-panel');
  const topic = document.getElementById('demo-topic');
  let step = 0, paused = true, revision = 0;
  let practicalCache = {};
  const practicalTopics = new Set();

  function text(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent=value;
  }

  async function bounded(url, options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const response = await fetch(url, { ...options, signal: controller.signal });
      if (!response.ok) throw Error('Unavailable');
      return await response.json();
    } finally {
      clearTimeout(timer);
    }
  }

  function isPractical(val) {
    if (practicalTopics.has(val)) return true;
    return ['c_compilation', 'toy_firmware_struct', 'elf_inspection', 'binary_strings',
            'assembly_basics', 'file_permissions', 'process_inspection',
            'network_protocol_simulation', 'input_handling', 'signature_verification',
            'vulnerability_remediation'].includes(val);
  }

  async function render() {
    const mine = ++revision;
    const explain = document.getElementById('demo-explain');
    if (explain) explain.disabled = true;
    for (const key of ['title', 'explanation', 'request', 'response', 'terminal', 'detection', 'defense']) {
      text('demo-' + key, '');
    }
    const nextBtn = document.getElementById('demo-next');
    const prevBtn = document.getElementById('demo-prev');
    if (nextBtn) nextBtn.disabled = true;
    text('demo-status', paused ? 'Paused — SIMULATED' : 'Ready to step — SIMULATED');

    try {
      const selectedVal = topic.value;
      if (!selectedVal) return;

      if (isPractical(selectedVal)) {
        // Render practical demonstration from proposal / simulated catalog
        let prop = practicalCache[selectedVal];
        if (!prop) {
          prop = await bounded('/api/demonstrations/practical/propose', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ experiment_id: selectedVal }),
          });
          practicalCache[selectedVal] = prop;
        }
        if (mine !== revision) return;

        const headings = [
          'Objective & Safety Verification',
          'Command & Effects Inspection',
          'Deterministic Simulated Execution',
          'Defensive Remediation & Verified Cleanup',
        ];

        text('demo-title', `${prop.title}: ${step + 1}/4 — ${headings[step]}`);

        if (step === 0) {
          text('demo-explanation', `[SIMULATED - Disposable Offline Sandbox - Zero Real Subprocesses]\n\n${prop.objective}\nCategory: ${prop.category}`);
          text('demo-request', `Proposed commands:\n` + (prop.proposed_commands || []).join('\n'));
          text('demo-response', `Expected effects:\n` + (prop.expected_effects || []).join('\n'));
          text('demo-terminal', `SIMULATED PROPOSAL — awaiting stepping:\n${prop.approval_prompt}\nNo action has run yet.`);
          text('demo-detection', 'Safety Guard: Commands are constrained to allowlisted educational binaries.');
          text('demo-defense', prop.beginner_explanation || 'Examine privilege and memory safety boundaries.');
        } else if (step === 1) {
          text('demo-explanation', `Step 2: Inspecting commands and security invariants in isolated sandbox.`);
          text('demo-request', (prop.proposed_commands || []).join('\n'));
          text('demo-response', (prop.expected_effects || []).join('\n'));
          const cmdTraces = (prop.proposed_commands || []).map((cmd, i) => `$ ${cmd}\n# Effect: ${(prop.expected_effects || [])[i] || 'Execution'}`).join('\n\n');
          text('demo-terminal', `SIMULATED PLAN TRACE:\n${cmdTraces}`);
          text('demo-detection', 'Boundary Check: Loopback only, no external sockets, no privilege escalation.');
          text('demo-defense', prop.beginner_explanation || '');
        } else if (step === 2) {
          text('demo-explanation', `Step 3: Deterministic simulation output generated from curriculum fixtures.`);
          text('demo-request', (prop.proposed_commands || []).join('\n'));
          text('demo-response', 'Simulation successful: 0 subprocesses spawned on host.');
          const simOutputs = Object.entries(prop.simulated_outputs || {}).map(([cmd, out]) => `$ ${cmd}\n${out[1]}${out[2]}`).join('\n\n');
          text('demo-terminal', `SIMULATED OUTPUT — not executed:\n${simOutputs}`);
          text('demo-detection', 'Audit Log: Cryptographic digest recorded for each simulation step.');
          text('demo-defense', prop.beginner_explanation || '');
        } else {
          text('demo-explanation', `Step 4: Cleanup verified and defensive principles reviewed.`);
          text('demo-request', 'Cleanup tasks:\n' + (prop.cleanup_plan || []).join('\n'));
          text('demo-response', 'SIMULATED cleanup complete: no host objects existed.');
          text('demo-terminal', `SIMULATED CLEANUP VERIFIED:\n✔ Ephemeral sandbox directory deleted\n✔ Zero lingering host processes\n✔ Zero network sockets opened\n\nSIMPLIFIED SUMMARY (x.x):\n${prop.simplified_summary || ''}`);
          text('demo-detection', 'Defensive Integrity: Audit receipt generated and verified.');
          text('demo-defense', prop.beginner_explanation || '');
        }

        if (prevBtn) prevBtn.disabled = step === 0;
        if (nextBtn) nextBtn.disabled = step === 3 || paused;
        if (explain) explain.disabled = false;
        return;
      }

      // Legacy conceptual preview
      const data = await bounded('/api/demonstrations/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          topic: selectedVal,
          step,
          level: document.getElementById('teaching-level')?.value || 'beginner',
          depth: document.getElementById('explanation-depth')?.value || 'deep',
          source: 'SIMULATED',
        }),
      });
      if (mine !== revision) return;
      if (data.source !== 'SIMULATED' || data.execution_enabled !== false || data.topic !== selectedVal || data.step !== step) {
        throw Error('Invalid source/state');
      }
      text('demo-title', `${data.title}: ${step + 1}/4 — ${data.heading}`);
      for (const key of ['explanation', 'request', 'response', 'terminal', 'detection', 'defense']) {
        text('demo-' + key, data[key]);
      }
      if (prevBtn) prevBtn.disabled = step === 0;
      if (nextBtn) nextBtn.disabled = step === 3 || paused;
      if (explain) explain.disabled = false;
    } catch {
      if (mine === revision) {
        paused = true;
        text('demo-status', 'STOP — preview unavailable; resume to retry. No action performed.');
      }
    }
  }

  document.getElementById('demo-toggle').onclick = async () => {
    panel.hidden = !panel.hidden;
    if (!topic.options.length) {
      try {
        const [practicalData, legacyData] = await Promise.all([
          bounded('/api/demonstrations/practical/catalog').catch(() => ({ experiments: [] })),
          bounded('/api/demonstrations').catch(() => ({ topics: [] })),
        ]);

        if (practicalData && practicalData.experiments && practicalData.experiments.length) {
          for (const item of practicalData.experiments) {
            const opt = document.createElement('option');
            opt.value = item.id;
            opt.textContent = `[Practical] ${item.title}`;
            practicalTopics.add(item.id);
            topic.append(opt);
          }
        }

        if (legacyData && legacyData.topics && legacyData.topics.length) {
          for (const item of legacyData.topics) {
            const opt = document.createElement('option');
            opt.value = item.id;
            opt.textContent = `[Conceptual] ${item.title}`;
            topic.append(opt);
          }
        }
      } catch {
        text('demo-status', 'STOP — catalog unavailable. Close and reopen to retry.');
        return;
      }
    }
    if (!panel.hidden) render();
  };

  topic.onchange = () => {
    step = 0;
    paused = true;
    render();
  };

  const prev = document.getElementById('demo-prev');
  if (prev) {
    prev.onclick = () => {
      step = Math.max(0, step - 1);
      render();
    };
  }

  const next = document.getElementById('demo-next');
  if (next) {
    next.onclick = () => {
      if (!paused) {
        step = Math.min(3, step + 1);
        render();
      }
    };
  }

  const pause = document.getElementById('demo-pause');
  if (pause) {
    pause.onclick = () => {
      paused = !paused;
      render();
    };
  }

  const replay = document.getElementById('demo-replay');
  if (replay) {
    replay.onclick = () => {
      step = 0;
      paused = true;
      render();
    };
  }

  const toyRun = document.getElementById('demo-toy-run');
  if (toyRun) {
    toyRun.onclick = () => {
      const inputEl = document.getElementById('demo-toy-input');
      const value = (inputEl ? inputEl.value : '').slice(0, 256);
      text('demo-toy-output', 'SIMULATED browser exercise — no request, SQL or script execution.\n' +
        (topic.value === 'sqli' && /\bor\s+1\s*=\s*1/i.test(value)
          ? 'Toy pattern matched: a concatenated predicate could broaden results; a bound parameter stays data.'
          : topic.value === 'xss'
          ? 'Safe text sink renders your input literally: ' + value
          : 'Fictional input recorded as inert text: ' + value));
    };
  }

  for (const id of ['teaching-level', 'explanation-depth']) {
    const el = document.getElementById(id);
    if (el) {
      el.addEventListener('change', () => {
        if (!panel.hidden) render();
      });
    }
  }

  const explain = document.getElementById('demo-explain');
  if (explain) {
    explain.onclick = () => {
      if (explain.disabled) return;
      const prompt = document.getElementById('prompt');
      if (prompt) {
        const titleText = document.getElementById('demo-title')?.textContent || topic.value;
        prompt.value = `Explain the SIMULATED demonstration ${topic.value}, step ${step + 1}: ${titleText}. No execution occurred. Focus on internals, detection and defense.`;
        prompt.focus();
      }
    };
  }
})();
