/**
 * Secure File Upload & Reverse Engineering Workspace frontend controller.
 * Handles chunked streaming uploads, local path ingest, quarantined sample management,
 * simulation-only adapter runs (Ghidra, capa, Volatility 3, YARA-X), and beginner explanations.
 */
(() => {
    let currentUploadSession = null;
    let selectedSampleId = null;

    async function fetchJson(url, options = {}) {
        const res = await fetch(url, options);
        if (!res.ok) {
            let msg = `Request failed: ${res.status}`;
            try {
                const err = await res.json();
                msg = err.detail || msg;
            } catch (_) {}
            throw new Error(msg);
        }
        return res.json();
    }

    function showStatus(text, isError = false) {
        const el = document.getElementById('analysis-notice');
        if (el) {
            el.textContent = text;
            el.className = isError ? 'notice-error' : 'notice-success';
            el.hidden = false;
            setTimeout(() => { if (el.textContent === text) el.hidden = true; }, 6000);
        }
    }

    async function loadSamples() {
        const container = document.getElementById('analysis-samples-list');
        if (!container) return;
        try {
            const data = await fetchJson('/api/analysis/samples?limit=50');
            if (!data.samples || data.samples.length === 0) {
                container.innerHTML = '<p class="lesson-help">No quarantined samples yet. Upload or ingest a file above.</p>';
                return;
            }
            container.innerHTML = `
                <table class="analysis-table" style="width: 100%; border-collapse: collapse; font-size: 0.9rem;">
                    <thead>
                        <tr style="text-align: left; border-bottom: 1px solid #334155;">
                            <th style="padding: 6px;">File</th>
                            <th style="padding: 6px;">Type</th>
                            <th style="padding: 6px;">Size</th>
                            <th style="padding: 6px;">SHA-256</th>
                            <th style="padding: 6px;">Status</th>
                            <th style="padding: 6px;">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${data.samples.map(s => `
                            <tr style="border-bottom: 1px solid #1e293b;">
                                <td style="padding: 6px; font-weight: bold;">${s.filename}</td>
                                <td style="padding: 6px;"><span class="badge badge-type">${s.detected_type}</span></td>
                                <td style="padding: 6px;">${(s.file_size / 1024).toFixed(1)} KB</td>
                                <td style="padding: 6px; font-family: monospace;" title="${s.sha256}">${s.sha256.slice(0, 10)}…</td>
                                <td style="padding: 6px;"><span class="badge badge-status">${s.status}</span></td>
                                <td style="padding: 6px;">
                                    <button class="btn-sm btn-analyze" data-sample-id="${s.id}">Analyze</button>
                                    <button class="btn-sm btn-delete" data-sample-id="${s.id}">Delete</button>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            `;

            container.querySelectorAll('.btn-analyze').forEach(b => {
                b.onclick = () => runAnalysis(b.dataset.sampleId);
            });
            container.querySelectorAll('.btn-delete').forEach(b => {
                b.onclick = () => deleteSample(b.dataset.sampleId);
            });
        } catch (err) {
            showStatus(`Failed to load samples: ${err.message}`, true);
        }
    }

    async function runAnalysis(sampleId) {
        selectedSampleId = sampleId;
        showStatus('Running simulation-only analysis pipeline…');
        const resultsEl = document.getElementById('analysis-results-panel');
        if (resultsEl) {
            resultsEl.hidden = false;
            resultsEl.innerHTML = '<p>Analyzing sample via simulation adapters (Ghidra, capa, Volatility 3, YARA-X)…</p>';
        }
        try {
            const res = await fetchJson(`/api/analysis/samples/${sampleId}/analyze`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({}),
            });
            showStatus('Simulated analysis completed successfully!');
            renderAnalyses(sampleId, res.analyses);
            loadSamples();
        } catch (err) {
            showStatus(`Analysis failed: ${err.message}`, true);
            if (resultsEl) resultsEl.innerHTML = `<p style="color: #ef4444;">Error: ${err.message}</p>`;
        }
    }

    function renderAnalyses(sampleId, analyses) {
        const resultsEl = document.getElementById('analysis-results-panel');
        if (!resultsEl) return;
        resultsEl.hidden = false;
        resultsEl.innerHTML = `
            <div class="simulation-banner" style="background: #1e1b4b; border: 1px solid #6366f1; padding: 10px; border-radius: 6px; margin-bottom: 12px;">
                <strong>⚠️ SIMULATED EDUCATIONAL OUTPUT:</strong> External tools were not executed on the host system.
            </div>
            <div class="analyses-container">
                ${analyses.map(a => `
                    <div class="analysis-card" style="background: #0f172a; border: 1px solid #334155; padding: 12px; margin-bottom: 12px; border-radius: 6px;">
                        <div style="display: flex; justify-content: space-between; align-items: center;">
                            <h3 style="margin: 0; color: #38bdf8;">${a.tool_key.toUpperCase()} <small>(${a.tool_version})</small></h3>
                            <span class="badge" style="background: #334155;">Mode: SIMULATION_ONLY</span>
                        </div>
                        <p style="margin: 6px 0; color: #94a3b8;">${a.findings_summary}</p>
                        <div class="beginner-explanation" style="background: #1e293b; padding: 10px; border-radius: 4px; margin: 8px 0;">
                            <strong>Teacher's Plain-English Explanation:</strong>
                            <div class="expl-body" id="expl-${a.id}" style="margin-top: 4px; white-space: pre-wrap;">${a.beginner_explanation}</div>
                            <button class="btn-sm btn-simplify" data-analysis-id="${a.id}" style="margin-top: 8px;">x.x: Make it simpler</button>
                        </div>
                        <details style="margin-top: 8px;">
                            <summary style="cursor: pointer; color: #a5b4fc;">Inspect Raw Simulated Output</summary>
                            <pre style="background: #020617; padding: 8px; border-radius: 4px; overflow-x: auto; font-size: 0.85rem;">${
                                a.findings_detail ? (typeof a.findings_detail === 'string' ? a.findings_detail : JSON.stringify(a.findings_detail, null, 2)) : ''
                            }</pre>
                        </details>
                    </div>
                `).join('')}
            </div>
        `;

        resultsEl.querySelectorAll('.btn-simplify').forEach(b => {
            b.onclick = async () => {
                const aId = b.dataset.analysisId;
                try {
                    const data = await fetchJson(`/api/analysis/samples/${sampleId}/analyses/${aId}/explain?simplify=true`);
                    const targetEl = document.getElementById(`expl-${aId}`);
                    if (targetEl) targetEl.innerText = data.explanation;
                    b.disabled = true;
                    b.innerText = 'Simplified';
                } catch (err) {
                    showStatus(`Simplification error: ${err.message}`, true);
                }
            };
        });
    }

    async function deleteSample(sampleId) {
        if (!confirm('Are you sure you want to remove this quarantined sample and its analyses?')) return;
        try {
            await fetchJson(`/api/analysis/samples/${sampleId}`, { method: 'DELETE' });
            showStatus('Sample removed from quarantine.');
            loadSamples();
            const resultsEl = document.getElementById('analysis-results-panel');
            if (resultsEl) resultsEl.hidden = true;
        } catch (err) {
            showStatus(`Failed to delete sample: ${err.message}`, true);
        }
    }

    // Direct Upload Handler
    async function handleDirectUpload(file) {
        showStatus(`Uploading ${file.name} to quarantine…`);
        const reader = new FileReader();
        reader.onload = async () => {
            try {
                const b64 = reader.result.split(',')[1];
                const res = await fetchJson('/api/analysis/upload/direct', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        filename: file.name,
                        content_b64: b64,
                        notes: 'Uploaded via Studio Analysis Workspace interface',
                    }),
                });
                showStatus(`Sample ${file.name} quarantined successfully!`);
                loadSamples();
            } catch (err) {
                showStatus(`Upload failed: ${err.message}`, true);
            }
        };
        reader.readAsDataURL(file);
    }

    // Local Ingest Handler
    async function handleLocalIngest(pathStr) {
        if (!pathStr) return;
        showStatus(`Ingesting local file ${pathStr} into quarantine…`);
        try {
            await fetchJson('/api/analysis/ingest-local', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    file_path: pathStr,
                    notes: 'Ingested from host path',
                }),
            });
            showStatus('Local file quarantined successfully!');
            loadSamples();
        } catch (err) {
            showStatus(`Ingest failed: ${err.message}`, true);
        }
    }

    function init() {
        const fileInput = document.getElementById('analysis-file-input');
        const uploadBtn = document.getElementById('analysis-upload-btn');
        const localPathInput = document.getElementById('analysis-local-path');
        const localIngestBtn = document.getElementById('analysis-ingest-btn');
        const refreshBtn = document.getElementById('analysis-refresh-btn');

        if (uploadBtn && fileInput) {
            uploadBtn.onclick = () => fileInput.click();
            fileInput.onchange = () => {
                if (fileInput.files.length > 0) {
                    handleDirectUpload(fileInput.files[0]);
                }
            };
        }

        if (localIngestBtn && localPathInput) {
            localIngestBtn.onclick = () => {
                handleLocalIngest(localPathInput.value.trim());
            };
        }

        if (refreshBtn) {
            refreshBtn.onclick = loadSamples;
        }

        // Sidebar navigation integration
        const navBtn = document.getElementById('btn-analysis-workspace');
        if (navBtn) {
            navBtn.onclick = () => {
                document.querySelectorAll('main > section').forEach(s => s.hidden = true);
                const view = document.getElementById('analysis-view');
                if (view) view.hidden = false;
                loadSamples();
            };
        }

        const backBtn = document.getElementById('analysis-back');
        if (backBtn) {
            backBtn.onclick = () => {
                const view = document.getElementById('analysis-view');
                if (view) view.hidden = true;
                const chatView = document.getElementById('chat-view');
                if (chatView) chatView.hidden = false;
            };
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
