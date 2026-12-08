/* Phase 3 learning and research dashboard. Renders with textContent only (no HTML is ever built from data); talks only to /api/phase3/.
   It runs nothing: no tool, no scan, no model. Labels are checked: anything not SIMULATED, OBSERVED or HEURISTIC is shown as UNLABELED. */
(() => {
 const get = id => document.getElementById(id);
 const LABELS = ['SIMULATED', 'OBSERVED', 'HEURISTIC'];
 let revision = 0;
 async function request(path, body) {
   const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 15000);
   try {
     const r = await fetch('/api/phase3/' + path, {method: body === undefined ? 'GET' : 'POST', headers: {'Content-Type': 'application/json'},
       ...(body === undefined ? {} : {body: JSON.stringify(body)}), signal: controller.signal});
     const d = await r.json();
     if (!r.ok) throw Error(typeof d.detail === 'string' ? d.detail : (d.detail && d.detail.message) || 'Request refused');
     return d;
   } finally { clearTimeout(timer); }
 }
 function el(tag, text, cls) {
   const node = document.createElement(tag);
   if (text !== undefined && text !== null) node.textContent = String(text);
   if (cls) node.className = cls;
   return node;
 }
 function clear(node) { node.textContent = ''; }
 function badge(label) {
   if (!LABELS.includes(label)) return el('span', 'UNLABELED (treat as unverified)', 'p3-badge p3-unlabeled');
   return el('span', label, 'p3-badge p3-' + label.toLowerCase());
 }
 function row(label, ...parts) {
   const node = el('div', null, 'p3-row');
   if (label) node.appendChild(badge(label));
   for (const part of parts) node.appendChild(typeof part === 'string' ? el('span', ' ' + part) : part);
   return node;
 }
 function section(container, title, label) {
   clear(container);
   const head = el('h4', title);
   if (label) head.appendChild(badge(label));
   container.appendChild(head);
 }
 function notice(text) { get('p3-notice').textContent = text; }
 function span(s) { return s.doc_id + ' lines ' + s.line_start + '-' + s.line_end; }

 function renderLegend(data) {
   const box = get('p3-legend');
   clear(box);
   for (const label of LABELS) box.appendChild(row(label, (data.legend && data.legend[label]) || ''));
   for (const text of data.notices || []) box.appendChild(el('p', text));
 }
 function renderResearch(research) {
   const approved = get('p3-approved');
   section(approved, 'Approved sample documents', 'OBSERVED');
   for (const item of research.approved || []) {
     const line = row(null, item.title + ' (' + item.doc_id + ') - ' + (item.ingested ? 'ingested' : 'not ingested') + ' ');
     const button = el('button', 'Ingest (local file, hash-checked)');
     button.disabled = !!item.ingested;
     button.addEventListener('click', () => ingest(item.doc_id));
     line.appendChild(button);
     approved.appendChild(line);
   }
   const topics = get('p3-topics');
   section(topics, 'Research topic history (names are keyword guesses)', 'HEURISTIC');
   if (!(research.topics || []).length) topics.appendChild(el('p', 'No research history yet. Ingest a sample document.'));
   for (const t of research.topics || []) topics.appendChild(row(null, t.topic + ': ' + t.documents + ' document(s), ' + t.claims_checked + ' claim(s) checked, last ' + (t.last_activity || 'never')));
   const docs = get('p3-documents');
   section(docs, 'Ingested documents', 'OBSERVED');
   for (const d of research.documents || []) {
     const near = d.near_dup_of ? ' - near-duplicate of ' + d.near_dup_of + ' (counts as one source)' : '';
     const line = row(null, d.title + ' [' + d.topic + ', ' + d.topic_confidence + ' confidence, keyword guess]' + near + ' ');
     const button = el('button', 'View source and spans');
     button.addEventListener('click', () => viewDocument(d.doc_id));
     line.appendChild(button);
     docs.appendChild(line);
   }
   const history = get('p3-history');
   section(history, 'Research history (append-only log)', 'OBSERVED');
   for (const h of research.recent_history || []) history.appendChild(row(null, (h.created_at || '') + ' ' + h.event + ' ' + h.subject));
 }
 function renderSource(view) {
   const box = get('p3-source');
   section(box, 'Source viewer: ' + view.document.title, 'OBSERVED');
   box.appendChild(el('p', 'Local approved file, SHA-256 ' + view.document.doc_sha256 + '. Topic label: ' + view.document.topic + ' (keyword guess).'));
   for (const c of view.chunks) {
     box.appendChild(el('p', view.document.doc_id + ' lines ' + c.line_start + '-' + c.line_end + (c.section ? ' - ' + c.section : '')));
     box.appendChild(el('pre', c.text));
   }
 }
 function renderEvidence(summary) {
   const box = get('p3-evidence');
   section(box, 'Claim check: facts, uncertain, unsupported', 'HEURISTIC');
   box.appendChild(el('p', 'Word-overlap check against the ingested sample documents only. It is not verification and a cited span is not proof.'));
   if (summary.notice) box.appendChild(el('p', summary.notice));
   for (const [title, key] of [['Facts (a cited span matched)', 'facts'], ['Uncertain', 'uncertain'], ['Unsupported (no matching span; not shown false)', 'unsupported']]) {
     box.appendChild(el('h5', title + ': ' + (summary[key] || []).length));
     for (const item of summary[key] || []) {
       const line = row(item.label, item.claim + (item.reasons.length ? ' (' + item.reasons.join(', ') + ')' : ''));
       box.appendChild(line);
       for (const s of item.evidence || []) {
         box.appendChild(el('p', 'Evidence ' + span(s) + ' (overlap ' + s.coverage + '): "' + s.quote + '"', 'p3-evidence'));
       }
     }
   }
 }
 function renderLearning(learning) {
   const progress = get('p3-progress');
   section(progress, 'Learning progress (study signals, not grades)', 'OBSERVED');
   for (const t of learning.tools || []) {
     progress.appendChild(row(null, t.title + ': ' + t.state + ' (views ' + t.views + ', correct ' + t.correct + ', incorrect ' + t.incorrect + ', x.x requests ' + t.reteach_requests +
       '); suggested level ' + t.suggested_level));
   }
   progress.appendChild(el('p', learning.caveat || ''));
   const weak = get('p3-weak');
   section(weak, 'Study points to review', 'HEURISTIC');
   const items = (learning.weak && learning.weak.weak) || [];
   if (!items.length) weak.appendChild(el('p', 'No study point is flagged. That is not a statement about what you understand.'));
   for (const w of items) weak.appendChild(row(null, w.tool_title + ' - ' + w.study_point_title + ' (' + w.confidence + ')'));
   const next = get('p3-recommended');
   section(next, 'Recommended next lessons (suggestions)', 'HEURISTIC');
   for (const r of (learning.recommended && learning.recommended.recommendations) || []) next.appendChild(row(r.label, r.action + ' ' + r.title + (r.study_point_title ? ' - ' + r.study_point_title : '') + ' [' + r.reason + '], level ' + r.suggested_level));
 }
 function renderExercises(data) {
   const box = get('p3-exercises');
   section(box, 'Practice exercises from approved lesson text (self-check, ungraded)');
   for (const e of data.exercises || []) {
     box.appendChild(row(e.label, e.tool_id + ' / ' + e.kind + ' / ' + e.study_point + ' (' + e.why_selected + ')'));
     box.appendChild(el('p', e.prompt));
     box.appendChild(el('p', 'Lesson text to compare: ' + e.reference, 'p3-reference'));
   }
   box.appendChild(el('p', data.caveat || ''));
 }
 function renderTemplates(experiments) {
   const select = get('p3-template');
   clear(select);
   for (const t of experiments.templates || []) { const option = el('option', t.title); option.value = t.template; select.appendChild(option); }
 }
 function renderPlan(data) {
   if (!data || !data.plan || data.label !== 'SIMULATED' || data.plan.label !== 'SIMULATED' || !data.report || data.report.results_label !== 'SIMULATED') {
     notice('The experiment response was not labelled SIMULATED, so it is not shown.');
     return;
   }
   const box = get('p3-experiment');
   section(box, 'Experiment plan and report', 'SIMULATED');
   box.appendChild(el('p', data.plan.banner));
   box.appendChild(el('p', 'OBSERVED results: none. ' + data.report.observed_results.statement));
   box.appendChild(el('pre', data.markdown));
 }
 async function load() {
   const mine = ++revision;
   try {
     const data = await request('dashboard');
     if (mine !== revision) return;
     renderLegend(data); renderResearch(data.research); renderLearning(data.learning); renderTemplates(data.experiments);
     notice('Loaded. Nothing was run.');
   } catch (e) { notice(e.name === 'AbortError' ? 'Request timed out.' : e.message); }
 }
 async function ingest(docId) {
   try { const r = await request('research/ingest', {doc_id: docId}); notice('Ingest: ' + r.status + (r.note ? ' - ' + r.note : '')); }
   catch (e) { notice(e.message); }
   await load();
 }
 async function viewDocument(docId) {
   try { renderSource(await request('research/documents/' + encodeURIComponent(docId))); } catch (e) { notice(e.message); }
 }
 async function checkClaims() {
   const claims = get('p3-claims').value.split('\n').map(s => s.trim()).filter(Boolean);
   if (!claims.length || claims.length > 20) { notice('Enter 1 to 20 claims, one per line.'); return; }
   try { renderEvidence(await request('research/check-claims', {claims})); await load(); } catch (e) { notice(e.message); }
 }
 async function showExercises() {
   try { renderExercises(await request('learning/exercises?level=' + encodeURIComponent(get('p3-level').value) + '&limit=6')); } catch (e) { notice(e.message); }
 }
 async function makePlan() {
   const raw = String(get('p3-seed').value).trim();
   const seed = /^[0-9]{1,10}$/.test(raw) ? Number(raw) : NaN;
   if (!Number.isInteger(seed) || seed > 4294967295) { notice('The seed must be a whole number from 0 to 4294967295.'); return; }
   try { renderPlan(await request('experiments/plan', {template: get('p3-template').value, seed})); } catch (e) { notice(e.message); }
 }
 get('p3-refresh').onclick = load;
 get('p3-check').onclick = checkClaims;
 get('p3-show-exercises').onclick = showExercises;
 get('p3-make-plan').onclick = makePlan;
 get('phase3-panel').addEventListener('toggle', () => { if (get('phase3-panel').open) load(); });
})();