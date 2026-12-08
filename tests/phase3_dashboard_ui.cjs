// Phase 3 dashboard UI (DOM double only: no browser, no server, no network).
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const SOURCE = fs.readFileSync('static/phase3-dashboard.js', 'utf8');
const HTML = fs.readFileSync('static/index.html', 'utf8');
const XSS = '<img src=x onerror=alert(1)>';
const FORBIDDEN = /\b(?:mastered|mastery (?:achieved|confirmed|complete|reached)|proves? (?:that )?you|proof of (?:mastery|understanding|skill)|certified|you passed|guarantee[sd]?)\b/i;
const ALLOWED_TAGS = new Set(['div', 'span', 'p', 'pre', 'h4', 'h5', 'button', 'option']);

class El {
  constructor(tag) { this.tag = tag; this.children = []; this._text = ''; this.className = ''; this.handlers = {}; this.value = ''; this.disabled = false; this.open = false; this.onclick = null; }
  get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
  set textContent(v) { this._text = String(v); this.children = []; }
  appendChild(c) { assert.ok(c instanceof El); this.children.push(c); return c; }
  addEventListener(kind, fn) { (this.handlers[kind] ||= []).push(fn); }
  set innerHTML(v) { throw new Error('innerHTML must never be used'); }
  get innerHTML() { throw new Error('innerHTML must never be used'); }
  set outerHTML(v) { throw new Error('outerHTML must never be used'); }
  insertAdjacentHTML() { throw new Error('insertAdjacentHTML must never be used'); }
  walk(fn) { fn(this); this.children.forEach(c => c.walk(fn)); }
  buttons() { const out = []; this.walk(n => { if (n.tag === 'button') out.push(n); }); return out; }
  async click() { for (const fn of this.handlers.click || []) await fn(); if (this.onclick) await this.onclick(); await tick(); }
}
const tick = () => new Promise(r => setTimeout(r, 15));

function build(routes) {
  const ids = [...new Set([...SOURCE.matchAll(/get\('([a-z0-9-]+)'\)/g)].map(m => m[1]))];
  const nodes = {}, created = [], calls = [];
  for (const id of ids) nodes[id] = new El('div');
  const document = {
    getElementById: id => { if (!nodes[id]) throw new Error('JS asks for an id the page does not define: ' + id); return nodes[id]; },
    createElement: tag => { const n = new El(tag); created.push(n); return n; },
  };
  const fetch = async (path, options = {}) => {
    calls.push({path, options});
    const handler = routes(path, options);
    return {ok: handler.ok !== false, json: async () => handler.body};
  };
  vm.runInNewContext(SOURCE, {document, fetch, AbortController, setTimeout, clearTimeout, console});
  return {nodes, created, calls, ids};
}

const rich = (evil, label = 'HEURISTIC') => ({
  legend: {SIMULATED: 'sim meaning', OBSERVED: 'obs meaning', HEURISTIC: 'heur meaning'}, notices: ['notice one'],
  research: {
    approved: [{doc_id: 'tcp-handshake', title: evil || 'TCP note', file: 'tcp-handshake.md', ingested: false}, {doc_id: 'hash-integrity', title: 'Hash note', file: 'h.md', ingested: true}],
    topics: [{topic: evil || 'network_scanning', documents: 2, claims_checked: 1, last_activity: '2026-11-11T10:00:00Z'}],
    documents: [{doc_id: 'tcp-handshake', title: evil || 'TCP note', topic: 'network_scanning', topic_confidence: 'medium', near_dup_of: null, n_chunks: 5},
                {doc_id: 'tcp-handshake-copy', title: 'Copy', topic: 'network_scanning', topic_confidence: 'medium', near_dup_of: 'tcp-handshake', n_chunks: 5}],
    recent_history: [{created_at: 't', event: 'ingested', subject: evil || 'tcp-handshake'}],
  },
  learning: {
    caveat: 'A finished quiz is one study signal. It does not prove mastery.',
    tools: [{topic: 'tool:nmap', title: evil || 'Nmap', state: 'confused', views: 1, correct: 0, incorrect: 1, reteach_requests: 0, suggested_level: 'beginner'}],
    weak: {weak: [{tool_title: evil || 'Nmap', study_point_title: 'Output', confidence: 'one_wrong_answer'}]},
    recommended: {recommendations: [{label, action: 'review', title: evil || 'Nmap', study_point_title: 'Output', reason: 'WEAK_STUDY_POINT', suggested_level: 'beginner'}]},
  },
  experiments: {templates: [{template: 'scan_alert_threshold', title: evil || 'Scan threshold'}]},
});
const summary = evil => ({
  notice: evil, facts: [{claim: evil || 'TCP opens with a handshake.', label: 'HEURISTIC', reasons: [], evidence: [{doc_id: 'tcp-handshake', line_start: 7, line_end: 7, coverage: 1, quote: evil || 'TCP opens a connection with a three-way handshake.'}]}],
  uncertain: [{claim: 'Five packets.', label: 'HEURISTIC', reasons: ['PARTIAL_OVERLAP'], evidence: []}], unsupported: [{claim: 'Bananas.', label: 'HEURISTIC', reasons: ['NO_MATCHING_SPAN'], evidence: []}],
});
const planBody = label => ({label, plan: {label, banner: 'SIMULATED - synthetic data and a toy rule.'}, report: {results_label: label, observed_results: {statement: 'No real measurement was made.'}}, markdown: '# Plan\nSIMULATED table'});
const router = overrides => (path, options) => {
  if (overrides && overrides[path.split('?')[0]]) return overrides[path.split('?')[0]](path, options);
  if (path === '/api/phase3/dashboard') return {body: rich()};
  if (path.startsWith('/api/phase3/research/documents/')) return {body: {document: {title: 'TCP note', doc_id: 'tcp-handshake', doc_sha256: 'a'.repeat(64), topic: 'network_scanning'}, chunks: [{line_start: 3, line_end: 4, section: 'The handshake', text: 'line a\nline b'}]}};
  if (path === '/api/phase3/research/ingest') return {body: {status: 'ingested', note: ''}};
  if (path === '/api/phase3/research/check-claims') return {body: summary()};
  if (path.startsWith('/api/phase3/learning/exercises')) return {body: {caveat: 'Self-check only.', exercises: [{label: 'SIMULATED', tool_id: 'nmap', kind: 'read_simulated_line', study_point: 'output_and_errors', why_selected: 'NEXT_IN_PATH', prompt: 'Read this line', reference: 'Lesson text'}]}};
  if (path === '/api/phase3/experiments/plan') return {body: planBody('SIMULATED')};
  return {ok: false, body: {detail: 'unexpected route ' + path}};
};

(async () => {
  // 1. wiring: every id the script uses exists in index.html, and the script and panel are loaded by the page
  const probe = build(router());
  for (const id of probe.ids) assert.ok(HTML.includes('id="' + id + '"'), 'index.html lacks id ' + id);
  assert.ok(HTML.includes('/static/phase3-dashboard.js'));
  assert.ok(HTML.includes('<details id="phase3-panel">'));

  // 2. source hygiene
  assert.doesNotMatch(SOURCE, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|XMLHttpRequest|WebSocket|sendBeacon|https?:\/\//);
  for (const m of SOURCE.matchAll(/request\('([^']+)'/g)) assert.ok(/^(dashboard|research\/|learning\/|experiments\/)/.test(m[1]), m[1]);

  // 3. XSS-literal rendering and unknown labels
  const evil = build(router({'/api/phase3/dashboard': () => ({body: rich(XSS, 'VERIFIED')})}));
  evil.nodes['phase3-panel'].open = true;
  for (const fn of evil.nodes['phase3-panel'].handlers.toggle) await fn();
  await tick();
  const all = Object.values(evil.nodes).map(n => n.textContent).join('\n');
  assert.ok(all.includes(XSS), 'markup must appear as literal text');
  assert.match(evil.nodes['p3-recommended'].textContent, /UNLABELED \(treat as unverified\)/);
  assert.ok(!evil.nodes['p3-recommended'].textContent.includes('VERIFIED'));
  for (const n of evil.created) assert.ok(ALLOWED_TAGS.has(n.tag), 'unexpected element ' + n.tag);
  assert.equal(evil.calls.filter(c => c.path === '/api/phase3/dashboard').length, 1);

  // 4. benign run: labels, buttons, requests
  const ui = build(router());
  const {nodes, calls} = ui;
  nodes['phase3-panel'].open = true;
  for (const fn of nodes['phase3-panel'].handlers.toggle) await fn();
  await tick();
  assert.match(nodes['p3-legend'].textContent, /SIMULATED.*sim meaning/s);
  assert.match(nodes['p3-topics'].textContent, /HEURISTIC/);
  assert.match(nodes['p3-topics'].textContent, /keyword guesses/);
  assert.match(nodes['p3-approved'].textContent, /OBSERVED/);
  assert.match(nodes['p3-documents'].textContent, /near-duplicate of tcp-handshake \(counts as one source\)/);
  assert.match(nodes['p3-progress'].textContent, /study signals, not grades/);
  assert.match(nodes['p3-weak'].textContent, /HEURISTIC/);
  assert.match(nodes['p3-notice'].textContent, /Nothing was run/);
  const ingestButtons = nodes['p3-approved'].buttons();
  assert.equal(ingestButtons.length, 2);
  assert.equal(ingestButtons[0].disabled, false);
  assert.equal(ingestButtons[1].disabled, true);

  // 5. ingest posts only the document id
  await ingestButtons[0].click();
  const post = calls.find(c => c.path === '/api/phase3/research/ingest');
  assert.deepEqual(JSON.parse(post.options.body), {doc_id: 'tcp-handshake'});
  assert.equal(post.options.method, 'POST');

  // 6. source viewer shows spans and hash as text
  await nodes['p3-documents'].buttons()[0].click();
  assert.match(nodes['p3-source'].textContent, /tcp-handshake lines 3-4 - The handshake/);
  assert.match(nodes['p3-source'].textContent, /SHA-256 a{64}/);
  assert.ok(calls.some(c => c.path === '/api/phase3/research/documents/tcp-handshake'));

  // 7. claims: limits, request body, three buckets, evidence spans
  nodes['p3-claims'].value = Array.from({length: 21}, (_, i) => 'claim ' + i).join('\n');
  const before = calls.length;
  await nodes['p3-check'].click();
  assert.equal(calls.length, before, 'too many claims must not be sent');
  assert.match(nodes['p3-notice'].textContent, /1 to 20 claims/);
  nodes['p3-claims'].value = '  TCP opens with a handshake.  \n\n Bananas. ';
  await nodes['p3-check'].click();
  const claimPost = calls.filter(c => c.path === '/api/phase3/research/check-claims').pop();
  assert.deepEqual(JSON.parse(claimPost.options.body), {claims: ['TCP opens with a handshake.', 'Bananas.']});
  const evidence = nodes['p3-evidence'].textContent;
  assert.match(evidence, /not verification and a cited span is not proof/);
  assert.match(evidence, /Facts \(a cited span matched\): 1/);
  assert.match(evidence, /Uncertain: 1/);
  assert.match(evidence, /Unsupported \(no matching span; not shown false\): 1/);
  assert.match(evidence, /Evidence tcp-handshake lines 7-7/);

  // 8. a hostile evidence payload stays literal
  const hostile = build(router({'/api/phase3/research/check-claims': () => ({body: summary(XSS)})}));
  hostile.nodes['p3-claims'].value = 'one claim here';
  await hostile.nodes['p3-check'].click();
  assert.ok(hostile.nodes['p3-evidence'].textContent.includes(XSS));
  for (const n of hostile.created) assert.ok(ALLOWED_TAGS.has(n.tag));

  // 9. exercises
  nodes['p3-level'].value = 'advanced';
  await nodes['p3-show-exercises'].click();
  assert.ok(calls.some(c => c.path === '/api/phase3/learning/exercises?level=advanced&limit=6'));
  assert.match(nodes['p3-exercises'].textContent, /SIMULATED/);
  assert.match(nodes['p3-exercises'].textContent, /self-check, ungraded/);

  // 10. experiments: seed validation, SIMULATED label required
  for (const bad of ['-1', '1.5', 'abc', '4294967296', '']) {
    nodes['p3-seed'].value = bad;
    const n = calls.length;
    await nodes['p3-make-plan'].click();
    assert.equal(calls.length, n, 'seed ' + JSON.stringify(bad) + ' must not be sent');
  }
  nodes['p3-seed'].value = '5';
  nodes['p3-template'].value = 'scan_alert_threshold';
  await nodes['p3-make-plan'].click();
  const planPost = calls.filter(c => c.path === '/api/phase3/experiments/plan').pop();
  assert.deepEqual(JSON.parse(planPost.options.body), {template: 'scan_alert_threshold', seed: 5});
  assert.match(nodes['p3-experiment'].textContent, /SIMULATED/);
  assert.match(nodes['p3-experiment'].textContent, /OBSERVED results: none/);
  const mislabeled = build(router({'/api/phase3/experiments/plan': () => ({body: planBody('OBSERVED')})}));
  mislabeled.nodes['p3-seed'].value = '1';
  mislabeled.nodes['p3-template'].value = 'scan_alert_threshold';
  await mislabeled.nodes['p3-make-plan'].click();
  assert.match(mislabeled.nodes['p3-notice'].textContent, /not labelled SIMULATED, so it is not shown/);
  assert.equal(mislabeled.nodes['p3-experiment'].textContent, '');

  // 11. errors are shown as text; every request stays under /api/phase3/
  const failing = build(router({'/api/phase3/research/ingest': () => ({ok: false, body: {detail: {code: 'hash_mismatch', message: 'The file does not match the approved hash.'}}})}));
  failing.nodes['phase3-panel'].open = true;
  for (const fn of failing.nodes['phase3-panel'].handlers.toggle) await fn();
  await tick();
  await failing.nodes['p3-approved'].buttons()[0].click();
  assert.match(failing.nodes['p3-notice'].textContent, /does not match the approved hash|Loaded/);
  for (const c of [...calls, ...evil.calls, ...failing.calls, ...mislabeled.calls]) assert.ok(c.path.startsWith('/api/phase3/'), c.path);

  // 12. the UI's own wording never claims mastery or verification
  const own = Object.values(nodes).map(n => n.textContent).join('\n');
  assert.doesNotMatch(own, FORBIDDEN);
  console.log('PASS: phase 3 dashboard: wiring to index.html, textContent-only XSS literal rendering, label checks (UNLABELED, SIMULATED required), ingest/claims/exercises/plan requests and input limits, evidence viewer, local-only endpoints. DOM double only.');
})().catch(e => { console.error(e); process.exitCode = 1; });