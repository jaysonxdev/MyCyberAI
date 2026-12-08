/**
 * MyCyberAI - Android Security & Reverse Engineering Academy
 * Client-side Controller
 */

document.addEventListener("DOMContentLoaded", () => {
  // Global State
  const state = {
    currentTab: "tab-curriculum",
    lessons: [],
    currentLessonId: null,
    currentLessonData: null,
    currentTier: "beginner",
    currentLadder: "standard",
    previousLessonId: null,
    labs: [],
    activeLabId: null,
    userId: "default_learner"
  };

  let lessonRequestId = 0;
  let selectionWrite = Promise.resolve();

  // DOM Elements
  const tabButtons = document.querySelectorAll(".tab-btn");
  const tabPanels = document.querySelectorAll(".tab-panel");

  // Tab Switching
  tabButtons.forEach(btn => {
    btn.addEventListener("click", () => {
      const targetTab = btn.getAttribute("data-tab");
      tabButtons.forEach(b => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-selected", b === btn ? "true" : "false");
      });
      tabPanels.forEach(p => {
        p.classList.toggle("active", p.id === targetTab);
      });
      state.currentTab = targetTab;

      if (targetTab === "tab-labs" && state.labs.length === 0) {
        loadLabs();
      } else if (targetTab === "tab-progress") {
        loadProgress();
      }
    });
  });

  /* =========================================================================
     TAB 1: CURRICULUM CONTROLLER
     ========================================================================= */

  async function loadLessons() {
    const listEl = document.getElementById("curriculum-lesson-list");
    try {
      const res = await fetch("/api/android/lessons");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.lessons = await res.json();

      listEl.innerHTML = "";
      state.lessons.forEach((l, idx) => {
        const item = document.createElement("div");
        item.className = "lesson-nav-item";
        item.setAttribute("data-id", l.lesson_id);
        item.innerHTML = `
          <div class="lesson-nav-title">${idx + 1}. ${escapeHtml(l.title)}</div>
          <div class="lesson-nav-cat">${escapeHtml(l.category)} · ${l.quiz_count} quizzes</div>
        `;
        item.addEventListener("click", () => selectLesson(l.lesson_id));
        listEl.appendChild(item);
      });

      if (state.lessons.length > 0) {
        let restored = {};
        try {
          const context = await fetch(`/api/android/chat/context?user_id=${state.userId}`);
          if (context.ok) restored = await context.json();
        } catch (err) { console.error("Context restoration failed:", err); }
        const selected = state.lessons.some(l => l.lesson_id === restored.active_lesson_id) ? restored.active_lesson_id : state.lessons[0].lesson_id;
        if (restored.active_tier) state.currentTier = restored.active_tier;
        state.previousLessonId = restored.previous_topic || null;
        (restored.messages || []).forEach(m => appendChatMessage(m.role, m.text));
        selectLesson(selected);
      }
    } catch (err) {
      listEl.innerHTML = `<div class="error-msg">Failed to load curriculum: ${escapeHtml(err.message)}</div>`;
    }
  }

  function persistSelection(requestId = lessonRequestId) {
    const lessonId = state.currentLessonId, tier = state.currentTier;
    selectionWrite = selectionWrite.catch(() => {}).then(async () => {
      if (requestId !== lessonRequestId) return;
      const res = await fetch("/api/android/chat/select", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({user_id: state.userId, lesson_id: lessonId, tier})});
      if (!res.ok) throw new Error(`Selection not saved: HTTP ${res.status}`);
    });
    return selectionWrite;
  }

  async function selectLesson(lessonId) {
    const requestId = ++lessonRequestId;
    if (state.currentLessonId && state.currentLessonId !== lessonId) {
      state.previousLessonId = state.currentLessonId;
    }
    state.currentLessonId = lessonId;

    // Update active class in sidebar
    document.querySelectorAll(".lesson-nav-item").forEach(el => {
      el.classList.toggle("active", el.getAttribute("data-id") === lessonId);
    });

    try {
      const res = await fetch(`/api/android/lessons/${lessonId}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const lessonData = await res.json();
      if (requestId !== lessonRequestId) return;
      state.currentLessonData = lessonData;
      state.currentLadder = "standard";
      renderLessonContent();
      await persistSelection(requestId);
    } catch (err) {
      if (requestId !== lessonRequestId) return;
      document.getElementById("lesson-body-text").innerHTML = `<div class="error-msg">${escapeHtml(err.message)}</div>`;
    }
  }

  function renderLessonContent() {
    const data = state.currentLessonData;
    if (!data) return;

    document.getElementById("lesson-category-tag").textContent = data.category;
    document.getElementById("lesson-title-display").textContent = data.title;
    document.getElementById("lesson-desc-display").textContent = data.short_description;

    const tierData = data.tiers[state.currentTier] || Object.values(data.tiers)[0];
    const bodyEl = document.getElementById("lesson-body-text");

    // Display text based on simplification ladder
    if (state.currentLadder === "help") {
      bodyEl.textContent = "We have tried the available explanations. Tell the tutor which word or step is still confusing.";
    } else if (state.currentLadder === "example") {
      bodyEl.textContent = "One concrete example: " + tierData.worked_example + "\nWhich step is still unclear? Ask the tutor about that step.";
    } else if (state.currentLadder === "xx") {
      bodyEl.innerHTML = `
        <div class="simplification-banner"><strong>Simplified Concept (x.x):</strong></div>
        <p>${escapeHtml(tierData.simplified_summary)}</p>
      `;
    } else if (state.currentLadder === "xxx") {
      bodyEl.innerHTML = `
        <div class="simplification-banner"><strong>ELI5 (Explain Like I'm 5):</strong></div>
        <p>${escapeHtml(tierData.eli5_summary)}</p>
      `;
    } else {
      bodyEl.innerHTML = `<p>${escapeHtml(tierData.content)}</p>`;
    }

    // Worked Example
    const exampleBox = document.getElementById("worked-example-box");
    if (tierData.worked_example) {
      exampleBox.hidden = false;
      document.getElementById("worked-example-code").textContent = tierData.worked_example;
    } else {
      exampleBox.hidden = true;
    }

    // Common Mistakes
    const mistakesBox = document.getElementById("common-mistakes-box");
    const mistakesList = document.getElementById("common-mistakes-list");
    mistakesList.innerHTML = "";
    if (tierData.common_mistakes && tierData.common_mistakes.length > 0) {
      mistakesBox.hidden = false;
      tierData.common_mistakes.forEach(m => {
        const li = document.createElement("li");
        li.textContent = m;
        mistakesList.appendChild(li);
      });
    } else {
      mistakesBox.hidden = true;
    }

    // Render Quizzes
    renderQuizzes(data.quizzes || []);

  }

  document.getElementById("btn-complete-reading").addEventListener("click", async () => {
    if (!state.currentLessonId) return;
    try {
      const res = await fetch(`/api/android/lessons/${state.currentLessonId}/complete?tier=${state.currentTier}&user_id=${state.userId}`, {method: "POST"});
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      document.getElementById("reading-completion-status").textContent = "Reading acknowledged. Quiz results are tracked separately; this is not mastery certification.";
    } catch (err) { document.getElementById("reading-completion-status").textContent = `Completion failed: ${err.message}`; }
  });

  // Tier Switcher
  document.querySelectorAll(".tier-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tier-btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      state.currentTier = btn.getAttribute("data-tier");
      persistSelection().catch(err => { document.getElementById("reading-completion-status").textContent = err.message; });
      state.currentLadder = "standard";
      updateLadderButtons();
      renderLessonContent();
    });
  });

  // Ladder Buttons
  const btnStandard = document.getElementById("btn-standard");
  const btnXx = document.getElementById("btn-xx");
  const btnXxx = document.getElementById("btn-xxx");
  const btnGoBack = document.getElementById("btn-go-back");

  function updateLadderButtons() {
    btnStandard.classList.toggle("active", state.currentLadder === "standard");
    btnXx.classList.toggle("active", state.currentLadder === "xx");
    btnXxx.classList.toggle("active", state.currentLadder === "xxx");
  }

  btnStandard.addEventListener("click", () => {
    state.currentLadder = "standard";
    updateLadderButtons();
    renderLessonContent();
  });

  btnXx.addEventListener("click", () => {
    state.currentLadder = ({standard: "xx", xx: "xxx", xxx: "example", example: "help", help: "help"})[state.currentLadder];
    updateLadderButtons();
    renderLessonContent();
  });

  btnXxx.addEventListener("click", () => {
    state.currentLadder = state.currentLadder === "example" || state.currentLadder === "help" ? "help" : (state.currentLadder === "xxx" ? "example" : "xxx");
    updateLadderButtons();
    renderLessonContent();
  });

  btnGoBack.addEventListener("click", () => {
    if (state.previousLessonId) {
      selectLesson(state.previousLessonId);
    } else {
      state.currentLadder = "standard";
      updateLadderButtons();
      renderLessonContent();
    }
  });

  function renderQuizzes(quizzes) {
    const quizBox = document.getElementById("lesson-quiz-box");
    const quizList = document.getElementById("quiz-question-list");
    quizList.innerHTML = "";

    if (!quizzes || quizzes.length === 0) {
      quizBox.hidden = true;
      return;
    }

    quizBox.hidden = false;
    quizzes.forEach((q, idx) => {
      const card = document.createElement("div");
      card.className = "quiz-card";
      card.innerHTML = `
        <div class="quiz-prompt">Q${idx + 1}: ${escapeHtml(q.prompt)}</div>
        <div class="quiz-options" id="quiz-opts-${q.question_id}"></div>
        <div class="quiz-feedback" id="quiz-feed-${q.question_id}" hidden></div>
      `;
      const optsContainer = card.querySelector(`#quiz-opts-${q.question_id}`);
      q.options.forEach((opt, optIdx) => {
        const optBtn = document.createElement("button");
        optBtn.className = "quiz-opt-btn";
        optBtn.textContent = opt;
        optBtn.addEventListener("click", () => submitQuizAnswer(q.question_id, optIdx, optBtn, optsContainer, card));
        optsContainer.appendChild(optBtn);
      });
      quizList.appendChild(card);
    });
  }

  async function submitQuizAnswer(questionId, selectedIndex, clickedBtn, optsContainer, card) {
    try {
      const res = await fetch("/api/android/quizzes/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          user_id: state.userId,
          lesson_id: state.currentLessonId,
          question_id: questionId,
          selected_index: selectedIndex
        })
      });
      const result = await res.json();

      // Highlight buttons
      const buttons = optsContainer.querySelectorAll(".quiz-opt-btn");
      buttons.forEach((btn, idx) => {
        btn.disabled = true;
        if (idx === result.correct_index) {
          btn.classList.add("correct");
        } else if (idx === selectedIndex && !result.is_correct) {
          btn.classList.add("incorrect");
        }
      });

      // Show explanation
      const feedEl = card.querySelector(`#quiz-feed-${questionId}`);
      feedEl.hidden = false;
      feedEl.innerHTML = `<strong>${result.is_correct ? "✓ Correct!" : "✗ Not quite."}</strong> ${escapeHtml(result.explanation)}`;
    } catch (err) {
      console.error("Quiz submission error:", err);
    }
  }

  // Adaptive Chat Assistant
  const chatMessages = document.getElementById("chat-messages-container");
  const chatInput = document.getElementById("chat-input-field");
  const chatSendBtn = document.getElementById("chat-send-btn");

  async function sendChatMessage() {
    const text = chatInput.value.trim();
    if (!text) return;
    chatInput.value = "";

    appendChatMessage("user", text);

    try {
      const res = await fetch("/api/android/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          user_id: state.userId,
          message: text,
          current_lesson_id: state.currentLessonId
        })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      appendChatMessage("tutor", data.text);

      // If tutor suggests returning to previous topic or switches lesson
      if (data.lesson_id && data.lesson_id !== state.currentLessonId && data.action === "resume_topic") {
        selectLesson(data.lesson_id);
      }
    } catch (err) {
      appendChatMessage("tutor", `Error communicating with tutor: ${err.message}`);
    }
  }

  function appendChatMessage(role, text) {
    const el = document.createElement("div");
    el.className = `chat-msg ${role}`;
    el.textContent = String(text ?? "");
    chatMessages.appendChild(el);
    chatMessages.scrollTop = chatMessages.scrollHeight;
  }

  chatSendBtn.addEventListener("click", sendChatMessage);
  chatInput.addEventListener("keydown", e => {
    if (e.key === "Enter") sendChatMessage();
  });


  /* =========================================================================
     TAB 2: APK STATIC ANALYZER CONTROLLER
     ========================================================================= */

  const dropZone = document.getElementById("apk-drop-zone");
  const fileInput = document.getElementById("apk-file-input");
  const btnBrowse = document.getElementById("btn-browse-apk");
  const btnLoadSynthetic = document.getElementById("btn-load-synthetic-apk");
  const loadingIndicator = document.getElementById("analyzer-loading");
  const resultsContainer = document.getElementById("analyzer-results");

  btnBrowse.addEventListener("click", () => fileInput.click());

  fileInput.addEventListener("change", () => {
    if (fileInput.files.length > 0) {
      uploadAndAnalyzeApk(fileInput.files[0]);
    }
  });

  dropZone.addEventListener("dragover", e => {
    e.preventDefault();
    dropZone.classList.add("dragover");
  });

  dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("dragover");
  });

  dropZone.addEventListener("drop", e => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    if (e.dataTransfer.files.length > 0) {
      uploadAndAnalyzeApk(e.dataTransfer.files[0]);
    }
  });

  async function uploadAndAnalyzeApk(file) {
    loadingIndicator.hidden = false;
    resultsContainer.hidden = true;

    try {
      if (file.size > 50 * 1024 * 1024) throw new Error("APK exceeds the 50 MiB limit");
      const arrayBuffer = await file.arrayBuffer();
      const res = await fetch("/api/android/analyze/upload", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Filename": file.name
        },
        body: arrayBuffer
      });
      if (!res.ok) {
        const errJson = await res.json();
        throw new Error(errJson.detail || `HTTP ${res.status}`);
      }
      const report = await res.json();
      renderAnalysisReport(report);
    } catch (err) {
      alert(`APK Analysis Failed: ${err.message}`);
    } finally {
      loadingIndicator.hidden = true;
    }
  }

  // Load Sample Synthetic APK
  btnLoadSynthetic.addEventListener("click", async () => {
    loadingIndicator.hidden = false;
    resultsContainer.hidden = true;

    // Create a base64 synthetic APK fixture with manifest and signatures
    // Generate synthetic APK using a minimal mock ZIP structure on client side
    try {
      // Fetch synthetic base64 generation via test fixture endpoint or craft minimal valid zip
      const samplePayload = createClientSyntheticApkBase64();
      const res = await fetch("/api/android/analyze/synthetic", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: "sample_vulnerable_app.apk",
          apk_base64: samplePayload
        })
      });
      if (!res.ok) {
        const errJson = await res.json();
        throw new Error(errJson.detail || `HTTP ${res.status}`);
      }
      const report = await res.json();
      renderAnalysisReport(report);
    } catch (err) {
      alert(`Synthetic Sample Error: ${err.message}`);
    } finally {
      loadingIndicator.hidden = true;
    }
  });

  function renderAnalysisReport(report) {
    resultsContainer.hidden = false;
    document.getElementById("analysis-limitations").textContent = (report.analysis_notes || ["Limited offline inspection; signing and safety are not verified."]).join("\n");

    document.getElementById("res-package-name").textContent = report.package_name;
    document.getElementById("res-sha256").textContent = report.sha256_hash;
    document.getElementById("res-file-size").textContent = `${(report.file_size_bytes / 1024).toFixed(1)} KB`;

    // Counters
    const counts = report.summary_counts || {};
    document.getElementById("count-critical").textContent = counts.CRITICAL || 0;
    document.getElementById("count-high").textContent = counts.HIGH || 0;
    document.getElementById("count-medium").textContent = counts.MEDIUM || 0;
    document.getElementById("count-low").textContent = counts.LOW || 0;
    document.getElementById("count-info").textContent = counts.INFO || 0;

    // Highlights
    document.getElementById("val-debuggable").textContent = report.is_debuggable ? "true (VULNERABLE)" : "false";
    document.getElementById("card-debuggable").style.borderColor = report.is_debuggable ? "var(--accent-red)" : "var(--border-color)";

    document.getElementById("val-cleartext").textContent = report.uses_cleartext_traffic ? "true (VULNERABLE)" : "false";
    document.getElementById("card-cleartext").style.borderColor = report.uses_cleartext_traffic ? "var(--accent-red)" : "var(--border-color)";

    document.getElementById("val-backup").textContent = report.allows_backup ? "true (CAUTION)" : "false";
    document.getElementById("val-signing").textContent = "NOT VERIFIED: signature metadata only";

    // Findings List
    const findingsList = document.getElementById("findings-list-wrapper");
    findingsList.innerHTML = "";

    if (!report.findings || report.findings.length === 0) {
      findingsList.innerHTML = "<div class='empty-state'>No findings in the inspected subset. This is not a safety clearance.</div>";
    } else {
      report.findings.forEach(f => {
        const item = document.createElement("div");
        item.className = `finding-item sev-${f.severity}`;
        item.innerHTML = `
          <div class="finding-header">
            <div class="finding-title-row">
              <span class="finding-id">${escapeHtml(f.finding_id)}</span>
              <span class="finding-title">${escapeHtml(f.title)}</span>
            </div>
            <div class="finding-tags">
              <span class="tag-badge sev-${f.severity}">${f.severity}</span>
              <span class="tag-badge">${f.confidence}</span>
              <span class="tag-badge">${f.masvs_category}</span>
            </div>
          </div>
          <div class="finding-body">
            <p><strong>Evidence:</strong> <code>${escapeHtml(f.evidence_source)}</code></p>
            <p>${escapeHtml(f.explanation)}</p>
            <div class="finding-impact"><strong>Impact:</strong> ${escapeHtml(f.impact)}</div>
            <div class="finding-remediation"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
          </div>
        `;
        findingsList.appendChild(item);
      });
    }

    // Permissions Breakdown
    const permsList = document.getElementById("breakdown-permissions");
    permsList.innerHTML = "";
    if (report.permissions && report.permissions.length > 0) {
      report.permissions.forEach(p => {
        const pItem = document.createElement("div");
        pItem.className = "breakdown-item";
        pItem.innerHTML = `
          <span>${escapeHtml(p.name)}</span>
          <span style="color: ${p.is_dangerous ? 'var(--accent-amber)' : 'var(--text-muted)'};">${p.protection_level}</span>
        `;
        permsList.appendChild(pItem);
      });
    } else {
      permsList.innerHTML = "<div class='breakdown-item'>No permissions declared.</div>";
    }

    // Components Breakdown
    const compsList = document.getElementById("breakdown-components");
    compsList.innerHTML = "";
    const exportedComps = (report.components || []).filter(c => c.exported);
    if (exportedComps.length > 0) {
      exportedComps.forEach(c => {
        const cItem = document.createElement("div");
        cItem.className = "breakdown-item";
        cItem.innerHTML = `
          <span>${escapeHtml(c.component_type)}: ${escapeHtml(c.name)}</span>
          <span style="color: var(--accent-red); font-weight:600;">EXPORTED</span>
        `;
        compsList.appendChild(cItem);
      });
    } else {
      compsList.innerHTML = "<div class='breakdown-item'>No exported components.</div>";
    }
  }

  // Minimal Synthetic APK Base64 Generator (pure client-side ZIP header generation)
  function createClientSyntheticApkBase64() {
    // Generate an in-memory ZIP containing plain-text AndroidManifest.xml and META-INF/CERT.RSA
    const manifestXml = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.synthetic.vulnerable">
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <application android:label="SyntheticApp" android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <receiver android:name=".InsecureReceiver" android:exported="true" />
    </application>
</manifest>`;

    const certData = "Android Debug Certificate CN=Android Debug, O=Android, C=US";

    // Encode into a basic zip archive structure in bytes
    const zipBytes = buildMinimalZip([
      { name: "AndroidManifest.xml", data: manifestXml },
      { name: "META-INF/CERT.RSA", data: certData }
    ]);

    return uint8ArrayToBase64(zipBytes);
  }

  function buildMinimalZip(files) {
    const parts = [];
    const cdEntries = [];
    let offset = 0;

    for (const f of files) {
      const nameBytes = new TextEncoder().encode(f.name);
      const dataBytes = new TextEncoder().encode(f.data);
      const crc = crc32(dataBytes);

      // Local file header (30 bytes + name + data)
      const lfh = new Uint8Array(30 + nameBytes.length);
      const view = new DataView(lfh.buffer);
      view.setUint32(0, 0x04034b50, true); // signature
      view.setUint16(4, 20, true); // version
      view.setUint16(6, 0, true); // flags
      view.setUint16(8, 0, true); // compression (none)
      view.setUint16(10, 0, true); // time
      view.setUint16(12, 0, true); // date
      view.setUint32(14, crc, true); // crc32
      view.setUint32(18, dataBytes.length, true); // csize
      view.setUint32(22, dataBytes.length, true); // usize
      view.setUint16(26, nameBytes.length, true); // name len
      view.setUint16(28, 0, true); // extra len
      lfh.set(nameBytes, 30);

      parts.push(lfh);
      parts.push(dataBytes);

      // Central directory entry
      const cd = new Uint8Array(46 + nameBytes.length);
      const cdView = new DataView(cd.buffer);
      cdView.setUint32(0, 0x02014b50, true);
      cdView.setUint16(4, 20, true);
      cdView.setUint16(6, 20, true);
      cdView.setUint16(8, 0, true);
      cdView.setUint16(10, 0, true);
      cdView.setUint16(12, 0, true);
      cdView.setUint16(14, 0, true);
      cdView.setUint32(16, crc, true);
      cdView.setUint32(20, dataBytes.length, true);
      cdView.setUint32(24, dataBytes.length, true);
      cdView.setUint16(28, nameBytes.length, true);
      cdView.setUint16(30, 0, true);
      cdView.setUint16(32, 0, true);
      cdView.setUint16(34, 0, true);
      cdView.setUint16(36, 0, true);
      cdView.setUint32(38, 0, true);
      cdView.setUint32(42, offset, true);
      cd.set(nameBytes, 46);

      cdEntries.push(cd);
      offset += lfh.length + dataBytes.length;
    }

    const cdStart = offset;
    let cdSize = 0;
    for (const c of cdEntries) {
      parts.push(c);
      cdSize += c.length;
    }

    // End of central directory record
    const eocd = new Uint8Array(22);
    const eView = new DataView(eocd.buffer);
    eView.setUint32(0, 0x06054b50, true);
    eView.setUint16(4, 0, true);
    eView.setUint16(6, 0, true);
    eView.setUint16(8, files.length, true);
    eView.setUint16(10, files.length, true);
    eView.setUint32(12, cdSize, true);
    eView.setUint32(16, cdStart, true);
    eView.setUint16(20, 0, true);
    parts.push(eocd);

    // Concat all parts
    const totalLen = parts.reduce((acc, p) => acc + p.length, 0);
    const fullZip = new Uint8Array(totalLen);
    let cur = 0;
    for (const p of parts) {
      fullZip.set(p, cur);
      cur += p.length;
    }
    return fullZip;
  }

  function crc32(buf) {
    let crc = ~0;
    for (let i = 0; i < buf.length; i++) {
      crc = (crc >>> 8) ^ crcTable[(crc ^ buf[i]) & 0xff];
    }
    return ~crc >>> 0;
  }

  const crcTable = (() => {
    let c;
    const table = [];
    for (let n = 0; n < 256; n++) {
      c = n;
      for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      }
      table[n] = c;
    }
    return table;
  })();

  function uint8ArrayToBase64(bytes) {
    let binary = "";
    const len = bytes.byteLength;
    for (let i = 0; i < len; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary);
  }


  /* =========================================================================
     TAB 3: SIMULATED LABS CONTROLLER
     ========================================================================= */

  async function loadLabs() {
    const container = document.getElementById("labs-list-container");
    try {
      const res = await fetch("/api/android/labs");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.labs = await res.json();

      container.innerHTML = "";
      state.labs.forEach(lab => {
        const card = document.createElement("div");
        card.className = "lab-card";
        card.innerHTML = `
          <div class="lab-card-top">
            <h3>${escapeHtml(lab.title)}</h3>
            <span class="difficulty-badge">${escapeHtml(lab.difficulty)}</span>
          </div>
          <p>${escapeHtml(lab.scenario)}</p>
          <button type="button" class="btn-primary btn-open-lab" data-id="${lab.lab_id}">Launch Lab Exercise</button>
        `;
        card.querySelector(".btn-open-lab").addEventListener("click", () => openLabModal(lab.lab_id));
        container.appendChild(card);
      });
    } catch (err) {
      container.innerHTML = `<div class="error-msg">Failed to load labs: ${escapeHtml(err.message)}</div>`;
    }
  }

  const labModal = document.getElementById("active-lab-modal");
  const btnCloseModal = document.getElementById("btn-close-lab-modal");
  btnCloseModal.addEventListener("click", () => labModal.hidden = true);

  async function openLabModal(labId) {
    state.activeLabId = labId;
    labModal.hidden = false;
    document.getElementById("lab-evaluation-result").hidden = true;
    document.getElementById("lab-analysis-input").value = "";

    try {
      const res = await fetch(`/api/android/labs/${labId}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const lab = await res.json();

      document.getElementById("modal-lab-title").textContent = lab.title;
      document.getElementById("modal-lab-diff").textContent = lab.difficulty;
      document.getElementById("modal-lab-scenario").textContent = lab.scenario;
      document.getElementById("modal-lab-manifest").textContent = lab.inert_fixture_manifest;
      document.getElementById("modal-lab-code").textContent = lab.inert_fixture_code;

      const objList = document.getElementById("modal-lab-objectives");
      objList.innerHTML = "";
      (lab.objectives || []).forEach(o => {
        const li = document.createElement("li");
        li.textContent = o;
        objList.appendChild(li);
      });

      document.getElementById("modal-lab-hints").textContent = (lab.hints && lab.hints.length > 0) ? `Hint: ${lab.hints[0]}` : "";
    } catch (err) {
      alert(`Error loading lab details: ${err.message}`);
    }
  }

  document.getElementById("btn-submit-lab-analysis").addEventListener("click", async () => {
    const text = document.getElementById("lab-analysis-input").value.trim();
    if (!text) {
      alert("Please enter your analysis before submitting.");
      return;
    }

    try {
      const res = await fetch("/api/android/labs/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          lab_id: state.activeLabId,
          answers: { "student_analysis": text },
          findings_reported: [text]
        })
      });
      const result = await res.json();

      const resBox = document.getElementById("lab-evaluation-result");
      resBox.hidden = false;
      resBox.className = `lab-result-card ${result.passed ? 'passed' : 'failed'}`;
      document.getElementById("eval-result-heading").textContent = `Score: ${result.score} / ${result.max_score} (${result.passed ? 'PASSED ✓' : 'NEEDS REVISION ✗'})`;
      document.getElementById("eval-result-feedback").textContent = result.feedback;

      const detailsList = document.getElementById("eval-result-details");
      detailsList.innerHTML = "";
      (result.detected_flaws || []).forEach(d => {
        const li = document.createElement("li");
        li.textContent = d;
        detailsList.appendChild(li);
      });
    } catch (err) {
      alert(`Evaluation Error: ${err.message}`);
    }
  });


  /* =========================================================================
     TAB 4: PROGRESS CONTROLLER
     ========================================================================= */

  async function loadProgress() {
    try {
      const res = await fetch(`/api/android/progress?user_id=${state.userId}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      const legacyCount = (data.legacy_completed_lessons || []).length + (data.legacy_lab_results || []).length;
      document.getElementById("legacy-progress-status").textContent = legacyCount ? `${legacyCount} legacy completion/grade records retained for review; they do not establish current completion or rubric credit.` : "";
      document.getElementById("stat-lessons-completed").textContent = `${data.total_lessons_completed} / 12`;
      document.getElementById("stat-quiz-accuracy").textContent = `${data.quiz_stats.accuracy_percent}%`;
      document.getElementById("stat-apks-analyzed").textContent = data.total_apks_analyzed;
      document.getElementById("stat-labs-completed").textContent = `${data.total_labs_passed} / 7`;

      // Lessons table
      const lessonsTable = document.getElementById("progress-lessons-table");
      lessonsTable.innerHTML = "";
      if (data.completed_lessons && data.completed_lessons.length > 0) {
        data.completed_lessons.forEach(l => {
          const row = document.createElement("div");
          row.className = "detail-row";
          row.innerHTML = `
            <span><strong>${escapeHtml(l.lesson_id)}</strong> (${escapeHtml(l.tier)})</span>
            <span style="color: var(--accent-green);">Completed: ${new Date(l.completed_at).toLocaleDateString()}</span>
          `;
          lessonsTable.appendChild(row);
        });
      } else {
        lessonsTable.innerHTML = "<div class='empty-state'>No modules completed yet.</div>";
      }

      // Labs table
      const labsTable = document.getElementById("progress-labs-table");
      labsTable.innerHTML = "";
      if (data.completed_labs && data.completed_labs.length > 0) {
        data.completed_labs.forEach(lab => {
          const row = document.createElement("div");
          row.className = "detail-row";
          row.innerHTML = `
            <span><strong>${escapeHtml(lab.lab_id)}</strong></span>
            <span style="color: var(--accent-cyan); font-weight:600;">Score: ${lab.score} / 100</span>
          `;
          labsTable.appendChild(row);
        });
      } else {
        labsTable.innerHTML = "<div class='empty-state'>No simulated labs completed yet.</div>";
      }
    } catch (err) {
      console.error("Progress loading error:", err);
    }
  }


  // Utility Helpers
  function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
  }

  // Initialize
  loadLessons();
});
