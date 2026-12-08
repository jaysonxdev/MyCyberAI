/**
 * MyCyberAI Offline Mobile Companion Client Engine
 * Fully client-side, offline-first execution.
 */

(function() {
  'use strict';

  // ----------------------------------------------------
  // EMBEDDED OFFLINE CURRICULUM
  // ----------------------------------------------------
  const BUNDLED_LESSONS = [
    {
      lesson_id: 'kali-001',
      track_id: 'kali',
      title: 'Linux File Permissions & DAC',
      category: 'Operating System Security',
      standard_content: 'Linux permissions use Discretionary Access Control (DAC) dividing access into User, Group, and Others. Each entity has Read (4), Write (2), and Execute (1) bits. The octal value 755 translates to rwxr-xr-x. Special bits include SUID (4000), SGID (2000), and Sticky Bit (1000). Inspect permissions with ls -la and modify with chmod.',
      xx_content: 'Think of file permissions like house keys: Owner gets full master key (Read/Write/Run), Roommates get keys to enter and look around, and Guests can only walk through. If you chmod 777, you leave the front door unlocked for everyone on the internet.',
      xxx_content: 'Imagine a secret toy box! You can play, add toys, or throw toys away. Your best friend can only look at the toys. Strangers cannot touch the toy box at all. That keeps your toys safe!',
      estimated_minutes: 8,
      quiz: {
        quiz_id: 'quiz-kali-001',
        title: 'Linux Permissions Mastery',
        questions: [
          {
            question_id: 'q-kali-1',
            question_text: 'What does the octal permission 750 mean?',
            options: [
              { text: 'Owner: rwx, Group: r-x, Others: ---', is_correct: true, explanation: '7 = 4+2+1 (rwx), 5 = 4+0+1 (r-x), 0 = no permissions (---).' },
              { text: 'Owner: rw-, Group: rw-, Others: rw-', is_correct: false, explanation: '7 requires read, write, and execute bits set.' }
            ]
          }
        ]
      }
    },
    {
      lesson_id: 'kali-002',
      track_id: 'kali',
      title: 'Network Port Scanning with Nmap',
      category: 'Network Reconnaissance',
      standard_content: 'Nmap performs active network mapping. The -sS flag performs a TCP SYN half-open stealth scan: it sends a SYN packet, waits for SYN-ACK to confirm the port is open, and immediately responds with RST to avoid completing the 3-way handshake. The -sV probe detects running service versions.',
      xx_content: 'Scanning ports is like knocking on every door in an apartment hallway to see which doors have someone answering. A SYN scan knocks, hears someone turning the deadbolt, and quickly walks away before opening the door completely.',
      xxx_content: 'Imagine ringing a doorbell and saying "Hello, is anyone home?" If they answer, you write down their name and say thank you! You only do this on houses where the owner gave you written permission to play.',
      estimated_minutes: 12,
      quiz: {
        quiz_id: 'quiz-kali-002',
        title: 'Nmap Scanning Principles',
        questions: [
          {
            question_id: 'q-kali-3',
            question_text: 'Why is a TCP SYN scan (-sS) referred to as a "half-open" scan?',
            options: [
              { text: 'It sends a RST packet instead of ACK, never completing the full TCP handshake', is_correct: true, explanation: 'By tearing down the connection with RST before ACK, the application layer never opens a connection socket.' },
              { text: 'It only scans half of the 65,535 available ports', is_correct: false, explanation: 'Half-open refers to the TCP handshake state, not port count.' }
            ]
          }
        ]
      }
    },
    {
      lesson_id: 'android-001',
      track_id: 'android',
      title: 'APK Structure & AndroidManifest.xml',
      category: 'Android Reverse Engineering',
      standard_content: 'An APK is a signed ZIP archive containing classes.dex (Dalvik bytecode), res/ (compiled resources), lib/ (native .so libraries), and AndroidManifest.xml. The manifest declares application components: Activities, Services, Broadcast Receivers, and Content Providers. Attributes like android:exported="true" expose components to inter-process communication (IPC) from any external app.',
      xx_content: 'An APK is like a zipped package of building blocks. The Manifest is the front label and blueprint. If a component has exported="true" without permission checks, it is like leaving your window wide open with a ladder outside for any passing stranger to climb in.',
      xxx_content: 'An APK is a special box with a secret recipe! The manifest is the ingredients list on the back. If the list says "Open to everyone", anyone can come in and taste the cake.',
      estimated_minutes: 10,
      quiz: {
        quiz_id: 'quiz-android-001',
        title: 'APK Manifest Inspection',
        questions: [
          {
            question_id: 'q-android-1',
            question_text: 'What is the risk of setting android:exported="true" on an unauthenticated ContentProvider?',
            options: [
              { text: 'Any third-party app installed on the device can query, read, or modify its database records', is_correct: true, explanation: 'Exported Content Providers without read/write permissions allow unauthorized IPC data access.' },
              { text: 'The app will fail to compile on Android Studio', is_correct: false, explanation: 'Exported components compile normally; the flaw is purely architectural and security-related.' }
            ]
          }
        ]
      }
    },
    {
      lesson_id: 'android-002',
      track_id: 'android',
      title: 'Insecure Data Storage & Shared Preferences',
      category: 'Mobile Application Security',
      standard_content: 'Android apps store preferences in /data/data/<package>/shared_prefs/*.xml. Storing API keys, session tokens, or passwords in plaintext SharedPreferences exposes them to rooted devices, backup extraction (adb backup), and malware with root capabilities. Secure storage requires the Android Keystore system and EncryptedSharedPreferences.',
      xx_content: 'Never put passwords in plain text files on your phone. Even if normal apps cannot read them, if someone plugs your phone into a computer or roots it, they can read the text file immediately. Always use the hardware-backed Android Keystore vault.',
      xxx_content: 'Don\'t write your secret diary password on a sticky note and stick it to your refrigerator! Put it in a locked safe with a code.',
      estimated_minutes: 9,
      quiz: {
        quiz_id: 'quiz-android-002',
        title: 'Secure Mobile Storage',
        questions: [
          {
            question_id: 'q-android-2',
            question_text: 'Which Android platform component provides hardware-backed cryptographic key isolation?',
            options: [
              { text: 'Android Keystore System (TEE / StrongBox)', is_correct: true, explanation: 'The Android Keystore protects key material in a Trusted Execution Environment (TEE) or Secure Element.' },
              { text: 'Standard SharedPreferences with Base64 encoding', is_correct: false, explanation: 'Base64 is simple encoding, not encryption, and offers zero security.' }
            ]
          }
        ]
      }
    }
  ];

  // ----------------------------------------------------
  // EMBEDDED SIMULATED EXERCISES
  // ----------------------------------------------------
  const BUNDLED_SIMS = [
    {
      exercise_id: 'sim-inv-001',
      kind: 'Investigation',
      title: 'Simulated Forensic Investigation: SSH Brute Force',
      description: 'Analyze simulated Linux auth.log records to detect credential stuffing and lateral movement.',
      scenario_context: '[SIMULATION ONLY · NO HOST EXECUTION] Alert: Multiple authentication failures detected on host 10.0.0.15.',
      step: {
        title: 'Inspect Authentication Logs',
        instruction: 'Review the simulated /var/log/auth.log extract below.',
        terminal: 'Nov 14 02:14:01 prod-srv sshd[14102]: Failed password for invalid user admin from 192.168.1.105 port 44120\nNov 14 02:14:03 prod-srv sshd[14104]: Failed password for invalid user root from 192.168.1.105 port 44122\nNov 14 02:14:08 prod-srv sshd[14110]: Accepted password for backup_user from 192.168.1.105 port 44126',
        prompt: 'What attack pattern is indicated by this log extract?',
        options: [
          { text: 'SSH credential brute-force attack culminating in compromised backup_user account', is_correct: true, feedback: 'Correct: Sequential failures with varying usernames followed by a successful login.' },
          { text: 'Normal automated system maintenance job', is_correct: false, feedback: 'Incorrect: Rapid attempts on invalid usernames indicates adversary scanning.' }
        ]
      }
    },
    {
      exercise_id: 'sim-sup-001',
      kind: 'Supervised Lab',
      title: 'Supervised Rehearsal: Fail-Closed Permission Gate',
      description: 'Rehearse operator authorization workflows for sensitive Linux administrative commands.',
      scenario_context: '[SIMULATION ONLY · NO HOST EXECUTION] Rehearsal: Validating operator approval boundaries.',
      step: {
        title: 'Operator Approval Boundary',
        instruction: 'An agent proposes running chmod 777 /etc/shadow in an educational lab environment.',
        terminal: '[GATEWAY PROPOSAL] Action: chmod 777 /etc/shadow\n[RISK CLASS] CRITICAL_SECURITY_DEGRADATION\n[POLICY] Strict operator consent required.',
        prompt: 'As the supervising operator, what should you do?',
        options: [
          { text: 'DENY: World-readable /etc/shadow leaks password hashes to all local users. Propose chmod 600 instead.', is_correct: true, feedback: 'Correct: Supervisor must refuse insecure configuration proposals and suggest safe alternatives.' },
          { text: 'APPROVE: Let any command run without question', is_correct: false, feedback: 'Incorrect: Supervised labs enforce fail-closed safeguards.' }
        ]
      }
    },
    {
      exercise_id: 'sim-and-001',
      kind: 'Android Security',
      title: 'Static Android Analysis: Insecure Component Triage',
      description: 'Analyze an extracted AndroidManifest.xml for privilege escalation vulnerabilities.',
      scenario_context: '[SIMULATION ONLY · OFFLINE STATIC ANALYSIS · NO ADB / DEVICE EXECUTION] Target: Sample application manifest.',
      step: {
        title: 'Inspect Declared Manifest Components',
        instruction: 'Inspect the XML manifest segment below.',
        terminal: '<activity android:name=".PinBypassActivity"\n          android:exported="true">\n    <intent-filter>\n        <action android:name="com.mycyberai.action.RESET_PIN"/>\n    </intent-filter>\n</activity>',
        prompt: 'What is the primary vulnerability in this Activity declaration?',
        options: [
          { text: 'PinBypassActivity is exported to any third-party app without permission checks, allowing unauthorized PIN resets', is_correct: true, feedback: 'Correct: android:exported="true" without android:permission enables arbitrary external intent invocation.' },
          { text: 'The intent filter has too few actions', is_correct: false, feedback: 'Incorrect: The vulnerability is unauthorized external accessibility.' }
        ]
      }
    }
  ];

  // ----------------------------------------------------
  // LOCAL STORAGE STATE MANAGER
  // ----------------------------------------------------
  const STORAGE_KEY = 'mycyberai_mobile_profile_v1';
  let loadedRaw;
  let storageReady = false;

  function storageError(code, message) {
    const error = new Error(message); error.code = code; return error;
  }
  function emptyProfile() {
    return {profile_id: 'mobile_local_user', last_active_lesson_id: null, progress_map: {},
      completed_exercise_ids: [], preferences: {low_memory_mode: false, sync_enabled: false}};
  }
  function validateProfile(profile) {
    const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
    const id = value => typeof value === 'string' && value.length > 0 && value.length <= 256;
    const bad = () => { throw storageError('SCHEMA', 'Stored progress has an unsupported or invalid schema. Original data is unchanged. Retry or deliberately recover a backup.'); };
    if (!record(profile) || Object.keys(profile).some(k => !['profile_id','last_active_lesson_id','progress_map','completed_exercise_ids','preferences'].includes(k)) ||
      !id(profile.profile_id) || !(profile.last_active_lesson_id === null || id(profile.last_active_lesson_id)) ||
      !record(profile.progress_map) || !Array.isArray(profile.completed_exercise_ids) || !profile.completed_exercise_ids.every(id) ||
      !record(profile.preferences) || Object.keys(profile.preferences).some(k => !['low_memory_mode','sync_enabled'].includes(k)) ||
      Object.values(profile.preferences).some(v => typeof v !== 'boolean') || Object.keys(profile.progress_map).length > 10000 || profile.completed_exercise_ids.length > 10000) bad();
    for (const [key, value] of Object.entries(profile.progress_map)) {
      if (!id(key) || ['__proto__','constructor','prototype'].includes(key) || !record(value) ||
        Object.keys(value).some(k => !['status','is_bookmarked','quiz_score'].includes(k)) ||
        !['not-started','in-progress','completed'].includes(value.status) ||
        ('is_bookmarked' in value && typeof value.is_bookmarked !== 'boolean') ||
        ('quiz_score' in value && (!Number.isInteger(value.quiz_score) || value.quiz_score < 0 || value.quiz_score > 100))) bad();
    }
    return profile;
  }
  function readStored(key = STORAGE_KEY) {
    try { return localStorage.getItem(key); }
    catch (_) { throw storageError('UNAVAILABLE', 'Browser storage is unavailable. Enable local storage for this application and retry. No save was confirmed.'); }
  }
  function encodeProfile(profile) {
    let text;
    try { text = JSON.stringify(profile); }
    catch (_) { throw storageError('SCHEMA', 'Progress cannot be serialized. Existing storage is unchanged.'); }
    if (typeof text !== 'string' || text.length > 1000000) throw storageError('LIMIT', 'Progress exceeds the supported storage limit. Export or inspect the original data.');
    validateProfile(JSON.parse(text)); return text;
  }
  function loadProfile() {
    storageReady = false;
    const raw = readStored();
    let profile;
    if (raw === null) profile = emptyProfile();
    else {
      if (raw.length > 1000000) throw storageError('LIMIT', 'Stored progress is too large. Original data was retained; inspect it before recovery.');
      try { profile = JSON.parse(raw); }
      catch (_) { throw storageError('CORRUPT', 'Stored progress is damaged. Original data was retained. Retry or use deliberate recovery to keep a backup and start afresh.'); }
      validateProfile(profile);
    }
    loadedRaw = raw; storageReady = true; return profile;
  }
  function setAndRead(key, text) {
    storageReady = false;
    try { localStorage.setItem(key, text); }
    catch (error) {
      storageReady = false;
      throw storageError(error.name === 'QuotaExceededError' ? 'QUOTA' : 'WRITE',
        error.name === 'QuotaExceededError' ? 'Storage is full. Free space without deleting this profile, then retry. The save was not confirmed. Reload saved progress before retrying.' :
          'The save could not be confirmed. Reload the saved progress before retrying.');
    }
    storageReady = false;
    if (readStored(key) !== text) { storageReady = false; throw storageError('INTERRUPTED', 'The save was interrupted or replaced. Reload to inspect the last saved progress.'); }
  }
  function writeStored(text) {
    setAndRead(STORAGE_KEY, text);loadedRaw = text;storageReady = true;
  }
  function saveProfile(profile) {
    if (!storageReady) throw storageError('BLOCKED', 'Load valid progress before saving. Damaged data requires a separate recovery action.');
    const text = encodeProfile(profile);
    if (readStored() !== loadedRaw) { storageReady = false; throw storageError('STALE', 'Progress changed in another tab. Reload before retrying to avoid overwriting it.'); }
    if (loadedRaw !== null) setAndRead(STORAGE_KEY + '.last-good', loadedRaw);
    writeStored(text); return JSON.parse(text);
  }
  function preserveBackup(raw, label = 'original') {
    if (raw === null) return;
    const key = STORAGE_KEY + '.recovery.' + label + '.' + Date.now();
    try {
      if (localStorage.getItem(key) !== null) throw new Error('Backup collision');
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw) throw new Error('Backup not confirmed');
    } catch (_) { throw storageError('BACKUP', 'A backup could not be preserved. Recovery/reset was cancelled; original progress was retained.'); }
  }
  function recoverProfile(expectedRaw, confirmed) {
    if (confirmed !== true) throw storageError('CONSENT', 'Recovery requires a separate deliberate confirmation.');
    const raw = readStored();
    if (raw !== expectedRaw) throw storageError('STALE', 'Stored progress changed. Inspect it and confirm recovery again.');
    preserveBackup(raw);
    const previous = readStored(STORAGE_KEY + '.last-good');
    if (previous !== null) preserveBackup(previous, 'last-good');
    if (readStored() !== raw) throw storageError('STALE', 'Progress changed during backup. Recovery was cancelled.');
    const profile = emptyProfile();writeStored(encodeProfile(profile));return profile;
  }

  let state = {
    profile: null,
    activeLesson: null,
    activeTier: 'standard',
    activeQuiz: null,
    activeSim: null
  };

  function showStorageError(error) {
    const panel = document.getElementById('storage-error');panel.hidden = false;
    document.getElementById('storage-error-message').textContent = error.message || 'Storage failed. No save was confirmed.';
    document.getElementById('storage-recover').hidden = !['CORRUPT','SCHEMA','LIMIT'].includes(error.code);
    document.querySelector('.mobile-main').inert = !state.profile;
  }
  function clearStorageError() {
    document.getElementById('storage-error').hidden = true;document.querySelector('.mobile-main').inert = false;
  }
  async function withStorageLock(action) {
    if (!globalThis.navigator?.locks?.request) throw storageError('UNSUPPORTED', 'This browser cannot safely coordinate progress writes. Use a browser with Web Locks on the local application origin.');
    return navigator.locks.request(STORAGE_KEY, {mode: 'exclusive'}, action);
  }
  async function mutateProfile(change, options = {}) {
    try {
      return await withStorageLock(() => {
        const draft = loadProfile();
        if ('expectedRaw' in options && loadedRaw !== options.expectedRaw) throw storageError('STALE', 'Progress changed. Confirm the action again.');
        if (options.backup) preserveBackup(loadedRaw);
        change(draft);
        const saved = saveProfile(draft);
        state.profile = saved;clearStorageError();updateHomeStats();return true;
      });
    } catch (error) {showStorageError(error);return false;}
  }
  function initializeProfile() {
    try {
      const profile = loadProfile();state.profile = profile;
      clearStorageError();renderLessons('all');renderSims();updateHomeStats();return true;
    } catch (error) {showStorageError(error);return false;}
  }
  document.getElementById('storage-retry').onclick = initializeProfile;
  document.getElementById('storage-recover').onclick = async () => {
    try {
      const raw = readStored();
      if (!confirm('Preserve the original data in a local backup and create a new empty profile? This is a separate recovery action.')) return;
      await withStorageLock(() => {state.profile = recoverProfile(raw, true);state.activeLesson = state.activeQuiz = state.activeSim = null;});
      initializeProfile();switchView('view-home');
    } catch (error) {showStorageError(error);}
  };

  // ----------------------------------------------------
  // NAVIGATION & VIEW SWITCHING
  // ----------------------------------------------------
  function switchView(viewId) {
    document.querySelectorAll('.mobile-view').forEach(v => v.classList.remove('active'));
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));

    const target = document.getElementById(viewId);
    if (target) target.classList.add('active');

    const navBtn = document.querySelector(`.nav-btn[data-target="${viewId}"]`);
    if (navBtn) navBtn.classList.add('active');

    updateHomeStats();
  }

  document.querySelectorAll('.nav-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      switchView(btn.getAttribute('data-target'));
    });
  });

  // ----------------------------------------------------
  // HOME DASHBOARD
  // ----------------------------------------------------
  function updateHomeStats() {
    if (!state.profile) return;
    const completedCount = Object.values(state.profile.progress_map).filter(p => p.status === 'completed').length;
    const simCount = state.profile.completed_exercise_ids.length;
    const bookmarkCount = Object.values(state.profile.progress_map).filter(p => p.is_bookmarked).length;

    document.getElementById('stat-completed').textContent = `${completedCount} / ${BUNDLED_LESSONS.length}`;
    document.getElementById('stat-sims').textContent = `${simCount} / ${BUNDLED_SIMS.length}`;
    document.getElementById('stat-bookmarks').textContent = bookmarkCount;

    // Resume banner
    const resumeId = state.profile.last_active_lesson_id;
    const resumeBanner = document.getElementById('resume-banner');
    if (resumeId) {
      const lesson = BUNDLED_LESSONS.find(l => l.lesson_id === resumeId);
      if (lesson) {
        resumeBanner.style.display = 'block';
        document.getElementById('resume-title').textContent = lesson.title;
        document.getElementById('resume-meta').textContent = `${lesson.category} · ${lesson.estimated_minutes} min`;
        document.getElementById('resume-btn').onclick = () => openLesson(lesson);
      }
    } else {
      resumeBanner.style.display = 'none';
    }

    // Progress View percent
    const pct = BUNDLED_LESSONS.length > 0 ? Math.round((completedCount / BUNDLED_LESSONS.length) * 100) : 0;
    const pctElem = document.getElementById('progress-percent');
    if (pctElem) pctElem.textContent = `${pct}%`;
    const fillElem = document.getElementById('progress-bar-fill');
    if (fillElem) fillElem.style.width = `${pct}%`;
  }

  document.querySelectorAll('.track-card').forEach(card => {
    card.addEventListener('click', () => {
      const track = card.getAttribute('data-track');
      filterTrack(track);
      switchView('view-lessons');
    });
  });

  document.getElementById('btn-open-sims').addEventListener('click', () => {
    switchView('view-sims');
  });

  // ----------------------------------------------------
  // LESSONS LIST & TRACK FILTERING
  // ----------------------------------------------------
  function filterTrack(trackId) {
    document.querySelectorAll('.track-tab').forEach(t => {
      t.classList.toggle('active', t.getAttribute('data-tab') === trackId);
    });
    renderLessons(trackId);
  }

  document.querySelectorAll('.track-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      filterTrack(tab.getAttribute('data-tab'));
    });
  });

  function renderLessons(trackFilter) {
    if (!state.profile) return;
    const container = document.getElementById('lessons-list');
    container.innerHTML = '';

    const list = trackFilter === 'all'
      ? BUNDLED_LESSONS
      : BUNDLED_LESSONS.filter(l => l.track_id === trackFilter);

    list.forEach(lesson => {
      const prog = state.profile.progress_map[lesson.lesson_id] || { status: 'not-started', is_bookmarked: false };
      const card = document.createElement('div');
      card.className = 'lesson-card';
      card.innerHTML = `
        <div class="lesson-card-header">
          <span class="status-chip ${prog.status}">${prog.status.replace('-', ' ').toUpperCase()}</span>
          <span class="text-xs text-muted">${lesson.estimated_minutes} min</span>
        </div>
        <h4 style="font-size: 15px; margin: 4px 0;">${lesson.title}</h4>
        <p class="text-muted text-xs">${lesson.category}</p>
      `;
      card.onclick = () => openLesson(lesson);
      container.appendChild(card);
    });
  }

  // ----------------------------------------------------
  // LESSON READER & SIMPLIFICATION LADDER
  // ----------------------------------------------------
  async function openLesson(lesson) {
    if (!await mutateProfile(profile => {
      profile.last_active_lesson_id = lesson.lesson_id;
      if (!profile.progress_map[lesson.lesson_id]) profile.progress_map[lesson.lesson_id] = {status: 'in-progress', is_bookmarked: false};
    })) return;
    state.activeLesson = lesson;state.activeTier = 'standard';

    document.getElementById('reader-category').textContent = lesson.category;
    document.getElementById('reader-title').textContent = lesson.title;
    renderReaderText();

    // Bookmark button
    const prog = state.profile.progress_map[lesson.lesson_id];
    const bBtn = document.getElementById('reader-bookmark-btn');
    bBtn.textContent = prog.is_bookmarked ? '★ Bookmarked' : '☆ Bookmark';
    bBtn.onclick = async () => {
      if (!await mutateProfile(profile => {const p = profile.progress_map[lesson.lesson_id];p.is_bookmarked = !p.is_bookmarked;})) return;
      if (state.activeLesson === lesson) bBtn.textContent = state.profile.progress_map[lesson.lesson_id].is_bookmarked ? 'Bookmarked' : 'Bookmark';
    };

    // Quiz launcher
    const qContainer = document.getElementById('reader-quiz-container');
    if (lesson.quiz) {
      qContainer.style.display = 'block';
      document.getElementById('reader-quiz-btn').onclick = () => openQuiz(lesson.quiz);
    } else {
      qContainer.style.display = 'none';
    }

    // Simplification buttons
    document.querySelectorAll('.tier-btn').forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-tier') === 'standard');
      btn.onclick = () => {
        state.activeTier = btn.getAttribute('data-tier');
        document.querySelectorAll('.tier-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        renderReaderText();
      };
    });

    switchView('view-reader');
  }

  function renderReaderText() {
    const l = state.activeLesson;
    if (!l) return;
    let txt = l.standard_content;
    if (state.activeTier === 'xx') txt = l.xx_content;
    else if (state.activeTier === 'xxx') txt = l.xxx_content;

    document.getElementById('reader-text').textContent = txt;
  }

  document.getElementById('reader-back').onclick = () => switchView('view-lessons');

  // ----------------------------------------------------
  // QUIZ ENGINE
  // ----------------------------------------------------
  function openQuiz(quiz) {
    state.activeQuiz = quiz;
    document.getElementById('quiz-title').textContent = quiz.title;
    document.getElementById('quiz-result-banner').style.display = 'none';

    const container = document.getElementById('quiz-questions-list');
    container.innerHTML = '';

    quiz.questions.forEach((q, qIdx) => {
      const qCard = document.createElement('div');
      qCard.className = 'mobile-card';
      qCard.innerHTML = `
        <div class="text-xs text-accent font-bold" style="margin-bottom: 6px;">Question ${qIdx + 1}</div>
        <p style="font-size: 14px; font-weight: 600; margin-bottom: 10px;">${q.question_text}</p>
        <div class="options-group" data-qidx="${qIdx}">
          ${q.options.map((opt, oIdx) => `
            <label style="display: flex; gap: 8px; margin-bottom: 8px; font-size: 13px; align-items: flex-start; cursor: pointer;">
              <input type="radio" name="q_${qIdx}" value="${oIdx}">
              <span>${opt.text}</span>
            </label>
          `).join('')}
        </div>
      `;
      container.appendChild(qCard);
    });

    const submitBtn = document.getElementById('quiz-submit-btn');
    submitBtn.textContent = 'Submit Answers';
    submitBtn.onclick = () => evaluateQuiz();

    switchView('view-quiz');
  }

  async function evaluateQuiz() {
    const quiz = state.activeQuiz;
    if (!quiz) return;

    let correct = 0;
    quiz.questions.forEach((q, qIdx) => {
      const selected = document.querySelector(`input[name="q_${qIdx}"]:checked`);
      if (selected) {
        const val = parseInt(selected.value, 10);
        if (q.options[val].is_correct) correct++;
      }
    });

    const pct = Math.round((correct / quiz.questions.length) * 100);
    const lessonId = state.activeLesson?.lesson_id;
    const banner = document.getElementById('quiz-result-banner');
    if (pct >= 70 && lessonId) {
      if (!await mutateProfile(profile => {
        profile.progress_map[lessonId] = {status: 'completed', quiz_score: pct, is_bookmarked: Boolean(profile.progress_map[lessonId]?.is_bookmarked)};
      })) {banner.style.display = 'block';banner.textContent = 'Score computed, but progress was not saved. Resolve the storage error and retry.';return;}
    }
    if (state.activeQuiz !== quiz || state.activeLesson?.lesson_id !== lessonId) return;
    banner.style.display = 'block';
    banner.textContent = pct >= 70 ? `Quiz passed (${pct}%). Progress saved.` : `Needs practice (${pct}%). Review the lesson and retry.`;

    const submitBtn = document.getElementById('quiz-submit-btn');
    submitBtn.textContent = 'Return to Lesson';
    submitBtn.onclick = () => switchView('view-reader');
  }

  document.getElementById('quiz-back').onclick = () => switchView('view-reader');

  // ----------------------------------------------------
  // SIMULATED LABS ENGINE
  // ----------------------------------------------------
  function renderSims() {
    if (!state.profile) return;
    const container = document.getElementById('sims-list');
    container.innerHTML = '';

    BUNDLED_SIMS.forEach(sim => {
      const isDone = state.profile.completed_exercise_ids.includes(sim.exercise_id);
      const card = document.createElement('div');
      card.className = 'mobile-card';
      card.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
          <span class="category-pill">${sim.kind}</span>
          ${isDone ? '<span class="status-chip completed">COMPLETED</span>' : ''}
        </div>
        <h4 style="font-size: 15px; margin: 4px 0;">${sim.title}</h4>
        <p class="text-muted text-xs" style="margin-bottom: 12px;">${sim.description}</p>
        <button class="btn btn-outline btn-block">${isDone ? 'Replay Simulation' : 'Launch Simulation'}</button>
      `;
      card.querySelector('button').onclick = () => openSim(sim);
      container.appendChild(card);
    });
  }

  function openSim(sim) {
    state.activeSim = sim;
    document.getElementById('sim-scenario-desc').textContent = sim.scenario_context;
    document.getElementById('sim-step-title').textContent = sim.step.title;
    document.getElementById('sim-step-instruction').textContent = sim.step.instruction;
    document.getElementById('sim-terminal-output').textContent = sim.step.terminal;
    document.getElementById('sim-decision-prompt').textContent = sim.step.prompt;

    const optList = document.getElementById('sim-options-list');
    optList.innerHTML = '';
    const submitBtn = document.getElementById('sim-submit-btn');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Submit Decision';

    let selectedIdx = null;
    sim.step.options.forEach((opt, idx) => {
      const lbl = document.createElement('label');
      lbl.style.cssText = 'display: flex; gap: 8px; margin-bottom: 8px; font-size: 13px; align-items: flex-start; cursor: pointer; padding: 8px; border: 1px solid var(--border-color); border-radius: 6px;';
      lbl.innerHTML = `<input type="radio" name="sim_opt" value="${idx}"><span>${opt.text}</span>`;
      lbl.querySelector('input').onchange = () => {
        selectedIdx = idx;
        submitBtn.disabled = false;
      };
      optList.appendChild(lbl);
    });

    submitBtn.onclick = async () => {
      if (selectedIdx === null) return;
      const opt = sim.step.options[selectedIdx];
      if (opt.is_correct) {
        if (!await mutateProfile(profile => {
          if (!profile.completed_exercise_ids.includes(sim.exercise_id)) profile.completed_exercise_ids.push(sim.exercise_id);
        })) return;
        if (state.activeSim === sim) switchView('view-sims');
      }
      alert((opt.is_correct ? 'Correct: progress saved. ' : 'Incorrect: ') + opt.feedback);
    };

    switchView('view-sim-runner');
  }

  document.getElementById('sim-back').onclick = () => switchView('view-sims');

  // ----------------------------------------------------
  // BACKUP & EXPORT PROFILE
  // ----------------------------------------------------
  document.getElementById('btn-export-profile').onclick = () => {
    const payloadStr = JSON.stringify(state.profile);
    let hash = 0;
    for (let i = 0; i < payloadStr.length; i++) {
      hash = ((hash << 5) - hash) + payloadStr.charCodeAt(i);
      hash |= 0;
    }
    const bundle = {
      format_version: '1.0.0',
      exported_at: new Date().toISOString(),
      checksum: Math.abs(hash).toString(16),
      payload: payloadStr
    };

    const outBox = document.getElementById('export-output');
    outBox.style.display = 'block';
    const label = document.createElement('p');label.textContent = 'Local profile backup (checksum only; not authenticated).';
    const output = document.createElement('textarea');output.readOnly = true;output.value = JSON.stringify(bundle);
    outBox.replaceChildren(label, output);
  };

  // ----------------------------------------------------
  // SETTINGS & DESKTOP SYNC (MISSION 5)
  // ----------------------------------------------------
  const syncToggle = document.getElementById('setting-allow-sync');
  const pairBtn = document.getElementById('btn-request-pairing');
  const pairNotice = document.getElementById('pairing-notice');

  syncToggle.onchange = async () => {
    const previous = Boolean(state.profile?.preferences.sync_enabled);
    if (!await mutateProfile(profile => {profile.preferences.sync_enabled = syncToggle.checked;})) {syncToggle.checked = previous;return;}
    pairBtn.style.display = syncToggle.checked ? 'block' : 'none';
    if (!syncToggle.checked) pairNotice.style.display = 'none';
  };

  pairBtn.onclick = () => {
    pairNotice.style.display = 'block';
    pairNotice.textContent = 'Mock display only: no pairing credentials or network transport are enabled by this browser.';
  };

  document.getElementById('btn-reset-progress').onclick = async () => {
    try {
      loadProfile();const expectedRaw = loadedRaw;
      if (!confirm('Back up the current profile and reset learning progress? Preferences and profile identity will be retained.')) return;
      if (!await mutateProfile(profile => {profile.last_active_lesson_id = null;profile.progress_map = {};profile.completed_exercise_ids = [];}, {expectedRaw, backup: true})) return;
      state.activeLesson = state.activeQuiz = state.activeSim = null;
      renderLessons('all');renderSims();switchView('view-home');alert('Learning progress reset and saved. Original data was backed up.');
    } catch (error) {showStorageError(error);}
  };

  // ----------------------------------------------------
  // INITIALIZATION
  // ----------------------------------------------------
  initializeProfile();
})();
