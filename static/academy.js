'use strict';

(function () {
  const $ = (id) => document.getElementById(id);

  // Application State
  const state = {
    paths: [],
    progress: null,
    activePathId: null,
    activeLessonId: null,
    activeLabId: null,
    currentDifficulty: 'beginner',
    simplificationCount: 0,
    sessionId: 'session_' + Math.random().toString(36).substring(2, 9),
  };

  // API helper
  async function api(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || `Request failed (${res.status})`);
    }
    return data;
  }

  function setNotice(text, isSuccess = false) {
    const el = $('academy-notice');
    if (!el) return;
    if (!text) {
      el.hidden = true;
      el.textContent = '';
      return;
    }
    el.hidden = false;
    el.textContent = text;
    el.className = 'academy-notice' + (isSuccess ? ' success' : '');
  }

  function showView(viewId) {
    $('view-dashboard').hidden = viewId !== 'view-dashboard';
    $('view-lesson').hidden = viewId !== 'view-lesson';
    $('view-lab').hidden = viewId !== 'view-lab';
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  // -------------------------------------------------------------------------
  // Initialization & Data Loading
  // -------------------------------------------------------------------------

  async function loadInitialData() {
    try {
      setNotice('Loading curriculum paths...');
      const [pathsData, progressData] = await Promise.all([
        api('/api/academy/paths'),
        api('/api/academy/progress'),
      ]);
      setNotice('');

      state.paths = pathsData.paths || [];
      state.progress = progressData || {};

      renderHeaderProgress();
      renderSidebarNav();
      renderDashboard();
    } catch (err) {
      setNotice(`Failed to load Learning Academy: ${err.message}`);
    }
  }

  function renderHeaderProgress() {
    const chip = $('header-progress-chip');
    if (!chip || !state.progress) return;
    const pct = state.progress.completion_percentage || 0;
    chip.textContent = `${pct}% Complete`;
  }

  // -------------------------------------------------------------------------
  // Sidebar Navigation
  // -------------------------------------------------------------------------

  function renderSidebarNav() {
    const nav = $('academy-paths-nav');
    if (!nav) return;
    nav.replaceChildren();

    state.paths.forEach((path) => {
      const group = document.createElement('div');
      group.className = 'path-nav-group';

      const headerBtn = document.createElement('button');
      headerBtn.type = 'button';
      headerBtn.className = 'path-nav-header';
      headerBtn.innerHTML = `
        <span>${escapeHtml(path.title)}</span>
        <span class="path-badge ${path.completion_percentage === 100 ? 'done' : ''}">
          ${path.completed_count}/${path.lesson_count}
        </span>
      `;

      const lessonsList = document.createElement('div');
      lessonsList.className = 'lessons-subnav';

      (path.lessons || []).forEach((l) => {
        const lessonBtn = document.createElement('button');
        lessonBtn.type = 'button';
        lessonBtn.className = 'lesson-nav-btn' + (l.id === state.activeLessonId ? ' active' : '');
        lessonBtn.innerHTML = `
          <span>${l.order}. ${escapeHtml(l.title)}</span>
          ${l.is_completed ? '<span class="check-icon" title="Completed">✓</span>' : ''}
        `;
        lessonBtn.onclick = () => openLesson(l.id);
        lessonsList.appendChild(lessonBtn);
      });

      headerBtn.onclick = () => {
        lessonsList.hidden = !lessonsList.hidden;
      };

      group.appendChild(headerBtn);
      group.appendChild(lessonsList);
      nav.appendChild(group);
    });
  }

  // -------------------------------------------------------------------------
  // Dashboard View
  // -------------------------------------------------------------------------

  function renderDashboard() {
    if (!state.progress) return;

    $('metric-completed').textContent = `${state.progress.completed_lessons_count} / ${state.progress.total_lessons_in_curriculum}`;
    $('metric-quizzes').textContent = state.progress.quizzes_passed_count;
    $('metric-competencies').textContent = state.progress.earned_competencies_count;
    $('metric-confusion').textContent = state.progress.total_confusion_events;

    const grid = $('dashboard-paths-grid');
    if (!grid) return;
    grid.replaceChildren();

    state.paths.forEach((p) => {
      const card = document.createElement('article');
      card.className = 'path-card';
      card.tabIndex = 0;
      card.innerHTML = `
        <div class="path-card-head">
          <h3>${escapeHtml(p.title)}</h3>
          <span class="path-badge ${p.completion_percentage === 100 ? 'done' : ''}">${p.completed_count} / ${p.lesson_count} Completed</span>
        </div>
        <p>${escapeHtml(p.description)}</p>
        <div class="path-progress-bar">
          <div class="path-progress-fill" style="width: ${p.completion_percentage}%"></div>
        </div>
      `;

      card.onclick = () => {
        if (p.lessons && p.lessons.length > 0) {
          // Open first uncompleted lesson, or first lesson
          const nextUncompleted = p.lessons.find((l) => !l.is_completed) || p.lessons[0];
          openLesson(nextUncompleted.id);
        }
      };

      card.onkeydown = (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          card.click();
        }
      };

      grid.appendChild(card);
    });

    const resumeBtn = $('btn-resume-next');
    if (resumeBtn) {
      resumeBtn.onclick = () => {
        const recs = state.progress.recommended_lessons || [];
        if (recs.length > 0) {
          openLesson(recs[0]);
        } else if (state.paths.length > 0 && state.paths[0].lessons.length > 0) {
          openLesson(state.paths[0].lessons[0].id);
        }
      };
    }
  }

  // -------------------------------------------------------------------------
  // Lesson Detail View
  // -------------------------------------------------------------------------

  async function openLesson(lessonId, difficulty = state.currentDifficulty) {
    try {
      setNotice('Loading lesson content...');
      const lesson = await api(`/api/academy/lessons/${encodeURIComponent(lessonId)}?difficulty=${encodeURIComponent(difficulty)}`);
      setNotice('');

      state.activeLessonId = lessonId;
      state.activePathId = lesson.path_id;
      state.currentDifficulty = difficulty;
      state.simplificationCount = 0;

      // Update Navigation
      renderSidebarNav();

      // Breadcrumb & Headings
      const pathObj = state.paths.find((p) => p.id === lesson.path_id);
      const pathTitle = pathObj ? pathObj.title : 'Curriculum';
      $('lesson-breadcrumb').textContent = `${pathTitle} · Lesson ${lesson.order}`;
      $('lesson-title').textContent = lesson.title;
      $('lesson-summary').textContent = lesson.summary;

      // Prerequisites
      const prereqsEl = $('lesson-prereqs');
      prereqsEl.replaceChildren();
      if (!lesson.prerequisites || lesson.prerequisites.length === 0) {
        prereqsEl.innerHTML = '<span class="prereq-badge met">No prerequisites required</span>';
      } else {
        lesson.prerequisites.forEach((prereqId) => {
          const badge = document.createElement('span');
          badge.className = 'prereq-badge ' + (lesson.prerequisites_met ? 'met' : '');
          badge.textContent = `Prerequisite: ${prereqId}`;
          prereqsEl.appendChild(badge);
        });
      }

      // Objectives
      const objList = $('lesson-objectives');
      objList.replaceChildren();
      (lesson.learning_objectives || []).forEach((obj) => {
        const li = document.createElement('li');
        li.textContent = obj;
        objList.appendChild(li);
      });

      // Active Depth Explanation
      $('lesson-level-badge').textContent = difficulty;
      $('lesson-explanation').textContent = lesson.active_explanation;

      // Simplification Reset
      $('simplification-container').hidden = true;
      $('simplification-container').replaceChildren();
      $('btn-simplify-xx').onclick = () => handleSimplificationRequest(lessonId);

      // Worked Examples
      const exContainer = $('lesson-examples');
      exContainer.replaceChildren();
      (lesson.worked_examples || []).forEach((ex) => {
        const card = document.createElement('div');
        card.className = 'example-card';
        card.innerHTML = `
          <h4>${escapeHtml(ex.title)}</h4>
          <p>${escapeHtml(ex.description)}</p>
          <pre><code>${escapeHtml(ex.simulated_output)}</code></pre>
          <div class="explanation"><strong>Explanation:</strong> ${escapeHtml(ex.explanation)}</div>
        `;
        exContainer.appendChild(card);
      });

      // Common Mistakes
      const mistakesList = $('lesson-mistakes');
      mistakesList.replaceChildren();
      (lesson.common_mistakes || []).forEach((m) => {
        const li = document.createElement('li');
        li.textContent = m;
        mistakesList.appendChild(li);
      });

      // Practice Questions
      const practiceContainer = $('lesson-practice');
      practiceContainer.replaceChildren();
      (lesson.practice_questions || []).forEach((pq) => {
        const item = document.createElement('div');
        item.className = 'practice-item';

        const qText = document.createElement('p');
        qText.textContent = pq.question;

        const hintBtn = document.createElement('button');
        hintBtn.type = 'button';
        hintBtn.className = 'btn-subtle practice-toggle-btn';
        hintBtn.textContent = '💡 Show Hint';

        const ansBtn = document.createElement('button');
        ansBtn.type = 'button';
        ansBtn.className = 'btn-subtle practice-toggle-btn';
        ansBtn.textContent = '👁️ Reveal Model Answer';

        const revealBox = document.createElement('div');
        revealBox.className = 'practice-reveal-box';
        revealBox.hidden = true;

        hintBtn.onclick = () => {
          revealBox.hidden = false;
          revealBox.innerHTML = `<strong>Hint:</strong> ${escapeHtml(pq.hint)}`;
        };

        ansBtn.onclick = () => {
          revealBox.hidden = false;
          revealBox.innerHTML = `<strong>Model Answer:</strong> ${escapeHtml(pq.model_answer)}`;
        };

        item.appendChild(qText);
        item.appendChild(hintBtn);
        item.appendChild(ansBtn);
        item.appendChild(revealBox);
        practiceContainer.appendChild(item);
      });

      // Lab Card Hook
      const labCard = $('lesson-lab-card');
      if (lesson.lab_summary) {
        labCard.hidden = false;
        $('lesson-lab-desc').textContent = `${lesson.lab_summary.title} (${lesson.lab_summary.checks_count} verification checks).`;
        $('btn-open-lab').onclick = () => openLab(lesson.lab_summary.id);
      } else {
        labCard.hidden = true;
      }

      // Quiz Questions
      renderQuizForm(lesson);

      // Prev / Next lesson buttons
      setupFooterNavigation(lesson);

      showView('view-lesson');
    } catch (err) {
      setNotice(`Failed to open lesson: ${err.message}`);
    }
  }

  async function handleSimplificationRequest(lessonId) {
    try {
      const res = await api('/api/academy/chat', {
        method: 'POST',
        body: JSON.stringify({
          session_id: state.sessionId,
          lesson_id: lessonId,
          message: 'x.x',
        }),
      });

      const container = $('simplification-container');
      container.hidden = false;
      container.replaceChildren();

      const box = document.createElement('div');
      box.innerHTML = formatMarkdownText(res.response);
      container.appendChild(box);
    } catch (err) {
      setNotice(`Simplification error: ${err.message}`);
    }
  }

  function renderQuizForm(lesson) {
    const container = $('lesson-quiz-questions');
    container.replaceChildren();
    const resultCard = $('quiz-result-card');
    resultCard.hidden = true;
    resultCard.replaceChildren();

    const quiz = lesson.quiz || [];
    if (quiz.length === 0) {
      container.innerHTML = '<p class="lesson-help">No quiz required for this introductory lesson.</p>';
      $('btn-submit-quiz').hidden = true;
      return;
    }

    $('btn-submit-quiz').hidden = false;

    quiz.forEach((q, qIndex) => {
      const qDiv = document.createElement('div');
      qDiv.className = 'quiz-question-item';

      const title = document.createElement('div');
      title.className = 'quiz-q-title';
      title.textContent = `${qIndex + 1}. ${q.question}`;
      qDiv.appendChild(title);

      const optionsGroup = document.createElement('div');
      optionsGroup.className = 'quiz-options-group';

      (q.options || []).forEach((opt, optIndex) => {
        const label = document.createElement('label');
        label.className = 'quiz-option-label';

        const radio = document.createElement('input');
        radio.type = 'radio';
        radio.name = `quiz_q_${q.id}`;
        radio.value = optIndex;
        radio.required = true;

        const textSpan = document.createElement('span');
        textSpan.textContent = opt;

        label.appendChild(radio);
        label.appendChild(textSpan);
        optionsGroup.appendChild(label);
      });

      qDiv.appendChild(optionsGroup);
      container.appendChild(qDiv);
    });

    $('lesson-quiz-form').onsubmit = async (e) => {
      e.preventDefault();
      const formData = new FormData(e.target);
      const answers = {};

      quiz.forEach((q) => {
        const val = formData.get(`quiz_q_${q.id}`);
        if (val !== null) {
          answers[q.id] = parseInt(val, 10);
        }
      });

      try {
        setNotice('Grading quiz...');
        const result = await api(`/api/academy/quiz/submit?session_id=${encodeURIComponent(state.sessionId)}`, {
          method: 'POST',
          body: JSON.stringify({
            lesson_id: lesson.id,
            answers: answers,
          }),
        });
        setNotice('');

        // Render result card
        resultCard.hidden = false;
        resultCard.className = 'quiz-result-card ' + (result.passed ? 'passed' : 'failed');
        resultCard.replaceChildren();

        const head = document.createElement('div');
        head.className = 'quiz-feedback-title';
        head.textContent = result.passed ? '🎉 Quiz Passed!' : '⚠️ Quiz Incomplete';

        const feedback = document.createElement('p');
        feedback.textContent = result.feedback;

        resultCard.appendChild(head);
        resultCard.appendChild(feedback);

        if (result.earned_competencies && result.earned_competencies.length > 0) {
          const compP = document.createElement('p');
          compP.style.marginTop = '8px';
          compP.innerHTML = `<strong>Competencies Demonstrated:</strong> ${result.earned_competencies.map((c) => `<code>${escapeHtml(c)}</code>`).join(', ')}`;
          resultCard.appendChild(compP);
        }

        // Explanations Breakdown
        const detailsContainer = document.createElement('div');
        (result.details || []).forEach((d) => {
          const row = document.createElement('div');
          row.className = 'quiz-breakdown-item';
          row.innerHTML = `
            <div><strong>${d.is_correct ? '✓ Correct' : '✗ Incorrect'}:</strong> ${escapeHtml(d.question)}</div>
            <div style="color:var(--muted); font-size:12px; margin-top:4px;">${escapeHtml(d.explanation)}</div>
          `;
          detailsContainer.appendChild(row);
        });
        resultCard.appendChild(detailsContainer);

        // Refresh global progress in background
        const progressData = await api('/api/academy/progress');
        state.progress = progressData;
        renderHeaderProgress();
        renderSidebarNav();
      } catch (err) {
        setNotice(`Quiz submission error: ${err.message}`);
      }
    };
  }

  function setupFooterNavigation(lesson) {
    const all = [];
    state.paths.forEach((p) => (p.lessons || []).forEach((l) => all.push(l)));
    const currentIndex = all.findIndex((l) => l.id === lesson.id);

    const prevBtn = $('btn-prev-lesson');
    const nextBtn = $('btn-next-lesson');

    if (currentIndex > 0) {
      prevBtn.disabled = false;
      prevBtn.onclick = () => openLesson(all[currentIndex - 1].id);
    } else {
      prevBtn.disabled = true;
    }

    if (currentIndex < all.length - 1) {
      nextBtn.disabled = false;
      nextBtn.onclick = () => openLesson(all[currentIndex + 1].id);
    } else {
      nextBtn.disabled = true;
    }
  }

  // -------------------------------------------------------------------------
  // Simulated Practice Lab View
  // -------------------------------------------------------------------------

  async function openLab(fixtureId) {
    try {
      setNotice('Loading practice lab...');
      const lab = await api(`/api/academy/labs/${encodeURIComponent(fixtureId)}`);
      setNotice('');

      state.activeLabId = fixtureId;

      $('lab-title').textContent = lab.title;
      $('lab-scenario').textContent = lab.scenario;
      $('lab-command').textContent = lab.simulated_command;
      $('lab-terminal-output').textContent = lab.simulated_output;
      $('lab-safety-label').textContent = lab.safety_label || '[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]';

      $('btn-lab-back-to-lesson').onclick = () => {
        if (state.activeLessonId) openLesson(state.activeLessonId);
        else showView('view-dashboard');
      };

      // Render Check Prompts
      const checksContainer = $('lab-checks-container');
      checksContainer.replaceChildren();

      const resultCard = $('lab-result-card');
      resultCard.hidden = true;
      resultCard.replaceChildren();

      (lab.checks || []).forEach((check, index) => {
        const row = document.createElement('div');
        row.className = 'lab-check-row';

        const label = document.createElement('label');
        label.htmlFor = `lab_chk_${check.id}`;
        label.textContent = `${index + 1}. ${check.prompt}`;

        const input = document.createElement('input');
        input.type = 'text';
        input.id = `lab_chk_${check.id}`;
        input.name = check.id;
        input.required = true;
        input.autocomplete = 'off';

        row.appendChild(label);
        row.appendChild(input);
        checksContainer.appendChild(row);
      });

      $('lab-checks-form').onsubmit = async (e) => {
        e.preventDefault();
        const formData = new FormData(e.target);
        const answers = {};

        (lab.checks || []).forEach((chk) => {
          answers[chk.id] = (formData.get(chk.id) || '').trim();
        });

        try {
          setNotice('Evaluating lab observations...');
          const result = await api(`/api/academy/labs/submit?session_id=${encodeURIComponent(state.sessionId)}`, {
            method: 'POST',
            body: JSON.stringify({
              fixture_id: lab.id,
              answers: answers,
            }),
          });
          setNotice('');

          resultCard.hidden = false;
          resultCard.replaceChildren();

          const head = document.createElement('h4');
          head.textContent = result.passed ? '✓ All Observations Verified' : '⚠️ Verification Incomplete';
          head.style.color = result.passed ? 'var(--accent)' : 'var(--warning)';

          const p = document.createElement('p');
          p.textContent = result.feedback;

          resultCard.appendChild(head);
          resultCard.appendChild(p);

          const list = document.createElement('div');
          list.style.marginTop = '10px';
          (result.results || []).forEach((r) => {
            const item = document.createElement('div');
            item.style.fontSize = '12px';
            item.style.marginBottom = '6px';
            item.innerHTML = `<strong>${r.is_correct ? '✓ Verified' : '✗ Mismatch'}:</strong> ${escapeHtml(r.prompt)}<br><span style="color:var(--muted)">Explanation: ${escapeHtml(r.explanation)}</span>`;
            list.appendChild(item);
          });
          resultCard.appendChild(list);
        } catch (err) {
          setNotice(`Lab evaluation error: ${err.message}`);
        }
      };

      showView('view-lab');
    } catch (err) {
      setNotice(`Failed to load lab: ${err.message}`);
    }
  }

  // -------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatMarkdownText(text) {
    return escapeHtml(text)
      .replace(/^### (.*$)/gim, '<h4>$1</h4>')
      .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\n\n/g, '<br><br>');
  }

  // Difficulty Toggle Setup
  document.querySelectorAll('.diff-btn').forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll('.diff-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const newDiff = btn.dataset.diff;
      state.currentDifficulty = newDiff;

      // If viewing a lesson, re-fetch for new depth
      if (state.activeLessonId && !$('view-lesson').hidden) {
        openLesson(state.activeLessonId, newDiff);
      }
    };
  });

  const dashBtn = $('btn-show-dashboard');
  if (dashBtn) {
    dashBtn.onclick = () => {
      renderDashboard();
      showView('view-dashboard');
    };
  }

  // Startup
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', loadInitialData);
  } else {
    loadInitialData();
  }
})();
