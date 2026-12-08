const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

let teacherMetadata = {teacher: "stub", local_qwen: "not_contacted"};
let missingRestartPoint = false;
const elements = {};
function $(id) {
  return elements[id] ??= {
    id, textContent: '', hidden: false, onclick: null, value: '', children: [],
    replaceChildren(...nodes) { this.children = nodes; },
    append(...nodes) { this.children.push(...nodes); },
    setAttribute() {},
  };
}
function el(tag, text, cls) {
  return {
    tag, textContent: text || '', className: cls || '', value: '', children: [],
    append(...nodes) { this.children.push(...nodes); },
    replaceChildren(...nodes) { this.children = nodes; },
    setAttribute() {},
  };
}
function walk(node, found = []) {
  found.push(node);
  for (const child of node.children || []) walk(child, found);
  return found;
}
function textOf(id) {
  return walk($(id)).map(node => node.textContent).join('\n');
}

let executionEnabled = false;
let mislabel = false;
let dropOverview = false;
let badExplanation = false;
let badOptions = false;
const calls = [];
const state = { study_status: 'not_opened', open_count: 0, notes: 1 };
const OVERVIEW_MEANING = 'This is study history for the simulated track. It is not a grade, not mastery, and not permission to run a tool.';
function overviewFromState() {
  const counts = { not_opened: 0, opened: 0, walkthrough_marked: 0 };
  counts[state.study_status] = 1;
  const complete = state.study_status === 'walkthrough_marked';
  return {
    graded: false, mastery: false, mastery_claimed: false, execution_enabled: false, native_execution: false,
    q1: 'BLOCKED', study_history: true, permission: false, study_meaning: OVERVIEW_MEANING,
    lesson_count: 1, status_counts: counts, note_count: state.notes,
    note_counts: [{ tool_id: 'strings', title: 'GNU strings', order: 1, notes: state.notes, study_status: state.study_status, graded: false, mastery: false }],
    recommendation: complete ? 'walkthroughs_marked' : state.study_status,
    track_walkthroughs_marked: complete,
    next_lesson: complete ? null : {
      tool_id: 'strings', title: 'GNU strings', order: 1, study_status: state.study_status, graded: false, mastery: false,
    },
  };
}
const events = [{
  kind: 'note', tool_id: 'strings', title: 'GNU strings', source: 'kali_curriculum',
  section_title: 'Preview the fixed example', note: 'Readable text is a clue.',
  graded: false, mastery: false, execution_enabled: false, created_at: '2026-11-08T00:00:00.000Z',
}];
let sawPrevious = false;
$('explorer').onclick = async () => { sawPrevious = true; };

function progressPayload() {
  const payload = {
    execution_enabled: false, native_execution: false, graded: false, mastery_claimed: false,
    study_meaning: 'Opens and walkthrough marks are a local reading log. They are not a grade, a score, or proof of skill.',
    opened_count: state.study_status === 'not_opened' ? 0 : 1,
    walkthrough_marked_count: state.study_status === 'walkthrough_marked' ? 1 : 0,
    tools: [{
      tool_id: 'strings', title: 'GNU strings', order: 1, notes: state.notes, mastery: false, graded: false,
      study_status: state.study_status, open_count: state.open_count, risk_class: 'static_read',
    }],
  };
  if (!dropOverview) payload.overview = overviewFromState();
  return payload;
}

const CLOSED_LEVEL = {
  status: 'TEACHING_TEXT_ONLY', execution_enabled: false, native_execution: false, simulation: true,
  q1: 'BLOCKED', graded: false, mastery: false,
};
const POINT_IDS = [
  'what_and_why', 'problems_solved', 'when_to_use', 'beginner_through_advanced',
  'install_and_dependencies', 'syntax_and_flags', 'safe_examples', 'internals',
  'output_and_errors', 'mistakes_and_troubleshooting', 'authorized_defensive_use',
  'legal_and_ethical', 'exercises', 'sources',
];
const POINT_TITLES = {
  what_and_why: 'What it is and why it exists',
  problems_solved: 'The problems it solves',
  when_to_use: 'When to use it, and when not to',
  beginner_through_advanced: 'A path from beginner through advanced',
  install_and_dependencies: 'Installation and dependencies',
  syntax_and_flags: 'Syntax and flags',
  safe_examples: 'Safe examples',
  internals: 'How the tool works internally',
  output_and_errors: 'How to interpret output and errors',
  mistakes_and_troubleshooting: 'Common mistakes and troubleshooting',
  authorized_defensive_use: 'Authorized defensive use',
  legal_and_ethical: 'Legal and ethical considerations',
  exercises: 'Exercises, quizzes, and laboratory assignments',
  sources: 'Verified documentation and sources',
};
function studyPoints(spec) {
  if (typeof spec.docs !== 'string' || !spec.docs) throw Error('mock explanation needs a documentation link');
  return POINT_IDS.map(id => {
    let text = spec.preview + ' The tool was not started. Study text for ' + id + '.';
    if (spec.shell === false) text += ' This is a screen description.';
    if (id === 'sources') text += ' Documentation link: ' + spec.docs;
    if (id === 'exercises') text += ' ' + spec.practice + ' There is no score.';
    return {
      id,
      title: POINT_TITLES[id],
      text,
      still_missing: 'This mock leaves the gap visible.',
    };
  });
}
function explanationPayload(spec) {
  return {
    ...CLOSED_LEVEL,
    id: spec.id,
    catalog_id: spec.id,
    label: 'TEACHING TEXT - not executed',
    command_preview: {
      text: spec.preview,
      label: 'SIMULATED EXAMPLE - not executed',
      shell_command: spec.shell,
      tokens: spec.tokens,
    },
    simulated_output: {
      text: spec.lines.map(line => line.line).join('\n'),
      label: 'SIMULATED OUTPUT - not executed',
      lines: spec.lines,
    },
    mistakes: spec.mistakes,
    practice: { prompt: spec.practice, better_answer: spec.answer },
    notices: [
      'This text explains a fixed simulated example. The tool was not started.',
      'Q1 remains BLOCKED. Reading this explanation does not make Q1 available.',
      'A walkthrough mark, a study note, or an approval record is not permission to execute.',
      'Nothing here is graded. There is no score and no claim of mastery.',
    ],
    levels: {
      beginner: {
        ...CLOSED_LEVEL,
        continue_at: 'intermediate',
        reading_order: [
          'Start with the fixed example. Do not replace any word, file name, or address.',
          'Read the plain-language note for each part before you look at the output.',
          'Treat the output as prewritten lesson text. Its label is SIMULATED OUTPUT - not executed.',
          'Separate what a line shows in the fiction from what you are tempted to guess.',
          'Stop. Nothing was started on your computer, so there is nothing to shut down.',
        ],
        purpose: spec.purpose,
        parts: spec.parts,
        do_not_conclude: spec.avoid,
      },
      intermediate: {
        ...CLOSED_LEVEL,
        continue_at: 'advanced',
        how_to_read: spec.how,
        line_readings: spec.readings,
        practice_prompt: spec.practice,
        better_answer: spec.answer,
      },
      advanced: {
        ...CLOSED_LEVEL,
        continue_at: null,
        ...(spec.options ? { options: spec.options } : {}),
        limits: spec.limits,
        defensive_context: spec.context,
        not_permission: spec.notPermission,
      },
    },
    study_points: studyPoints(spec),
  };
}
const TRACK_ORDER = ['strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap'];
const TRACK_TITLES = {
  strings: 'GNU strings', yara: 'YARA', binwalk: 'Binwalk', ghidra: 'Ghidra',
  volatility: 'Volatility 3', wireshark: 'Wireshark / TShark', nmap: 'Nmap',
};
function trackPosition(id) {
  const order = TRACK_ORDER.indexOf(id) + 1;
  return {
    order,
    track_count: TRACK_ORDER.length,
    previous_id: order > 1 ? TRACK_ORDER[order - 2] : null,
    next_id: order < TRACK_ORDER.length ? TRACK_ORDER[order] : null,
  };
}
function neighborSpec(id) {
  const preview = id + ' example';
  const line = id + ' simulated line';
  return {
    id,
    shell: true,
    preview,
    tokens: [{ token: id, meaning: 'tool' }],
    lines: [{ line, explanation: 'prewritten line' }],
    mistakes: ['Treating this simulated line as a live result.'],
    practice: 'What does this fixed example show?',
    answer: 'It shows prewritten lesson text. The tool was not started.',
    purpose: TRACK_TITLES[id] + ' is taught here as a fixed simulated example.',
    parts: [{ token: id, curriculum_meaning: 'tool', plain_language: 'The word names the tool. This page will not run it.' }],
    avoid: ['Do not treat the example as permission.', 'Do not run the tool from this page.'],
    how: 'Read the simulated line as an observation in the fiction.',
    readings: [{
      line,
      curriculum_explanation: 'prewritten line',
      observation: 'the fictional line is visible',
      guess: 'a live tool produced it',
    }],
    limits: 'This card cannot show a live result.',
    context: 'The example stays inside the lesson.',
    notPermission: 'Reading this explanation is not permission to run the tool.',
    docs: 'https://example.test/manual',
  };
}
function neighborCard(id) {
  const spec = neighborSpec(id);
  return {
    id, title: TRACK_TITLES[id], objective: 'Read the fixed example', execution_enabled: false,
    native_execution: false, simulation: true, risk: { class: 'static_read', note: 'placeholder' },
    prerequisites: ['The earlier lesson'], docs: 'https://example.test/manual',
    command_preview: {
      label: 'SIMULATED EXAMPLE - not executed', text: spec.preview, shell_command: true, tokens: spec.tokens,
    },
    simulated_output: { label: 'SIMULATED OUTPUT - not executed', lines: spec.lines },
    workflow: [{ step: 1, title: 'Preview the fixed example', explanation: 'read it', learner_check: 'where' }],
    ...trackPosition(id),
  };
}
const STRINGS_EXPLANATION = explanationPayload({
  id: 'strings',
  shell: true,
  preview: 'strings -a sample.bin',
  tokens: [{ token: 'strings', meaning: 'tool' }, { token: '-a', meaning: 'whole file' }, { token: 'sample.bin', meaning: 'fictional file' }],
  lines: [{ line: 'Hello <script>', explanation: 'inert text' }],
  mistakes: ['Treating a readable string as proof of what a program did.'],
  practice: 'Does seeing a filename in this output prove the program used that file?',
  answer: 'No. The characters are visible in the fiction, and that is not proof a program used the file.',
  purpose: 'GNU strings looks for readable characters inside a fictional file.',
  parts: [
    { token: 'strings', curriculum_meaning: 'tool', plain_language: 'The word names the tool. This page will not run it.' },
    { token: '-a', curriculum_meaning: 'whole file', plain_language: 'The flag talks about the whole fictional file.' },
    { token: 'sample.bin', curriculum_meaning: 'fictional file', plain_language: 'sample.bin is an invented file name.' },
  ],
  avoid: ['Do not conclude the program printed that line.', 'Do not run an unknown sample.'],
  how: 'Read each simulated line as an observation in the fiction, and keep a guess separate.',
  readings: [{
    line: 'Hello <script>',
    curriculum_explanation: 'inert text',
    observation: 'the fictional line is visible',
    guess: 'a program displayed it',
  }],
  options: '-n sets the minimum length, -e selects the encoding and -t prints the offset radix. None of them is in the example.',
  limits: 'A readable-text search misses encoded text and cannot show what a program did.',
  context: 'Reviewers use readable text as a quiet static look. They do not run the sample.',
  notPermission: 'Reading this explanation is not permission to run GNU strings against a real system.',
  docs: 'https://example.test/manual',
});
const GHIDRA_EXPLANATION = explanationPayload({
  id: 'ghidra',
  shell: false,
  preview: 'Open a fictional sample in a new Ghidra project; select Auto Analyze.',
  tokens: [{ token: 'Open a fictional sample', meaning: 'invented file' }],
  lines: [{ line: 'Fictional function: check_length', explanation: 'invented name' }],
  mistakes: ['Trusting decompiler text without checking it.'],
  practice: 'Would an input length of nine pass this fictional check?',
  answer: 'In the fiction, yes. The guessed comparison is greater than eight.',
  purpose: 'Ghidra is described here as a screen. No project is created.',
  parts: [{ token: 'Open a fictional sample', curriculum_meaning: 'invented file', plain_language: 'The lesson describes a choice of an invented file.' }],
  avoid: ['Do not conclude a real function has this name.', 'Do not run a sample to test the guess.'],
  how: 'Read the screen description, then the guessed line. An observation is the written comparison.',
  readings: [{
    line: 'Fictional function: check_length',
    curriculum_explanation: 'invented name',
    observation: 'the fiction names one function',
    guess: 'a running copy of Ghidra produced it',
  }],
  limits: 'A decompiler guess can be wrong, and this card shows no instruction listing.',
  context: 'Investigators compare a guess with a listing. This walkthrough has no listing.',
  notPermission: 'Reading this explanation is not permission to run Ghidra against a real system.',
  docs: 'https://example.test/ghidra',
});

let quizBreak = null;
const quizAttempts = [];
function quizPayload(extra) {
  const row = {
    label: 'SIMULATED', simulation: true, execution_enabled: false, native_execution: false,
    ran: false, executed: false, model: false, q1: 'BLOCKED', graded: false, mastery: false, ...extra,
  };
  if (quizBreak === 'label') row.label = 'LIVE';
  if (quizBreak === 'ran') row.ran = true;
  if (quizBreak === 'executed') row.executed = true;
  if (quizBreak === 'q1') row.q1 = 'OPEN';
  if (quizBreak === 'model') row.model = true;
  if (quizBreak === 'graded') row.graded = true;
  if (quizBreak === 'mastery') row.mastery = true;
  if (quizBreak === 'execution') row.execution_enabled = true;
  if (quizBreak === 'host') row.host_contacted = true;
  if (quizBreak === 'point' && row.study_point) row.study_point = { id: 'nope', title: 'Nope' };
  if (quizBreak === 'question_point' && row.questions) row.questions[0].study_point = { id: 'nope', title: 'Nope' };
  if (quizBreak === 'unsaved' && row.recorded === true) row.recorded = false;
  if (quizBreak === 'wrong_tool') row.tool_id = 'nmap';
  if (quizBreak === 'wrong_level' && row.questions) row.level = row.level === 'beginner' ? 'intermediate' : 'beginner';
  if (quizBreak === 'unknown_level' && row.questions) row.level = 'advanced';
  if (quizBreak === 'bad_attempt' && row.attempts) row.attempts = [{ question_id: 'strings-q1', choice: 'z', outcome: 'correct' }];
  if (quizBreak === 'no_explanation' && row.explanation) row.explanation = '';
  return row;
}
async function api(path, options = {}) {
  const body = options.body ? JSON.parse(options.body) : null;
  const method = options.method || 'GET';
  calls.push({ path, method, body });
  if (path === '/api/kali/curriculum') {
    return {
      execution_enabled: executionEnabled, native_execution: false, simulation: !executionEnabled,
      q1: 'BLOCKED', tools: [{ id: 'strings', title: 'GNU strings', order: 1, risk_class: 'static_read' }],
    };
  }
  if (path === '/api/learning/progress') return progressPayload();
  if (path === '/api/learning/overview') {
    if (dropOverview) throw Error('missing study overview');
    return overviewFromState();
  }
  if (path.startsWith('/api/learning/history')) {
    return {
      execution_enabled: false, native_execution: false, graded: false, mastery_claimed: false,
      study_meaning: progressPayload().study_meaning, events,
    };
  }
  if (path === '/api/kali/curriculum/strings') {
    return {
      id: 'strings', title: 'GNU strings', objective: 'Read text', execution_enabled: false,
      native_execution: false, simulation: true, risk: { class: 'static_read', note: 'placeholder <b>not html</b>' },
      prerequisites: ['A file'], docs: 'https://example.test/manual',
      command_preview: {
        label: mislabel ? 'LIVE' : 'SIMULATED EXAMPLE - not executed',
        text: 'strings -a sample.bin', shell_command: true, tokens: [{ token: 'strings', meaning: 'tool' }],
      },
      simulated_output: {
        label: 'SIMULATED OUTPUT - not executed',
        lines: [{ line: 'Hello <script>', explanation: 'inert text' }],
      },
      workflow: [{ step: 1, title: 'Preview the fixed example', explanation: 'read it', learner_check: 'where' }],
      ...trackPosition('strings'),
    };
  }
  if (path === '/api/kali/curriculum/strings/explanation') {
    if (badExplanation) return { id: 'strings', execution_enabled: true, q1: 'BLOCKED' };
  if (badOptions && path === '/api/kali/curriculum/strings/explanation') {
    return { ...STRINGS_EXPLANATION, levels: { ...STRINGS_EXPLANATION.levels, advanced: { ...STRINGS_EXPLANATION.levels.advanced, options: 5 } } };
  }
    return STRINGS_EXPLANATION;
  }
  if (path === '/api/kali/curriculum/ghidra') {
    return {
      id: 'ghidra', title: 'Ghidra', objective: 'Read a guess', execution_enabled: false,
      native_execution: false, simulation: true, risk: { class: 'interface_walkthrough', note: 'screen only' },
      prerequisites: ['A compiled file'], docs: 'https://example.test/ghidra',
      command_preview: {
        label: 'SIMULATED EXAMPLE - not executed', shell_command: false,
        text: 'Open a fictional sample in a new Ghidra project; select Auto Analyze.',
        tokens: [{ token: 'Open a fictional sample', meaning: 'invented file' }],
      },
      simulated_output: {
        label: 'SIMULATED OUTPUT - not executed',
        lines: [{ line: 'Fictional function: check_length', explanation: 'invented name' }],
      },
      workflow: [{ step: 1, title: 'Preview the fixed example', explanation: 'read it', learner_check: 'where' }],
      ...trackPosition('ghidra'),
    };
  }
  if (path === '/api/kali/curriculum/ghidra/explanation') return GHIDRA_EXPLANATION;
  const toolMatch = /^\/api\/kali\/curriculum\/([a-z]+)$/.exec(path);
  if (toolMatch && TRACK_TITLES[toolMatch[1]]) return neighborCard(toolMatch[1]);
  const explained = /^\/api\/kali\/curriculum\/([a-z]+)\/explanation$/.exec(path);
  if (explained && TRACK_TITLES[explained[1]]) return explanationPayload(neighborSpec(explained[1]));
  if (path === '/api/kali/curriculum/safety') {
    return {
      execution_enabled: false, q1: 'BLOCKED', status: 'DESIGN_ONLY',
      approvals: 'approval text', audit_logs: 'audit text', timeouts: 'timeout text',
      emergency_stop: 'stop text', output_explanation: 'explain text',
    };
  }
  if (path.startsWith('/api/learning/notes') && method === 'GET') {
    return {
      execution_enabled: false, graded: false,
      notes: [{
        id: 3, tool_id: 'strings', source: 'kali_curriculum', section_index: 0,
        section_title: 'Preview the fixed example', note: 'Readable text is a clue.',
        graded: false, execution_enabled: false,
      }],
    };
  }
  if (path === '/api/learning/visits' && method === 'POST') {
    if (body.kind === 'opened') {
      state.open_count += 1;
      if (state.study_status === 'not_opened') state.study_status = 'opened';
    } else if (body.kind === 'reviewed') {
      if (state.open_count === 0) state.open_count = 1;
      state.study_status = 'walkthrough_marked';
    } else {
      throw Error('unexpected visit');
    }
    events.unshift({
      kind: body.kind, tool_id: body.tool_id, title: 'GNU strings', source: body.source,
      graded: false, mastery: false, execution_enabled: false,
    });
    return {
      study_status: state.study_status, open_count: state.open_count, graded: false, mastery: false,
      execution_enabled: false, native_execution: false, history_full: false, activity_logged: true,
    };
  }
  if (path === '/api/learning/workflow/sessions' && method === 'POST') {
    return {
      id: 'session-1', tool_id: body.tool_id, label: 'SIMULATED', simulation: true,
      execution_enabled: false, native_execution: false, ran: false, q1: 'BLOCKED',
      graded: false, mastery: false, permission: false, teacher: 'stub',
      local_qwen: 'not_contacted', host_contacted: false, kali_contacted: false,
      command_ran: false, observed_on_host: false, digest: 'a'.repeat(64),
      study: {
        study_status: 'opened', open_count: state.open_count + 1, graded: false, mastery: false,
        execution_enabled: false, native_execution: false,
      },
    };
  }
  if (path === '/api/learning/workflow/sessions/session-1/teacher' && method === 'POST') {
    const restart = ['x.x','simplify','explain again'].includes(body.message.toLowerCase());
    return {
      label: 'SIMULATED', simulation: true, execution_enabled: false, native_execution: false,
      ran: false, q1: 'BLOCKED', graded: false, mastery: false, permission: false,
      teacher: 'stub', local_qwen: 'not_contacted', host_contacted: false, kali_contacted: false,
      command_ran: false, observed_on_host: false, recap_only: false, three_sentence_recap: false,
      ...teacherMetadata,
      restart, from_beginning: restart, simplified: restart,
      sections: restart ? [
        {id:'start',text:'Starting again from the beginning. SIMULATED OUTPUT - not executed. The tool was not started.'},
        ...POINT_IDS.slice(0,missingRestartPoint?13:14).map(point_id=>({id:'study_point',point_id,text:'Restart point: '+POINT_TITLES[point_id]})),
        {id:'stop',text:'Stop. Nothing ran.'},
      ] : [],
      text: restart
        ? 'Starting again from the beginning. SIMULATED OUTPUT - not executed. The tool was not started.'
        : 'GNU strings looks for readable text. SIMULATED OUTPUT - not executed. The tool was not started.',
    };
  }
  if (path === '/api/learning/workflow/sessions/session-1/teacher/cancel' && method === 'POST') {
    return {
      label: 'SIMULATED', simulation: true, execution_enabled: false, native_execution: false,
      ran: false, q1: 'BLOCKED', graded: false, mastery: false, permission: false,
      teacher: 'stub', local_qwen: 'not_contacted', host_contacted: false, kali_contacted: false,
      command_ran: false, observed_on_host: false, recap_only: false, three_sentence_recap: false,
      teacher_status: 'fallback_cancelled', cancelled: true,
      text: 'Teacher request was cancelled. SIMULATED OUTPUT - not executed. The tool was not started.',
      sections: [],
    };
  }
  if (path === '/api/learning/workflow/sessions/session-1/demonstration' && method === 'POST') {
    return {
      label: 'SIMULATED', simulation: true, execution_enabled: false, native_execution: false,
      ran: false, q1: 'BLOCKED', graded: false, mastery: false, permission: false,
      teacher: 'stub', local_qwen: 'not_contacted', host_contacted: false, kali_contacted: false,
      command_ran: false, observed_on_host: false, output_attached: true,
      output_origin: 'prewritten_lesson_text', shell_command: body.tool_id === 'ghidra' ? false : true,
      disclosure: 'SIMULATED OUTPUT - not executed. These lines were written for the lesson.',
      simulated_output: {
        label: 'SIMULATED OUTPUT - not executed',
        text: 'Hello from the training lab',
        lines: [{ line: 'Hello from the training lab', explanation: 'Invented readable text.' }],
      },
    };
  }
  if (path === '/api/learning/workflow/sessions/session-1/exercise' && method === 'POST') {
    state.notes += 1;
    return {
      label: 'SIMULATED', simulation: true, execution_enabled: false, native_execution: false,
      ran: false, q1: 'BLOCKED', graded: false, mastery: false, permission: false,
      teacher: 'stub', local_qwen: 'not_contacted', host_contacted: false, kali_contacted: false,
      command_ran: false, observed_on_host: false, completed: true,
      note: {
        id: 9, tool_id: 'strings', source: 'kali_curriculum', section_index: 3,
        section_title: 'Answer in your own words', note: body.answer, graded: false, execution_enabled: false,
      },
    };
  }
  if (path === '/api/learning/workflow/sessions/session-1/quiz' && method === 'GET') {
    return quizPayload({
      tool_id: 'strings', level: 'beginner', session_id: 'session-1', status: 'QUIZ_PRACTICE_ONLY', recorded: false,
      questions: [{
        id: 'strings-q1', prompt: 'What does -a do in strings -a sample.bin?',
        choices: { a: 'Reads the whole file', b: 'Runs the file', c: 'Deletes the file' },
        study_point: { id: 'syntax_and_flags', title: 'Syntax and flags' },
      }],
      attempts: quizAttempts,
    });
  }
  if (path === '/api/learning/workflow/sessions/session-1/quiz?level=intermediate' && method === 'GET') {
    return quizPayload({
      tool_id: 'strings', level: 'intermediate', session_id: 'session-1', status: 'QUIZ_PRACTICE_ONLY', recorded: false,
      questions: [{
        id: 'strings-i1', prompt: 'Which statement about the line "Hello from the training lab" is an observation, not a guess?',
        choices: { a: 'Those characters appear as one readable line', b: 'A person typed it', c: 'A program displayed it' },
        study_point: { id: 'output_and_errors', title: 'How to interpret output and errors' },
      }],
      attempts: quizAttempts,
    });
  }
  if (path === '/api/learning/workflow/sessions/session-1/quiz/answer' && method === 'POST') {
    const right = body.choice === 'a';
    return quizPayload({
      tool_id: 'strings', question_id: body.question_id, status: 'QUIZ_PRACTICE_ONLY', recorded: true,
      outcome: right ? 'correct' : 'incorrect', correct: right, correct_choice: 'a',
      explanation: right ? 'Yes: -a inspects the whole file.' : 'No: strings only reads text; it never runs the file.',
      answer: '-a inspects the whole file, not only one section.',
      study_point: { id: 'syntax_and_flags', title: 'Syntax and flags' },
      message: 'Practice feedback only. Your choice was saved as a practice note. Nothing is graded or run.',
      concept: right ? { topic: 'tool:strings', state: 'in_progress', questions_correct: 1, questions_required: 2 }
        : { topic: 'tool:strings', state: 'confused', questions_correct: 0, questions_required: 2 },
    });
  }
  if (path === '/api/learning/notes' && method === 'POST') {
    state.notes += 1;
    events.unshift({
      kind: 'note', tool_id: body.tool_id, title: 'GNU strings', source: body.source,
      section_title: 'Preview the fixed example', note: body.note,
      graded: false, mastery: false, execution_enabled: false,
    });
    return {
      id: 7, execution_enabled: false, graded: false, source: 'kali_curriculum',
      section_title: 'Preview the fixed example', note: body.note, section_index: body.section_index,
    };
  }
  throw Error('unexpected ' + path);
}

const sandbox = { $, el, api, Map };
vm.runInNewContext(fs.readFileSync('static/kali-curriculum.js', 'utf8'), sandbox);

function continueButton(id) {
  return walk($(id)).find(node => node.tag === 'button' && String(node.textContent).startsWith('Continue with'));
}
function noteRow(id) {
  return walk($(id)).find(node => node.className === 'study-note-row');
}
function nodeText(id) {
  return walk(byId(id)).map(node => node.textContent).join('\n');
}
function byId(id) {
  return walk($('kali-curriculum-detail')).find(node => node.id === id);
}
(async () => {
  await $('tools').onclick();
  assert.equal(calls.filter(call => call.method === 'POST').length, 0);
  assert.match(textOf('catalog-study-overview'), /Not opened: 1\. Opened: 0\. Walkthrough marked: 0\. Study notes: 1/);
  assert.equal(noteRow('catalog-study-overview').children.map(node => node.textContent).join(' | '), '1. GNU strings | Study status: Not opened | Notes: 1');
  assert.match(textOf('catalog-study-overview'), /study history/);
  assert.match(textOf('catalog-study-overview'), /not a grade/);
  assert.match(textOf('catalog-study-overview'), /not mastery/);
  assert.match(textOf('catalog-study-overview'), /not permission/);
  assert.match(textOf('catalog-study-overview'), /Next lesson: 1\. GNU strings/);
  assert.equal(continueButton('catalog-study-overview').textContent, 'Continue with GNU strings');
  await $('explorer').onclick();
  assert.equal(sawPrevious, true);
  assert.equal(calls.filter(call => call.method === 'POST').length, 0);
  assert.match($('kali-curriculum-notice').textContent, /No command was run/);
  assert.equal($('kali-curriculum-list').children.length, 1);
  assert.match(textOf('kali-curriculum-list'), /Not opened/);
  assert.match(textOf('kali-curriculum-progress'), /not a grade/i);
  assert.match(textOf('kali-curriculum-progress'), /1 note/);
  assert.match(textOf('kali-curriculum-overview'), /Not opened: 1\. Opened: 0\. Walkthrough marked: 0/);
  assert.match(textOf('kali-curriculum-overview'), /not mastery/);
  assert.match(textOf('kali-curriculum-overview'), /not permission/);
  assert.equal(continueButton('kali-curriculum-overview').id, 'kali-curriculum-continue');
  assert.equal(noteRow('kali-curriculum-overview').children.map(node => node.textContent).join(' | '), '1. GNU strings | Study status: Not opened | Notes: 1');
  assert.match(textOf('kali-curriculum-history'), /Readable text is a clue/);
  await $('kali-curriculum-list').children[0].onclick();
  const opened = calls.find(call => call.method === 'POST' && call.path === '/api/learning/visits');
  assert.equal(opened.body.tool_id, 'strings');
  assert.equal(opened.body.source, 'kali_curriculum');
  assert.equal(opened.body.kind, 'opened');
  assert.match($('kali-curriculum-notice').textContent, /Opened GNU strings/);
  assert.match($('kali-curriculum-notice').textContent, /Nothing was run/);
  const detail = textOf('kali-curriculum-detail');
  assert.match(detail, /SIMULATED OUTPUT - not executed/);
  assert.match(detail, /Hello <script>/);
  assert.match(detail, /placeholder <b>not html<\/b>/);
  assert.match(detail, /Study status: Opened/);
  assert.match(detail, /Lesson 1 of 7\. First lesson in the simulated track/);
  assert.equal(byId('kali-curriculum-previous'), undefined);
  assert.equal(byId('kali-curriculum-next').textContent, 'Next lesson');
  assert.match(detail, /not a grade or a score/);
  assert.match(detail, /not mastery, and not permission/);
  assert.match(detail, /Readable text is a clue/);
  assert.match(textOf('kali-curriculum-list'), /Opened/);
  assert.match(textOf('kali-curriculum-overview'), /Opened: 1/);
  assert.match(textOf('kali-curriculum-overview'), /first whose walkthrough is not marked/);
  const explanationGets = calls.filter(call => call.path === '/api/kali/curriculum/strings/explanation');
  assert.equal(explanationGets.length, 1);
  assert.equal(explanationGets[0].method, 'GET');
  assert.equal(explanationGets[0].body, null);
  assert.match(detail, /Teaching explanations/);
  assert.match(detail, /TEACHING TEXT - not executed/);
  assert.match(detail, /The tool was not started/);
  assert.match(detail, /Q1 remains BLOCKED/);
  assert.match(detail, /not permission to execute/);
  assert.match(detail, /no score/);
  assert.match(detail, /strings -a sample\.bin/);
  assert.match(detail, /Reading order/);
  assert.match(detail, /Start with the fixed example/);
  assert.match(detail, /Practice prompt/);
  assert.match(detail, /Does seeing a filename in this output prove the program used that file\?/);
  assert.match(detail, /Common mistakes/);
  assert.match(detail, /Teaching points/);
  assert.match(detail, /Still missing/);
  const studyItems = walk($('kali-curriculum-detail')).filter(node => node.tag === 'li' && typeof node.id === 'string' && node.id.startsWith('kali-study-point-'));
  assert.equal(studyItems.length, 14);
  assert.match(detail, /Treating a readable string as proof of what a program did/);
  assert.match(detail, /readable characters inside a fictional file/);
  assert.match(detail, /These lines are prewritten lesson text/);
  const levelButton = name => walk($('kali-curriculum-detail')).find(node => node.tag === 'button' && node.id === 'kali-curriculum-level-' + name);
  const levelText = () => walk(walk($('kali-curriculum-detail')).find(node => node.id === 'kali-curriculum-level')).map(node => node.textContent).join('\n');
  assert.match(levelText(), /readable characters inside a fictional file/);
  const callsAfterOpen = calls.length;
  await levelButton('intermediate').onclick();
  assert.equal(calls.length, callsAfterOpen);
  assert.match(levelText(), /Observation: the fictional line is visible/);
  assert.match(levelText(), /A better answer/);
  assert.doesNotMatch(levelText(), /readable characters inside a fictional file/);
  await levelButton('advanced').onclick();
  assert.equal(calls.length, callsAfterOpen);
  assert.match(levelText(), /not permission to run GNU strings/);
  assert.match(levelText(), /readable text as a quiet static look/);
  assert.match(levelText(), /Options beyond the example/);
  assert.match(levelText(), /-n sets the minimum length, -e selects the encoding and -t prints the offset radix/);
  await levelButton('intermediate').onclick();
  assert.doesNotMatch(levelText(), /Options beyond the example/);
  await levelButton('beginner').onclick();
  assert.equal(calls.length, callsAfterOpen);
  assert.match(levelText(), /readable characters inside a fictional file/);
  assert.equal(calls.filter(call => call.path.includes('/authorization')).length, 0);
  await $('tools').onclick();
  const catalogJump = continueButton('catalog-study-overview');
  const opensBeforeCatalog = calls.filter(call => call.path === '/api/learning/visits' && call.body?.kind === 'opened').length;
  await catalogJump.onclick();
  const catalogOpens = calls.filter(call => call.path === '/api/learning/visits' && call.body?.kind === 'opened');
  assert.equal(catalogOpens.length, opensBeforeCatalog + 1);
  assert.equal(catalogOpens.at(-1).body.command, undefined);
  assert.equal(catalogOpens.at(-1).body.kind, 'opened');
  assert.equal(calls.filter(call => call.path === '/api/learning/visits' && call.body?.kind === 'reviewed').length, 0);
  assert.match(textOf('kali-curriculum-detail'), /Teaching explanations/);
  assert.match(textOf('kali-curriculum-detail'), /readable characters inside a fictional file/);
  assert.match(textOf('kali-curriculum-detail'), /The tool was not started/);
  assert.match(textOf('kali-curriculum-detail'), /Q1 remains BLOCKED/);
  const continueExplanations = calls.filter(call => call.path === '/api/kali/curriculum/strings/explanation');
  assert.equal(continueExplanations.length, 2);
  assert.equal(continueExplanations.every(call => call.method === 'GET' && call.body == null), true);
  const mark = walk($('kali-curriculum-detail')).find(node => node.textContent === 'Mark walkthrough reviewed');
  await mark.onclick();
  const reviewed = calls.filter(call => call.path === '/api/learning/visits' && call.body?.kind === 'reviewed');
  assert.equal(reviewed.length, 1);
  assert.match(textOf('kali-curriculum-detail'), /Walkthrough marked for GNU strings/);
  assert.match(textOf('kali-curriculum-detail'), /Nothing executed/);
  assert.match(textOf('kali-curriculum-progress'), /Walkthrough marked/);
  assert.match(textOf('kali-curriculum-detail'), /Study status: Walkthrough marked/);
  assert.match(textOf('kali-curriculum-overview'), /Track walkthroughs are marked\. Revisit any card/);
  assert.equal(continueButton('kali-curriculum-overview'), undefined);
  const reviewedBeforeNote = calls.filter(call => call.path === '/api/learning/visits' && call.body?.kind === 'reviewed').length;
  const note = walk($('kali-curriculum-detail')).find(node => node.tag === 'textarea');
  note.value = '  <script>alert(1)</script> is study text  ';
  const save = walk($('kali-curriculum-detail')).find(node => node.tag === 'button' && node.textContent === 'Save study note');
  await save.onclick();
  const post = calls.find(call => call.method === 'POST' && call.path === '/api/learning/notes');
  assert.equal(post.body.tool_id, 'strings');
  assert.equal(post.body.source, 'kali_curriculum');
  assert.equal(post.body.section_index, 0);
  assert.equal(post.body.kind, undefined);
  assert.match(post.body.note, /<script>alert\(1\)<\/script>/);
  assert.match(textOf('kali-curriculum-detail'), /Saved note 7/);
  assert.match(textOf('kali-curriculum-detail'), /<script>alert\(1\)<\/script> is study text/);
  assert.match(textOf('kali-curriculum-progress'), /Walkthrough marked/);
  assert.match(textOf('kali-curriculum-overview'), /Track walkthroughs are marked/);
  assert.match(textOf('kali-curriculum-overview'), /Study notes: 2/);
  assert.equal(calls.filter(call => call.path === '/api/learning/visits' && call.body?.kind === 'reviewed').length, reviewedBeforeNote);
  const revisit = walk($('kali-curriculum-history')).find(node => node.tag === 'button' && node.textContent === 'Revisit');
  const opensBefore = calls.filter(call => call.path === '/api/learning/visits' && call.body?.kind === 'opened').length;
  await revisit.onclick();
  const opensAfter = calls.filter(call => call.path === '/api/learning/visits' && call.body?.kind === 'opened').length;
  assert.equal(opensAfter, opensBefore + 1);
  assert.match(textOf('kali-curriculum-detail'), /Study status: Walkthrough marked/);
  await $('tools').onclick();
  assert.match(textOf('catalog-study-overview'), /Track walkthroughs are marked\. Revisit any card/);
  assert.equal(noteRow('catalog-study-overview').children.map(node => node.textContent).join(' | '), '1. GNU strings | Study status: Walkthrough marked | Notes: 2');
  assert.equal(continueButton('catalog-study-overview'), undefined);
  const showCards = walk($('catalog-study-overview')).find(node => node.textContent === 'Show simulated cards');
  const postsBeforeShow = calls.filter(call => call.method === 'POST').length;
  await showCards.onclick();
  assert.equal(calls.filter(call => call.method === 'POST').length, postsBeforeShow);
  calls.length = 0;
  mislabel = true;
  await $('kali-curriculum-list').children[0].onclick();
  assert.match($('kali-curriculum-notice').textContent, /unlabeled command preview/);
  assert.equal(calls.some(call => call.method === 'POST'), false);
  mislabel = false;
  executionEnabled = true;
  await $('explorer').onclick();
  assert.match($('kali-curriculum-notice').textContent, /execution must stay disabled/);
  executionEnabled = false;
  dropOverview = true;
  await $('explorer').onclick();
  assert.match($('kali-curriculum-notice').textContent, /missing study overview/);
  await $('tools').onclick();
  assert.match(textOf('catalog-study-overview'), /missing study overview/);
  dropOverview = false;
  calls.length = 0;
  await sandbox.openCurriculum('ghidra');
  assert.equal(calls.some(call => call.method === 'POST' && call.path !== '/api/learning/visits'), false);
  const ghidraOpen = calls.find(call => call.method === 'POST' && call.path === '/api/learning/visits');
  assert.equal(ghidraOpen.body.tool_id, 'ghidra');
  assert.equal(ghidraOpen.body.kind, 'opened');
  assert.equal(ghidraOpen.body.command, undefined);
  assert.match(textOf('kali-curriculum-detail'), /Lesson 4 of 7/);
  assert.equal(byId('kali-curriculum-previous').textContent, 'Previous lesson');
  assert.equal(byId('kali-curriculum-next').textContent, 'Next lesson');
  assert.match(textOf('kali-curriculum-detail'), /screen description, not a shell command/);
  assert.match(textOf('kali-curriculum-detail'), /Open a fictional sample in a new Ghidra project/);
  assert.match(textOf('kali-curriculum-detail'), /The tool was not started/);
  const ghidraCalls = calls.length;
  const ghidraAdvanced = walk($('kali-curriculum-detail')).find(node => node.tag === 'button' && node.id === 'kali-curriculum-level-advanced');
  await ghidraAdvanced.onclick();
  assert.equal(calls.length, ghidraCalls);
  assert.match(textOf('kali-curriculum-detail'), /not permission to run Ghidra/);
  calls.length = 0;
  await sandbox.openCurriculum('strings');
  assert.equal(byId('kali-curriculum-previous'), undefined);
  assert.match(textOf('kali-curriculum-detail'), /Lesson 1 of 7\. First lesson in the simulated track/);
  await byId('kali-curriculum-next').onclick();
  const yaraOpen = calls.filter(call => call.method === 'POST' && call.path === '/api/learning/visits').at(-1);
  assert.deepEqual(Object.keys(yaraOpen.body).sort(), ['kind', 'source', 'tool_id']);
  assert.equal(yaraOpen.body.tool_id, 'yara');
  assert.equal(yaraOpen.body.source, 'kali_curriculum');
  assert.equal(yaraOpen.body.kind, 'opened');
  assert.equal(yaraOpen.body.command, undefined);
  assert.equal(calls.some(call => call.path === '/api/kali/curriculum/yara/explanation' && call.method === 'GET' && call.body == null), true);
  assert.match(textOf('kali-curriculum-detail'), /Lesson 2 of 7/);
  assert.match(textOf('kali-curriculum-detail'), /Teaching explanations/);
  assert.match(textOf('kali-curriculum-detail'), /TEACHING TEXT - not executed/);
  assert.match(textOf('kali-curriculum-detail'), /The tool was not started/);
  assert.match(textOf('kali-curriculum-detail'), /YARA is taught here as a fixed simulated example/);
  const yaraCalls = calls.length;
  await byId('kali-curriculum-level-intermediate').onclick();
  assert.equal(calls.length, yaraCalls);
  assert.match(textOf('kali-curriculum-detail'), /Observation: the fictional line is visible/);
  await byId('kali-curriculum-level-advanced').onclick();
  assert.equal(calls.length, yaraCalls);
  assert.match(textOf('kali-curriculum-detail'), /not permission to run the tool/);
  assert.equal(byId('kali-curriculum-previous').textContent, 'Previous lesson');
  assert.equal(byId('kali-curriculum-next').textContent, 'Next lesson');
  await byId('kali-curriculum-previous').onclick();
  const backToStrings = calls.filter(call => call.method === 'POST' && call.path === '/api/learning/visits').at(-1);
  assert.equal(backToStrings.body.tool_id, 'strings');
  assert.equal(backToStrings.body.kind, 'opened');
  assert.equal(backToStrings.body.command, undefined);
  assert.match(textOf('kali-curriculum-detail'), /Lesson 1 of 7/);
  assert.match(textOf('kali-curriculum-detail'), /readable characters inside a fictional file/);
  assert.equal(byId('kali-curriculum-previous'), undefined);
  calls.length = 0;
  await sandbox.openCurriculum('nmap');
  assert.match(textOf('kali-curriculum-detail'), /Lesson 7 of 7\. Last lesson in the simulated track/);
  assert.equal(byId('kali-curriculum-next'), undefined);
  assert.equal(byId('kali-curriculum-previous').textContent, 'Previous lesson');
  await byId('kali-curriculum-previous').onclick();
  const wiresharkOpen = calls.filter(call => call.method === 'POST').at(-1);
  assert.equal(wiresharkOpen.path, '/api/learning/visits');
  assert.equal(wiresharkOpen.body.tool_id, 'wireshark');
  assert.equal(wiresharkOpen.body.kind, 'opened');
  assert.equal(wiresharkOpen.body.source, 'kali_curriculum');
  assert.equal(wiresharkOpen.body.command, undefined);
  assert.equal(calls.filter(call => call.method === 'POST').every(call => call.path === '/api/learning/visits' && call.body.kind === 'opened' && call.body.command === undefined), true);
  assert.equal(calls.some(call => call.path === '/api/kali/curriculum/wireshark/explanation' && call.method === 'GET' && call.body == null), true);
  assert.match(textOf('kali-curriculum-detail'), /Lesson 6 of 7/);
  assert.match(textOf('kali-curriculum-detail'), /Teaching explanations/);
  assert.match(textOf('kali-curriculum-detail'), /Wireshark \/ TShark is taught here as a fixed simulated example/);
  const volatilityOverview = {
    graded: false, mastery: false, mastery_claimed: false, execution_enabled: false, native_execution: false,
    q1: 'BLOCKED', study_history: true, permission: false, study_meaning: OVERVIEW_MEANING,
    lesson_count: 1, status_counts: { not_opened: 1, opened: 0, walkthrough_marked: 0 }, note_count: 0,
    note_counts: [{ tool_id: 'volatility', title: 'Volatility 3', order: 5, notes: 0, study_status: 'not_opened', graded: false, mastery: false }],
    recommendation: 'not_opened', track_walkthroughs_marked: false,
    next_lesson: { tool_id: 'volatility', title: 'Volatility 3', order: 5, study_status: 'not_opened', graded: false, mastery: false },
  };
  sandbox.renderStudyOverview($('volatility-note-probe'), volatilityOverview, 'curriculum');
  const volatilityRow = noteRow('volatility-note-probe');
  assert.equal(volatilityRow.children.map(node => node.textContent).join(' | '), '5. Volatility 3 | Study status: Not opened | Notes: 0');
  assert.equal(volatilityRow.children[0].textContent.includes('0'), false);
  const fused = {
    ...volatilityOverview,
    note_counts: [{ ...volatilityOverview.note_counts[0] }],
  };
  delete fused.note_counts[0].study_status;
  assert.throws(() => sandbox.renderStudyOverview($('broken-note-probe'), fused, 'curriculum'), /unknown study status/);
  calls.length = 0;
  await sandbox.openCurriculum('strings');
  assert.equal(calls.some(call => String(call.path).includes('/api/learning/workflow')), false);
  assert.equal(byId('kali-workflow-ask').textContent, 'Ask the teacher');
  assert.equal(byId('kali-workflow-restart').textContent, 'x.x — restart this topic');
  assert.equal(byId('kali-workflow-demonstrate').textContent, 'Start simulated demonstration');
  assert.equal(byId('kali-workflow-complete').textContent, 'Complete exercise');
  byId('kali-workflow-question').value = 'Explain GNU strings';
  await byId('kali-workflow-ask').onclick();
  const sessionCall = calls.find(call => call.path === '/api/learning/workflow/sessions' && call.method === 'POST');
  assert.equal(sessionCall.body.tool_id, 'strings');
  assert.equal(sessionCall.body.record_open, false);
  assert.equal(sessionCall.body.command, undefined);
  const teacherCall = calls.find(call => call.path === '/api/learning/workflow/sessions/session-1/teacher');
  assert.equal(teacherCall.body.message, 'Explain GNU strings');
  assert.equal(teacherCall.body.command, undefined);
  assert.match(textOf('kali-curriculum-detail'), /Stub teacher/);
  const safeTeacher = {
    label:'SIMULATED', simulation:true, execution_enabled:false, native_execution:false,
    ran:false, executed:false, q1:'BLOCKED', graded:false, mastery:false,
    permission:false, observed_on_host:false, kali_contacted:false, host_contacted:false, command_ran:false,
  };
  for (const [teacher, local_qwen] of [['local_qwen','responded'],['mock','mocked'],['injected','unknown'],['stub','attempted'],['stub','responded']]) {
    sandbox.acceptWorkflow({...safeTeacher, teacher, local_qwen});
  }
  for (const claim of [{executed:true}, {ran:true}, {kali_contacted:true}, {host_contacted:true}, {label:'LIVE'}, {q1:'APPROVED'}]) {
    assert.throws(() => sandbox.acceptWorkflow({...safeTeacher, teacher:'local_qwen', local_qwen:'responded', ...claim}), /Workflow refused/);
  }
  assert.throws(() => sandbox.acceptWorkflow({...safeTeacher, teacher:'local_qwen', local_qwen:'not_contacted'}), /unsupported teacher metadata/);

  assert.match(textOf('kali-curriculum-detail'), /The tool was not started/);
  for (const [teacher, local_qwen, label] of [['local_qwen','responded','Local Qwen teacher'],['mock','mocked','Mock teacher']]) {
    teacherMetadata = {teacher, local_qwen};
    await byId('kali-workflow-ask').onclick();
    assert.ok(textOf('kali-curriculum-detail').includes(label));
  }
  for (const status of ['fallback_timeout', 'fallback_error', 'fallback_invalid']) {
    teacherMetadata = {teacher:'stub', local_qwen:'attempted', teacher_status:status};
    await byId('kali-workflow-ask').onclick();
    assert.match(textOf('kali-curriculum-detail'), /Stub teacher/);
    assert.match(textOf('kali-curriculum-detail'), /Fallback: the optional model teacher did not answer/);
  }
  teacherMetadata = {teacher:'stub', local_qwen:'responded', teacher_status:'fallback_undifferentiated'};
  await byId('kali-workflow-ask').onclick();
  assert.match(textOf('kali-curriculum-detail'), /Stub teacher/);
  assert.match(textOf('kali-curriculum-detail'), /almost the same as another level, so this is the built-in lesson text for this level/);
  assert.doesNotMatch(textOf('kali-curriculum-detail'), /did not answer/);
  teacherMetadata = {teacher:'stub', local_qwen:'responded', teacher_status:'fallback_shallow'};
  await byId('kali-workflow-ask').onclick();
  assert.match(textOf('kali-curriculum-detail'), /Stub teacher/);
  assert.match(textOf('kali-curriculum-detail'), /left out parts this level needs from the lesson, so this is the built-in lesson text/);
  assert.doesNotMatch(textOf('kali-curriculum-detail'), /did not answer/);
  teacherMetadata = {teacher:'local_qwen', local_qwen:'responded', teacher_status:'fallback_shallow'};
  await byId('kali-workflow-ask').onclick();
  assert.match($('kali-curriculum-notice').textContent, /fallback text must be labeled as the built-in teacher/);
  teacherMetadata = {teacher:'local_qwen', local_qwen:'responded', teacher_status:'fallback_undifferentiated'};
  await byId('kali-workflow-ask').onclick();
  assert.match($('kali-curriculum-notice').textContent, /fallback text must be labeled as the built-in teacher/);
  teacherMetadata = {teacher:'stub', local_qwen:'responded', teacher_status:'answered'};
  await byId('kali-workflow-ask').onclick();
  assert.doesNotMatch(textOf('kali-curriculum-detail'), /Fallback: the optional model teacher did not answer/);
  // Lesson reuse: a note that informs and never blocks. Only an answered model reply with exactly repeats_lesson === true gets it.
  const reuseNote = () => walk(byId('kali-workflow-teacher')).filter(node => node.className === 'lesson-help workflow-reuse-note').map(node => node.textContent);
  const answeredByModel = {teacher:'local_qwen', local_qwen:'responded', teacher_status:'answered'};
  const noticeBeforeReuse = $('kali-curriculum-notice').textContent;
  teacherMetadata = {...answeredByModel, lesson_reuse:{ratio:0.37, fields:{limits:1, defender_view:0.77}, repeating_fields:['limits','defender_view'], repeats_lesson:true, basis:'x'}};
  await byId('kali-workflow-ask').onclick();
  assert.deepEqual(reuseNote(), ['Parts of this answer repeat the built-in lesson (Limits, Defender view). It is still shown as the model wrote it.']);
  assert.match(textOf('kali-curriculum-detail'), /Local Qwen teacher/);
  assert.equal($('kali-curriculum-notice').textContent, noticeBeforeReuse);
  teacherMetadata = {...answeredByModel, lesson_reuse:{ratio:0.6, fields:{}, repeating_fields:[], repeats_lesson:true, basis:'x'}};
  await byId('kali-workflow-ask').onclick();
  assert.deepEqual(reuseNote(), ['Parts of this answer repeat the built-in lesson. It is still shown as the model wrote it.']);
  teacherMetadata = {...answeredByModel, lesson_reuse:{ratio:0.6, fields:{}, repeating_fields:['<b>x</b>','constructor','limits'], repeats_lesson:true, basis:'x'}};
  await byId('kali-workflow-ask').onclick();
  assert.deepEqual(reuseNote(), ['Parts of this answer repeat the built-in lesson (Limits). It is still shown as the model wrote it.']);
  for (const lesson_reuse of [undefined, null, 'yes', {repeats_lesson:false, repeating_fields:[]}, {repeats_lesson:'true'}, {repeats_lesson:1}, {}]) {
    teacherMetadata = {...answeredByModel, lesson_reuse};
    await byId('kali-workflow-ask').onclick();
    assert.deepEqual(reuseNote(), []);
    assert.match(textOf('kali-curriculum-detail'), /Local Qwen teacher/);
  }
  teacherMetadata = {teacher:'stub', local_qwen:'responded', teacher_status:'fallback_shallow', lesson_reuse:{repeats_lesson:true, repeating_fields:['limits']}};
  await byId('kali-workflow-ask').onclick();
  assert.deepEqual(reuseNote(), []);
  teacherMetadata = {teacher:'local_qwen', local_qwen:'responded', teacher_status:'fallback_error'};
  await byId('kali-workflow-ask').onclick();
  assert.match($('kali-curriculum-notice').textContent, /fallback text must be labeled as the built-in teacher/);
  teacherMetadata = {teacher:'stub', local_qwen:'attempted', teacher_status:'fallback_secret_detail'};
  await byId('kali-workflow-ask').onclick();
  assert.match($('kali-curriculum-notice').textContent, /unsupported teacher status/);
  teacherMetadata = {teacher:'stub', local_qwen:'not_contacted'};
  // Cancel button test: initially hidden, clicking cancel posts to /cancel and renders fallback
  assert.equal(byId('kali-workflow-cancel').hidden, true);
  await byId('kali-workflow-cancel').onclick();
  const cancelCall = calls.find(call => call.path === '/api/learning/workflow/sessions/session-1/teacher/cancel');
  assert.notEqual(cancelCall, undefined);
  assert.equal(cancelCall.method, 'POST');
  assert.match(textOf('kali-curriculum-detail'), /Fallback: the teacher request was cancelled/);
  assert.match(textOf('kali-curriculum-detail'), /The tool was not started/);
  const postsBeforeRestart = calls.filter(call => call.path === '/api/learning/workflow/sessions').length;
  await byId('kali-workflow-restart').onclick();
  assert.equal(calls.filter(call => call.path === '/api/learning/workflow/sessions').length, postsBeforeRestart);
  const restartCall = calls.filter(call => call.path === '/api/learning/workflow/sessions/session-1/teacher').at(-1);
  assert.equal(restartCall.body.message, 'x.x');
  assert.match(textOf('kali-curriculum-detail'), /Restarted from the beginning/);
  for(const alias of ['x.x','simplify','explain again']){
    byId('kali-workflow-question').value=alias;
    await byId('kali-workflow-ask').onclick();
    const points=walk(byId('kali-workflow-teacher')).filter(node=>node.className==='workflow-study-point');
    assert.deepEqual(points.map(node=>node.textContent),POINT_IDS.map(id=>'Restart point: '+POINT_TITLES[id]));
  }
  missingRestartPoint=true;
  await byId('kali-workflow-restart').onclick();
  assert.match($('kali-curriculum-notice').textContent,/all fourteen study points/);
  missingRestartPoint=false;

  await byId('kali-workflow-demonstrate').onclick();
  const demoCall = calls.find(call => call.path === '/api/learning/workflow/sessions/session-1/demonstration');
  assert.equal(demoCall.body.action, 'approve');
  assert.equal(demoCall.body.digest, 'a'.repeat(64));
  assert.equal(demoCall.body.command, undefined);
  assert.equal(demoCall.body.template_id, undefined);
  assert.match(textOf('kali-curriculum-detail'), /SIMULATED OUTPUT - not executed/);
  assert.match(textOf('kali-curriculum-detail'), /Hello from the training lab — Invented readable text/);
  byId('kali-workflow-exercise').value = 'No. The filename is only simulated text.';
  await byId('kali-workflow-complete').onclick();
  const exerciseCall = calls.find(call => call.path === '/api/learning/workflow/sessions/session-1/exercise');
  assert.equal(exerciseCall.body.answer, 'No. The filename is only simulated text.');
  assert.equal(exerciseCall.body.command, undefined);
  assert.match(textOf('kali-curriculum-detail'), /Saved exercise response 9/);
  assert.match(textOf('kali-curriculum-detail'), /Study history only/);
  assert.match(textOf('kali-curriculum-detail'), /Nothing was run/);
  // Practice questions: lazy, labeled SIMULATED, saved as practice notes, linked to a study point.
  const quizCallsBefore = calls.filter(call => String(call.path).includes('/quiz')).length;
  assert.equal(quizCallsBefore, 0);
  assert.equal(byId('kali-workflow-quiz-load').textContent, 'Show practice questions');
  await byId('kali-workflow-quiz-load').onclick();
  assert.match(textOf('kali-curriculum-detail'), /SIMULATED practice questions \(beginner\)/);
  assert.match(textOf('kali-curriculum-detail'), /What does -a do in strings -a sample\.bin\?/);
  assert.equal(byId('kali-quiz-strings-q1-a').textContent, 'a. Reads the whole file');
  const quizGet = calls.find(call => call.path === '/api/learning/workflow/sessions/session-1/quiz');
  assert.equal(quizGet.method, 'GET');
  assert.equal(quizGet.body, null);
  assert.equal($('kali-curriculum-notice').textContent.includes('refused'), false);
  await byId('kali-quiz-strings-q1-b').onclick();
  const quizPost = calls.find(call => call.path.endsWith('/quiz/answer'));
  assert.deepEqual(quizPost.body, { question_id: 'strings-q1', choice: 'b' });
  assert.match(nodeText('kali-quiz-feedback-strings-q1'), /Not quite\. No: strings only reads text/);
  assert.match(nodeText('kali-quiz-feedback-strings-q1'), /SIMULATED lesson practice\. Nothing ran and nothing is graded/);
  assert.match(nodeText('kali-quiz-feedback-strings-q1'), /Why the right answer is right: -a inspects the whole file/);
  const link = walk(byId('kali-quiz-feedback-strings-q1')).find(node => node.tag === 'a');
  assert.equal(link.textContent, 'Study point: Syntax and flags');
  assert.equal(link.href, '#kali-study-point-syntax_and_flags');
  assert.match(nodeText('kali-quiz-feedback-strings-q1'), /Nothing is graded or run/);
  assert.match(nodeText('kali-quiz-feedback-strings-q1'), /Study signal: needs review\..*0 of 2 practice questions answered correctly\). Not a grade/);
  await byId('kali-quiz-strings-q1-a').onclick();
  assert.match(nodeText('kali-quiz-feedback-strings-q1'), /Correct\. Yes: -a inspects/);
  // one right answer of two is "in progress", never "understood", and the wording never claims a grade
  assert.match(nodeText('kali-quiz-feedback-strings-q1'), /Study signal: in progress \(1 of 2 practice questions answered correctly\)\. It becomes understood only after the whole practice set/);
  assert.equal(/understood\./i.test(nodeText('kali-quiz-feedback-strings-q1').replace(/becomes understood only/, '')), false);
  assert.equal(/\bverified\b|certified mastery|you have mastered/i.test(nodeText('kali-quiz-feedback-strings-q1')), false);
  // earlier saved answers come back when the questions are shown again (a fresh visit or app)
  quizAttempts.push({ id: 1, question_id: 'strings-q1', choice: 'b', outcome: 'incorrect', created_at: 'x' },
    { id: 2, question_id: 'strings-q1', choice: 'a', outcome: 'correct', created_at: 'y' });
  await byId('kali-workflow-quiz-load').onclick();
  assert.match(nodeText('kali-workflow-quiz'), /Earlier in this lesson: 2 saved answers; the last was a \(correct\)/);
  quizAttempts.length = 0;
  // the quiz posts only the question id and the choice
  assert.equal(calls.filter(call => call.path.includes('/quiz')).every(call => call.body === null || Object.keys(call.body).sort().join() === 'choice,question_id'), true);
  // intermediate set: its own button and URL, labeled with its level, same refusals
  const quizBase = '/api/learning/workflow/sessions/session-1/quiz';
  assert.equal(byId('kali-workflow-quiz-load-intermediate').textContent, 'Show intermediate practice questions');
  assert.equal(calls.filter(call => call.path === quizBase + '?level=intermediate').length, 0);
  await byId('kali-workflow-quiz-load-intermediate').onclick();
  assert.match(nodeText('kali-workflow-quiz'), /SIMULATED practice questions \(intermediate\)/);
  assert.match(nodeText('kali-workflow-quiz'), /is an observation, not a guess/);
  assert.equal(nodeText('kali-workflow-quiz').includes('What does -a do'), false);
  const intermediateGet = calls.find(call => call.path === quizBase + '?level=intermediate');
  assert.equal(intermediateGet.method, 'GET');
  assert.equal(intermediateGet.body, null);
  assert.equal(byId('kali-quiz-strings-i1-a').textContent, 'a. Those characters appear as one readable line');
  await byId('kali-quiz-strings-i1-b').onclick();
  assert.deepEqual(calls.filter(call => call.path.endsWith('/quiz/answer')).at(-1).body, { question_id: 'strings-i1', choice: 'b' });
  assert.match(nodeText('kali-quiz-feedback-strings-i1'), /Not quite\. No: strings only reads text/);
  assert.match(nodeText('kali-quiz-feedback-strings-i1'), /SIMULATED lesson practice\. Nothing ran and nothing is graded/);
  for (const [name, button] of [['wrong_level', 'kali-workflow-quiz-load-intermediate'], ['unknown_level', 'kali-workflow-quiz-load-intermediate'],
                                ['wrong_level', 'kali-workflow-quiz-load'], ['label', 'kali-workflow-quiz-load-intermediate'], ['wrong_tool', 'kali-workflow-quiz-load-intermediate']]) {
    quizBreak = name;
    $('kali-curriculum-notice').textContent = '';
    await byId(button).onclick();
    assert.match($('kali-curriculum-notice').textContent, /Quiz refused/, name + ' ' + button);
    assert.equal(nodeText('kali-workflow-quiz').includes('observation, not a guess'), false, name + ' ' + button);
  }
  quizBreak = null;
  assert.equal(calls.filter(call => call.path.includes('/quiz')).every(call => call.body === null || Object.keys(call.body).sort().join() === 'choice,question_id'), true);
  assert.equal(calls.some(call => /level=(advanced|expert)/.test(call.path)), false);
  // refusal: the UI shows nothing from a payload that is not SIMULATED, ran, or has q1 other than BLOCKED
  const quizBreaks = ['label', 'ran', 'executed', 'q1', 'model', 'graded', 'mastery', 'execution', 'host', 'question_point', 'wrong_tool', 'bad_attempt'];
  for (const name of quizBreaks) {
    quizBreak = name;
    $('kali-curriculum-notice').textContent = '';
    await byId('kali-workflow-quiz-load').onclick();
    assert.match($('kali-curriculum-notice').textContent, /Quiz refused/, 'load ' + name);
    assert.equal(nodeText('kali-workflow-quiz').includes('What does -a do'), false, 'load ' + name);
  }
  quizBreak = null;
  await byId('kali-workflow-quiz-load').onclick();
  for (const name of ['label', 'ran', 'executed', 'q1', 'model', 'graded', 'mastery', 'execution', 'host', 'point', 'unsaved', 'wrong_tool', 'no_explanation']) {
    quizBreak = name;
    $('kali-curriculum-notice').textContent = '';
    await byId('kali-quiz-strings-q1-b').onclick();
    assert.match($('kali-curriculum-notice').textContent, /Quiz refused/, 'answer ' + name);
    assert.equal(nodeText('kali-quiz-feedback-strings-q1').includes('No: strings only reads'), false, 'answer ' + name);
  }
  quizBreak = null;
  assert.throws(() => sandbox.acceptQuiz(null), /Quiz refused/);
  assert.throws(() => sandbox.acceptQuiz({ label: 'SIMULATED' }), /Quiz refused/);
  assert.throws(() => sandbox.acceptQuiz({ ...quizPayload({ status: 'QUIZ_PRACTICE_ONLY' }), status: 'OTHER' }), /Quiz refused/);
  calls.length = 0;
  badExplanation = true;
  await $('kali-curriculum-list').children[0].onclick();
  assert.match($('kali-curriculum-notice').textContent, /teaching text is not permission/);
  assert.equal(calls.some(call => call.method === 'POST'), false);
  assert.equal(calls.some(call => call.path === '/api/kali/curriculum/strings/explanation'), true);
  badExplanation = false;
  calls.length = 0;
  badOptions = true;
  await $('kali-curriculum-list').children[0].onclick();
  assert.match($('kali-curriculum-notice').textContent, /advanced options note is not text/);
  assert.equal(calls.some(call => call.method === 'POST'), false);
  badOptions = false;
  console.log('PASS: simulated curriculum list, study overview, lesson navigation, teaching levels, reading log, study note, teaching points, simulated workflow, mislabel refusal');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});