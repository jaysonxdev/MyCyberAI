"""Practice questions for the seven simulated Kali lessons.

Each tool has two beginner and two intermediate questions. Each question is multiple choice and is about the one fixed example that the
lesson already shows (``kali_curriculum.TRACK``). A question links to a study
point of the fourteen-point lesson structure and explains why each wrong
choice is wrong.

This module is plain data plus a lookup. It does not start a process, open a
socket or file, call a model, accept a command, a target or a file name, store
anything, or keep a score. A result is practice feedback only: it is never a
grade, it does not record mastery, and it is not permission to run a tool.
Q1 remains BLOCKED.
"""

from .curriculum_explanations import STUDY_POINT_ORDER
from .kali_curriculum import TRACK

STATUS = 'QUIZ_PRACTICE_ONLY'
CHOICE_KEYS = ('a', 'b', 'c')
QUIZ_LEVELS = ('beginner', 'intermediate')  # advanced has no practice questions yet
PER_LEVEL = 2
OUTCOMES = ('correct', 'incorrect', 'unknown')

_POINT_TITLES = dict(STUDY_POINT_ORDER)
_TOOL_ORDER = tuple(tool['id'] for tool in TRACK)


def _q(qid, point, prompt, choices, correct, why_wrong, why_right, level='beginner'):
    return {
        'id': qid, 'level': level, 'study_point': point, 'prompt': prompt, 'choices': choices,
        'correct': correct, 'why_wrong': why_wrong, 'why_right': why_right,
    }


def _qi(*args):
    """An intermediate question: it asks the learner to separate what a simulated line shows from a guess."""
    return _q(*args, level='intermediate')


# Wording follows the fixed example of each tool. "Fictional" means the lesson
# never opens the file or sends the packet.
_BEGINNER = {
    'strings': (
        _q('strings-flag-a', 'syntax_and_flags',
           'In the fixed example "strings -a sample.bin", what does -a ask the tool to do?',
           {'a': 'Inspect the whole file, not only one section.',
            'b': 'Run the file and show what it prints.',
            'c': 'Download the file from the internet first.'},
           'a',
           {'b': 'strings only reads bytes and looks for readable text. It never runs a program.',
            'c': 'Nothing is downloaded. The lesson names a fictional file and opens none.'},
           '-a asks for the whole file to be inspected rather than one section.'),
        _q('strings-filename-clue', 'output_and_errors',
           'The simulated output contains the text "config.txt". What does that show?',
           {'a': 'The program definitely opened config.txt.',
            'b': 'A filename appears as text in the file. That is a clue, not proof of what the program did.',
            'c': 'config.txt exists on your computer.'},
           'b',
           {'a': 'Readable text is not proof of behaviour. A program can mention a name without using it.',
            'c': 'The output is invented lesson text. It says nothing about your computer.'},
           'Text found inside a file is a clue. It does not prove the program used that file.'),
    ),
    'yara': (
        _q('yara-match-meaning', 'output_and_errors',
           'The simulated output line is "training_marker sample.bin". What does it mean?',
           {'a': 'sample.bin is confirmed malware.',
            'b': 'sample.bin was run and behaved badly.',
            'c': 'The written pattern named training_marker was found in the fictional sample.bin.'},
           'c',
           {'a': 'A match means a pattern was found. It is not a verdict.',
            'b': 'YARA compares bytes with a rule. It does not run the file.'},
           'A match means the written rule pattern was found in the file.'),
        _q('yara-one-match', 'mistakes_and_troubleshooting',
           'Why is calling a file malware because one rule matched a mistake?',
           {'a': 'A single match is a clue that needs more evidence before any verdict.',
            'b': 'A match means the file must be deleted at once.',
            'c': 'YARA matches are never reliable and should be ignored.'},
           'a',
           {'b': 'A match alone does not justify an action on the file. It is a clue to check.',
            'c': 'Matches are useful clues. They are just not verdicts by themselves.'},
           'A rule match shows a pattern was found. A verdict needs more evidence.'),
    ),
    'binwalk': (
        _q('binwalk-offset', 'output_and_errors',
           'In the simulated line "1024     Possible PNG image", what does 1024 mean?',
           {'a': 'The image is 1024 pixels wide.',
            'b': 'The byte offset: the position in the file where the pattern starts.',
            'c': 'The tool found 1024 files.'},
           'b',
           {'a': 'The number is a position in the file. It says nothing about image size.',
            'c': 'It is one position. It is not a count of files.'},
           'The first column is the byte offset, the position in the file.'),
        _q('binwalk-possible', 'mistakes_and_troubleshooting',
           'Why does the lesson stress the word "Possible" in "Possible PNG image"?',
           {'a': 'The tool has checked and extracted a valid image.',
            'b': 'The tool ran out of time before finishing.',
            'c': 'A signature hit is a clue. The bytes might not form a valid image.'},
           'c',
           {'a': 'The example extracts nothing. A signature hit is not a check of the whole file.',
            'b': 'The word is about confidence in the pattern. It is not about time.'},
           'A pattern at an offset is a clue. It is not proof of a valid embedded file.'),
    ),
    'ghidra': (
        _q('ghidra-length-check', 'output_and_errors',
           'The fictional guessed logic is "return input_length > 8;". Would an input length of nine pass this check?',
           {'a': 'Yes, because nine is greater than eight.',
            'b': 'No, only a length of exactly eight passes.',
            'c': 'No one can say unless the sample is run.'},
           'a',
           {'b': 'The test is "greater than eight", so nine passes and eight does not.',
            'c': 'The question is about the guessed rule shown in the lesson. Reading it needs no run, and nothing is run.'},
           'Nine is greater than eight, so the guessed check would pass it.'),
        _q('ghidra-hypothesis', 'internals',
           'Why should decompiler output be treated as a hypothesis?',
           {'a': 'It is the original source code of the program.',
            'b': 'It is a reconstruction from machine instructions, so it can be wrong or incomplete.',
            'c': 'It is proven by running the sample on your computer.'},
           'b',
           {'a': 'The original source is not stored in a compiled program. The tool rebuilds a guess.',
            'c': 'Running an unknown sample is the mistake the lesson warns about.'},
           'A decompiler guesses from machine instructions. The guess needs checking.'),
    ),
    'volatility': (
        _q('volatility-flag-f', 'syntax_and_flags',
           'In "vol -f lab-memory.raw windows.info", what does -f select?',
           {'a': 'The live memory of this computer.',
            'b': 'A network interface to listen on.',
            'c': 'A saved memory file to read.'},
           'c',
           {'a': 'The example reads a saved snapshot. This computer\'s memory is not read.',
            'b': 'Volatility reads a memory file. It does not listen on a network.'},
           '-f selects the saved memory file. Here it is the fictional lab-memory.raw.'),
        _q('volatility-saved-snapshot', 'safe_examples',
           'Is the example reading a saved snapshot or changing a live computer?',
           {'a': 'It changes the live computer it runs on.',
            'b': 'It reads a saved snapshot, and in this lesson nothing is read or changed.',
            'c': 'It does both at the same time.'},
           'b',
           {'a': 'The command names a saved file. It does not change a running system.',
            'c': 'It does one thing: reads a saved copy. And the lesson itself runs nothing.'},
           'A snapshot is a copy taken earlier. Reading it does not change the live computer.'),
    ),
    'wireshark': (
        _q('wireshark-flag-r', 'syntax_and_flags',
           'In "tshark -r lab.pcap -c 2", what does -r do?',
           {'a': 'Starts capturing live traffic.',
            'b': 'Reads a saved capture file.',
            'c': 'Sends the packets again to the network.'},
           'b',
           {'a': 'Live capture needs an interface. This example selects none and collects nothing.',
            'c': 'tshark reads and shows packets here. It does not send them.'},
           '-r reads a saved capture file. -c 2 limits the display to two packets.'),
        _q('wireshark-reply-sender', 'output_and_errors',
           'In the fictional capture, which computer sends the reply (packet 2)?',
           {'a': '192.0.2.10, the computer that sent the connection request.',
            'b': '192.0.2.20, which answers the connection request.',
            'c': 'Neither. The reply comes from outside the capture.'},
           'b',
           {'a': '192.0.2.10 sent packet 1. Packet 2 goes from 192.0.2.20 to 192.0.2.10.',
            'c': 'Both packets are in the capture, and packet 2 names its sender.'},
           'Packet 2 is shown as 192.0.2.20 -> 192.0.2.10, so 192.0.2.20 sends the reply.'),
    ),
    'nmap': (
        _q('nmap-open-port', 'output_and_errors',
           'In the simulated result, which port offers remote login?',
           {'a': '22/tcp, shown as ssh.',
            'b': '80/tcp.',
            'c': '443/tcp.'},
           'a',
           {'b': 'No port 80 line is in this output.',
            'c': 'No port 443 line is in this output.'},
           'The only line in the result is 22/tcp open ssh. SSH is a remote-login service.'),
        _q('nmap-not-permission', 'legal_and_ethical',
           'Why is the example not permission to scan 192.0.2.10 or any real host?',
           {'a': 'Any address that appears in a lesson may be scanned.',
            'b': 'It is a documentation address, and testing a real host needs its own written authorization.',
            'c': 'Adding -sV makes a scan allowed.'},
           'b',
           {'a': 'Appearing in a lesson grants nothing. The lesson sends no packet.',
            'c': 'A flag changes what the tool asks for. It never grants authorization.'},
           'The address only stands in for an authorized lab computer. Real testing needs its own authorization.'),
    ),
}


# Intermediate questions use the intermediate lesson text of each tool: how to read the simulated lines, what a line shows
# (an observation) against what it does not (a guess), and the better answer to the practice prompt.
_INTERMEDIATE = {
    'strings': (
        _qi('strings-observation-vs-guess', 'output_and_errors',
            'At the intermediate level, which statement about the line "Hello from the training lab" is an observation, not a guess?',
            {'a': 'A person typed that greeting into the file.',
             'b': 'In the fiction, those characters appear as one readable line.',
             'c': 'A program displayed that greeting on a screen.'},
            'b',
            {'a': 'Who typed the text is a story added to the line. The line does not say it.',
             'c': 'What a program displayed is a guess. The line is only readable text.'},
            'An observation is what the invented line itself shows: the characters appear as one readable line.'),
        _qi('strings-better-answer', 'exercises',
            'Which is the better answer to "Does seeing a filename in this output prove the program used that file?"',
            {'a': 'Yes. The name config.txt is in the output, so the program opened that file.',
             'b': 'Only if you run sample.bin and watch what it does.',
             'c': 'No. The characters config.txt are visible in the fictional file, but that does not prove a program opened or depended on a file by that name.'},
            'c',
            {'a': 'Readable text is not a record of what a program did. A name can appear in text without the file being used.',
             'b': 'Running an unknown sample because its text looked familiar is a mistake the lesson names. Nothing is run here.'},
            'The better answer says what is visible, that the characters occur in the fictional file, and claims no more.'),
    ),
    'yara': (
        _qi('yara-observation-vs-guess', 'output_and_errors',
            'Which reading of the simulated line "training_marker sample.bin" stays within what the line shows?',
            {'a': 'The rule name and the file name appear together, which this lesson defines as a match.',
             'b': 'sample.bin belongs to a known malware family.',
             'c': 'sample.bin would damage a computer if it were run.'},
            'a',
            {'b': 'Naming a family is a guess. The line shows a rule name and a file name, nothing about a family.',
             'c': 'What a file would do if it were run is a guess, and the file was not executed.'},
            'The line is read as a pair: the fictional rule matched the fictional file. Anything about harm, intent or behaviour goes beyond it.'),
        _qi('yara-edit-the-rule', 'mistakes_and_troubleshooting',
            'The lesson lists "editing the rule during this lesson and expecting the app to run it" as a mistake. Why?',
            {'a': 'A rule file can only be edited after the sample has been run.',
             'b': 'An edited rule is always more accurate.',
             'c': 'lab-rules.yar is a fictional rule file. The lesson runs no rule, so an edit has nothing to act on.'},
            'c',
            {'a': 'Nothing here is run, before or after an edit.',
             'b': 'An edit changes what a rule looks for. It does not make the rule more accurate, and the lesson would not run it anyway.'},
            'The rule file is a fictional name on the page. The app runs nothing, so editing it would not produce a match.'),
    ),
    'binwalk': (
        _qi('binwalk-header-line', 'output_and_errors',
            'What does the first simulated line "DECIMAL  DESCRIPTION" show?',
            {'a': 'That an image is embedded in the firmware.',
             'b': 'Only the names of two columns: a decimal offset and a description.',
             'c': 'That binwalk extracted something from the file.'},
            'b',
            {'a': 'A header names columns. It is not evidence of an embedded file.',
             'c': 'The example extracts nothing. The header is only column labels.'},
            'The first line only labels the two columns. The hit is on the second line.'),
        _qi('binwalk-better-answer', 'exercises',
            'Which is the better answer to "Does this pretend pattern match prove there is a valid image?"',
            {'a': 'No. Possible means the bytes resembled a pattern. A resemblance is not a valid image, and nothing was extracted.',
             'b': 'Yes. A hit at offset 1024 means a valid PNG is stored there.',
             'c': 'Yes, once the firmware has been extracted and run to check.'},
            'a',
            {'b': 'The word Possible stays with the hit. A pattern at an offset is a clue, not proof of a valid image.',
             'c': 'Extracting or running firmware from a pattern match is a mistake the lesson names. Nothing is extracted here.'},
            'The better answer keeps the word Possible and says nothing was extracted or opened.'),
    ),
    'ghidra': (
        _qi('ghidra-observation-vs-guess', 'output_and_errors',
            'Which statement about "Guessed logic: return input_length > 8;" is an observation, not a guess?',
            {'a': 'The original program used exactly this comparison.',
             'b': 'A running copy of Ghidra produced this line.',
             'c': 'The written guess is a comparison that is true when a length is greater than eight.'},
            'c',
            {'a': 'The line is labeled a guess. It does not say what the original program used.',
             'b': 'Ghidra was not started. The line is invented lesson text.'},
            'The observation is the comparison written on that line. Anything about a real binary or the rest of a program is a guess.'),
        _qi('ghidra-function-name', 'safe_examples',
            'What does the name check_length in "Fictional function: check_length" tell you?',
            {'a': 'It is the invented name the example gives one function, not a name the original program necessarily used.',
             'b': 'It is the real name stored in the original program.',
             'c': 'It proves the program checks the length of every input.'},
            'a',
            {'b': 'The curriculum calls the name invented. A real program may use another name.',
             'c': 'One invented function name says nothing about every input.'},
            'The example gives one invented function the name check_length. It is not evidence about a real program.'),
    ),
    'volatility': (
        _qi('volatility-value-row', 'output_and_errors',
            'What does the row "Detected system       Windows (fictional lab snapshot)" describe?',
            {'a': 'The computer you are using right now.',
             'b': 'A saved snapshot that the example labels a fictional lab snapshot.',
             'c': 'A full inventory of everything in the snapshot.'},
            'b',
            {'a': 'The pretend output describes a saved snapshot, not the computer you are using.',
             'c': 'It is one value. Treating it as a full inventory goes past the row.'},
            'The observation is the labeled value: the detected system is Windows, and the source is a fictional lab snapshot.'),
        _qi('volatility-one-field', 'mistakes_and_troubleshooting',
            'Why is "treating one info field as a full investigation" a mistake?',
            {'a': 'Because windows.info changes the live system it reads.',
             'b': 'Because the Field and Value header already holds the full result.',
             'c': 'Because windows.info asks only for basic system information, so one field cannot stand for the whole snapshot.'},
            'c',
            {'a': 'The example reads a saved snapshot. It does not change a live system.',
             'b': 'The header only names the columns. It is not a result.'},
            'The request is for basic information only. A single field is a start, not a full investigation.'),
    ),
    'wireshark': (
        _qi('wireshark-arrow-direction', 'output_and_errors',
            'In "1  0.000  192.0.2.10 -> 192.0.2.20  TCP  connection request", how do you tell which fictional computer sends the packet?',
            {'a': 'The arrow points from the sender to the receiver, so 192.0.2.10 sends it.',
             'b': 'The time 0.000 names the sender.',
             'c': 'The word TCP names the sender.'},
            'a',
            {'b': 'The times are story timestamps. They do not name a computer.',
             'c': 'TCP names a set of rules for reliable conversations, not a sender.'},
            'The arrow shows who sends that fictional packet. Here 192.0.2.10 sends a connection request to 192.0.2.20.'),
        _qi('wireshark-reply-not-safety', 'output_and_errors',
            'Which statement about the second simulated line, "2  0.001  192.0.2.20 -> 192.0.2.10  TCP  reply", is a guess rather than an observation?',
            {'a': 'In the fiction, 192.0.2.20 sends a TCP reply to 192.0.2.10.',
             'b': 'The reply proves the service is safe.',
             'c': 'The line shows the direction 192.0.2.20 -> 192.0.2.10.'},
            'b',
            {'a': 'That is what the line shows, so it is an observation.',
             'c': 'The direction is written on the line, so it is an observation.'},
            'A reply does not show that a service is safe. The lesson says the reply was not observed on a real network, and the line only says TCP reply.'),
    ),
    'nmap': (
        _qi('nmap-header-row', 'output_and_errors',
            'What does the first simulated line "PORT   STATE SERVICE VERSION" show?',
            {'a': 'That a network was scanned.',
             'b': 'The names of four columns: PORT, STATE, SERVICE and VERSION.',
             'c': 'That every port is open.'},
            'b',
            {'a': 'Column labels are not a result about a network. Nothing was scanned.',
             'c': 'The header names columns. It says nothing about which ports are open.'},
            'The first line only names four columns. The one row below it is the only result in the fiction.'),
        _qi('nmap-open-is-not-vulnerable', 'mistakes_and_troubleshooting',
            'Which claim goes beyond what the row "22/tcp open  ssh     OpenSSH (fictional version)" shows?',
            {'a': 'Port 22/tcp is shown as open.',
             'b': 'The service is named ssh.',
             'c': 'The open port is a confirmed vulnerability.'},
            'c',
            {'a': 'The row shows the state open for 22/tcp, so this is an observation.',
             'b': 'The row names the service ssh, so this is an observation.'},
            'An open port in this invented table is not a confirmed vulnerability. The lesson lists treating one as a vulnerability as a mistake.'),
    ),
}

QUESTIONS = {tool_id: _BEGINNER[tool_id] + _INTERMEDIATE.get(tool_id, ()) for tool_id in _BEGINNER}


def _check_data():
    """Fail closed at import if the data drifts from the lessons."""
    if tuple(QUESTIONS) != _TOOL_ORDER or len(_TOOL_ORDER) != 7:
        raise RuntimeError('Quiz tools do not match the seven lessons.')
    seen = set()
    for tool_id, questions in QUESTIONS.items():
        for level in QUIZ_LEVELS:
            if sum(1 for q in questions if q['level'] == level) != PER_LEVEL:
                raise RuntimeError('Each tool needs exactly two questions at each practice level.')
        if len(questions) != PER_LEVEL * len(QUIZ_LEVELS):
            raise RuntimeError('Each tool needs exactly two questions at each practice level.')
        for q in questions:
            if q['level'] not in QUIZ_LEVELS:
                raise RuntimeError('A question has a level that has no practice set.')
            if q['id'] in seen or not q['id'].startswith(tool_id + '-'):
                raise RuntimeError('Question ids must be unique and start with the tool id.')
            seen.add(q['id'])
            if q['study_point'] not in _POINT_TITLES:
                raise RuntimeError('A question links to a study point that does not exist.')
            if tuple(q['choices']) != CHOICE_KEYS or q['correct'] not in q['choices']:
                raise RuntimeError('A question needs choices a, b and c and one correct choice.')
            wrong = set(CHOICE_KEYS) - {q['correct']}
            if set(q['why_wrong']) != wrong:
                raise RuntimeError('Every wrong choice needs a why-wrong explanation.')


_check_data()


def _closed():
    return {
        'status': STATUS,
        'label': 'SIMULATED',
        'simulation': True,
        'execution_enabled': False,
        'native_execution': False,
        'ran': False,
        'executed': False,
        'model': False,
        'q1': 'BLOCKED',
        'graded': False,
        'mastery': False,
        'recorded': False,
    }


def _point(point_id):
    return {'id': point_id, 'title': _POINT_TITLES[point_id]}


def _find(tool_id, question_id):
    if not isinstance(tool_id, str) or not isinstance(question_id, str):
        return None
    for q in QUESTIONS.get(tool_id, ()):
        if q['id'] == question_id:
            return q
    return None


def tool_ids():
    return _TOOL_ORDER


def quiz_for(tool_id, level='beginner'):
    """The questions for one tool at one level without answers, or None for an unknown tool or a level
    that has no practice questions."""
    if not isinstance(tool_id, str) or tool_id not in QUESTIONS or level not in QUIZ_LEVELS:
        return None
    out = _closed()
    out.update({
        'tool_id': tool_id,
        'level': level,
        'questions': [
            {'id': q['id'], 'prompt': q['prompt'],
             'choices': dict(q['choices']), 'study_point': _point(q['study_point'])}
            for q in QUESTIONS[tool_id] if q['level'] == level
        ],
    })
    return out


def check_answer(tool_id, question_id, choice):
    """Feedback for one choice.

    An unknown tool, question or choice gives outcome "unknown" with a fixed
    message. The rejected value is never copied into the result.
    """
    q = _find(tool_id, question_id)
    key = choice.strip().lower() if isinstance(choice, str) else None
    out = _closed()
    if q is None or key not in CHOICE_KEYS:
        out.update({'outcome': 'unknown', 'correct': None,
                    'message': 'That tool, question or choice is not in this practice set.'})
        return out
    right = key == q['correct']
    out.update({
        'tool_id': tool_id,
        'question_id': q['id'],
        'level': q['level'],
        'outcome': 'correct' if right else 'incorrect',
        'correct': right,
        'correct_choice': q['correct'],
        'explanation': q['why_right'] if right else q['why_wrong'][key],
        'answer': q['why_right'],
        'study_point': _point(q['study_point']),
        'message': 'Practice feedback only. Nothing is graded, recorded or run.',
    })
    return out
