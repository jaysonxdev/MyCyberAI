"""Simulated Kali curriculum. Fixed examples only.

Nothing in this module starts a process, opens a socket, reads a host file,
or sends a packet. Risk classes are teaching placeholders, not scores and not
permission to run a tool.
"""
from .catalog import TOOLS

RISK_CLASSES = {
    'static_read': 'The example names a fictional file. The lesson reads no file and does not execute a sample.',
    'saved_artifact': 'The example names a fictional capture or snapshot. Nothing is opened on this computer.',
    'interface_walkthrough': 'The example describes a screen. No project is created and no sample is loaded.',
    'simulated_network_example': 'The example uses a documentation address. No packet is sent.',
}

SAFETY_DESIGN = {
    'status': 'DESIGN_ONLY',
    'execution_enabled': False,
    'native_execution': False,
    'q1': 'BLOCKED',
    'approvals': (
        'Reading a lesson is not approval to run a tool. A future simulated runner, if separately approved, '
        'must require a fresh human confirmation for one fixed template, bind that confirmation to a digest of '
        'the template id and arguments, and reject custom arguments or targets. This curriculum has no approve '
        'or run endpoint. The separate authorization scaffold can show the fixed preview and record a digest '
        'decision. That record is not a run, and the scaffold accepts no command string.'
    ),
    'audit_logs': (
        'Study notes, lesson opens, walkthrough marks, and the study overview are a local learning history: '
        'tool id, source, and time, plus note text when the learner wrote one. A walkthrough mark means the '
        'learner says they finished reading the simulated steps. The overview recommends the next lesson from '
        'that history. It is not a grade, not mastery, not permission, and not an execution audit. A future '
        'execution audit must be append-only and must record '
        'proposal, approval, the SIMULATED or LIVE label, and stop. It must not store credentials, host identifiers, '
        'or output from a live system. This curriculum module writes no execution audit, and the study overview '
        'writes no execution audit. Refusals and digest decisions belong in the separate authorization scaffold '
        'audit, which does not store a run.'
    ),
    'timeouts': (
        'These responses are prewritten and return immediately. A future simulation task must carry a short '
        'wall-clock timeout, a maximum output size, and a TIMED_OUT status when the bound is hit. This API does '
        'not accept a timeout or a command string. The authorization scaffold publishes a fixed 30 second timeout '
        'and leaves it unarmed. It also does not accept a timeout or a command string.'
    ),
    'emergency_stop': (
        'The curriculum has no running task. The last workflow step tells the learner to leave the lesson. A future '
        'lab control must let a person cancel proposed and running work and must refuse new work until a person '
        'releases the stop. This module does not call or replace the laboratory emergency stop, and it does not '
        'touch the blocked Q1 path. The authorization scaffold has its own stop flag. Engaging it refuses new '
        'decisions, calls no laboratory or host kill path, and starts nothing.'
    ),
    'output_explanation': (
        'Every simulated output line has a paired explanation. Callers must keep the SIMULATED label on the output. '
        'A line that names a service, port, or file is a teaching clue, not evidence about the learner\'s computer.'
    ),
    'catalog_hooks': (
        'Each track item uses the same id as a tool in the read-only Linux tools catalog. The hook is a learning '
        'cross-reference. It does not mark the tool installed and does not enable SSH inventory or live Kali.'
    ),
}


def _workflow(practice):
    return (
        {
            'step': 1,
            'id': 'preview',
            'title': 'Preview the fixed example',
            'explanation': 'Read the example exactly as written. This lesson will not run it and will not accept a different command.',
            'learner_check': 'Where is the tool name in the example?',
        },
        {
            'step': 2,
            'id': 'tokens',
            'title': 'Explain each part',
            'explanation': 'Each part below is a label for study. The application does not pass these words to a shell.',
            'learner_check': 'What does one part of the example mean?',
        },
        {
            'step': 3,
            'id': 'output',
            'title': 'Walk the simulated output',
            'explanation': 'The lines were written for this lesson. Compare each line with its explanation. Nothing was observed on a real system.',
            'learner_check': 'Which words are a direct observation in the fiction, and which words are still a guess?',
        },
        {
            'step': 4,
            'id': 'practice',
            'title': 'Answer in your own words',
            'explanation': 'Use only the invented example. No terminal and no real file are needed.',
            'learner_check': practice,
        },
        {
            'step': 5,
            'id': 'stop',
            'title': 'Stop',
            'explanation': 'Leave the lesson. No process was started, so there is nothing to kill. A future live lab would still need a separate human emergency stop before any command could run.',
            'learner_check': 'What did not happen on your computer when you finished this step?',
        },
    )


def _entry(*, catalog_id, title, objective, prerequisites, risk_class, risk_note, tokens, lines, mistakes, practice, shell=True, preview=None):
    if risk_class not in RISK_CLASSES:
        raise ValueError('Unknown risk class')
    command = ' '.join(token for token, _meaning in tokens) if shell else preview
    if not command:
        raise ValueError('Missing command preview')
    output = '\n'.join(line for line, _meaning in lines)
    return {
        'id': catalog_id,
        'catalog_id': catalog_id,
        'title': title,
        'objective': objective,
        'prerequisites': prerequisites,
        'risk_class': risk_class,
        'risk_note': RISK_CLASSES[risk_class] + ' ' + risk_note,
        'shell_command': shell,
        'tokens': tokens,
        'command_preview': command,
        'lines': lines,
        'output': output,
        'mistakes': mistakes,
        'practice': practice,
    }


TRACK = (
    _entry(
        catalog_id='strings',
        title='GNU strings',
        objective='Learn what readable text inside a file can tell you, and what it cannot prove.',
        prerequisites=('A binary file can hold both readable text and other bytes.', 'Reading text is not the same as running a program.'),
        risk_class='static_read',
        risk_note='sample.bin is an invented name used only in the lesson text.',
        tokens=(
            ('strings', 'The tool name. It searches for readable text.'),
            ('-a', 'Inspect the whole file, not only one section.'),
            ('sample.bin', 'A fictional file name. No file is opened.'),
        ),
        lines=(
            ('Hello from the training lab', 'Invented readable text. It is not a message from your computer.'),
            ('config.txt', 'A filename appearing in text is a clue, not proof that a program opened that file.'),
        ),
        mistakes=(
            'Treating a readable string as proof of what a program did.',
            'Running an unknown sample because its text looked familiar.',
        ),
        practice='Does seeing a filename in this output prove the program used that file?',
    ),
    _entry(
        catalog_id='yara',
        title='YARA',
        objective='Learn that a YARA match means a written pattern was found, not that a file is malware.',
        prerequisites=('A rule is a named pattern.', 'Static matching does not run the file.'),
        risk_class='static_read',
        risk_note='The rule name training_marker and the file sample.bin are fictional.',
        tokens=(
            ('yara', 'The tool name. It compares file bytes with a rule.'),
            ('lab-rules.yar', 'A fictional rule file.'),
            ('sample.bin', 'A fictional file being checked. It is not executed.'),
        ),
        lines=(
            ('training_marker sample.bin', 'The fictional rule matched the fictional file. A match is not a verdict.'),
        ),
        mistakes=(
            'Calling a file malware because one rule matched.',
            'Editing the rule during this lesson and expecting the app to run it.',
        ),
        practice='Does a matching rule by itself prove a file is harmful?',
    ),
    _entry(
        catalog_id='binwalk',
        title='Binwalk',
        objective='Learn that a signature hit is a clue about bytes in a firmware image, not proof of a valid embedded file.',
        prerequisites=('Firmware is software stored on a device.', 'A byte offset is a position in a file.'),
        risk_class='static_read',
        risk_note='firmware-lab.bin is not a device image on this computer.',
        tokens=(
            ('binwalk', 'The tool name. It looks for recognizable patterns.'),
            ('firmware-lab.bin', 'A fictional firmware file. It is not opened or installed.'),
        ),
        lines=(
            ('DECIMAL  DESCRIPTION', 'Column labels in the invented output.'),
            ('1024     Possible PNG image', 'A pattern at byte 1024 looks like an image. A pattern is a clue, not proof of a valid image.'),
        ),
        mistakes=(
            'Extracting or running firmware from a pattern match.',
            'Treating "possible" as "confirmed".',
        ),
        practice='Does this pretend pattern match prove there is a valid image?',
    ),
    _entry(
        catalog_id='ghidra',
        title='Ghidra',
        objective='Learn that a decompiler guess is a hypothesis about a compiled program, not a complete explanation.',
        prerequisites=('Compiled means source was turned into machine instructions.', 'An analysis tool can be wrong.'),
        risk_class='interface_walkthrough',
        risk_note='No Ghidra project is created by reading this card.',
        tokens=(
            ('Open a fictional sample', 'Choose an invented file. No sample is loaded.'),
            ('in a new Ghidra project', 'A project would group analysis files. None is created here.'),
            ('select Auto Analyze', 'A described menu step. Ghidra is not started.'),
        ),
        lines=(
            ('Fictional function: check_length', 'An invented function name for the example.'),
            ('Guessed logic: return input_length > 8;', 'The guess checks whether a length is greater than eight. It does not describe the whole program.'),
        ),
        mistakes=(
            'Trusting decompiler text without checking it.',
            'Running the sample to see if the guess was right.',
        ),
        practice='Would an input length of nine pass this fictional check?',
        shell=False,
        preview='Open a fictional sample in a new Ghidra project; select Auto Analyze.',
    ),
    _entry(
        catalog_id='volatility',
        title='Volatility 3',
        objective='Learn the difference between reading a saved memory snapshot and changing a live computer.',
        prerequisites=('Memory holds information programs are using.', 'A snapshot is a copy taken earlier.'),
        risk_class='saved_artifact',
        risk_note='lab-memory.raw is a fictional snapshot name. This computer\'s memory is not read.',
        tokens=(
            ('vol', 'A common launcher name for Volatility 3. Installations can use a different name.'),
            ('-f', 'Select a saved memory file.'),
            ('lab-memory.raw', 'A fictional snapshot. It is not opened.'),
            ('windows.info', 'Ask for basic system information from that snapshot.'),
        ),
        lines=(
            ('Field                 Value', 'Column labels in the invented output.'),
            ('Detected system       Windows (fictional lab snapshot)', 'The pretend output describes a saved snapshot, not the computer you are using.'),
        ),
        mistakes=(
            'Assuming a memory tool always changes the live system.',
            'Treating one info field as a full investigation.',
        ),
        practice='Is this example reading a saved snapshot or changing a live computer?',
    ),
    _entry(
        catalog_id='wireshark',
        title='Wireshark / TShark',
        objective='Learn to read a tiny saved-packet example and name who sends the reply in the fiction.',
        prerequisites=('A packet is one recorded network message.', 'A capture file is a recording, not a live connection.'),
        risk_class='saved_artifact',
        risk_note='lab.pcap is fictional. No interface is selected and no packets are collected.',
        tokens=(
            ('tshark', 'The text interface of Wireshark.'),
            ('-r', 'Read a saved capture file.'),
            ('lab.pcap', 'A fictional capture. No capture is opened.'),
            ('-c', 'Limit how many packets are displayed.'),
            ('2', 'Two fictional packets.'),
        ),
        lines=(
            ('1  0.000  192.0.2.10 -> 192.0.2.20  TCP  connection request', 'The first fictional computer sends a connection request. 192.0.2.0/24 is documentation space, not your network.'),
            ('2  0.001  192.0.2.20 -> 192.0.2.10  TCP  reply', 'The second fictional computer replies. TCP is a set of rules for reliable conversations. This reply was not observed on a real network.'),
        ),
        mistakes=(
            'Capturing traffic on a network you do not administer.',
            'Treating a handshake as proof that a service is safe.',
        ),
        practice='Which fictional computer sends the reply?',
    ),
    _entry(
        catalog_id='nmap',
        title='Nmap',
        objective='Learn what an open port in a pretend result suggests, and why the example is not permission to scan.',
        prerequisites=('A port is a numbered service endpoint.', 'Testing a real host needs its own written authorization.'),
        risk_class='simulated_network_example',
        risk_note='192.0.2.10 is TEST-NET-1, reserved for documentation. This card does not contact it. A real lab would need separate scope, approval, a timeout, and an emergency stop.',
        tokens=(
            ('nmap', 'The tool name. A real run can send probes. This lesson does not.'),
            ('-sV', 'Ask for a service version guess. A real run can send extra probes. None are sent here.'),
            ('192.0.2.10', 'A documentation address standing in for an authorized lab computer. It is not contacted.'),
        ),
        lines=(
            ('PORT   STATE SERVICE VERSION', 'Column labels in the invented output.'),
            ('22/tcp open  ssh     OpenSSH (fictional version)', 'Port 22 is shown as open. SSH is a remote-login service. The version is invented and is not evidence about a real computer.'),
        ),
        mistakes=(
            'Scanning an address because it appeared in a lesson.',
            'Treating an open port as a confirmed vulnerability.',
        ),
        practice='In this pretend result, which port offers remote login?',
    ),
)

for index, entry in enumerate(TRACK):
    entry['order'] = index + 1
    entry['previous_id'] = TRACK[index - 1]['id'] if index else None
    entry['next_id'] = TRACK[index + 1]['id'] if index + 1 < len(TRACK) else None

BY_ID = {entry['id']: entry for entry in TRACK}


def roadmap():
    return [
        {
            'id': entry['id'],
            'title': entry['title'],
            'order': entry['order'],
            'catalog_id': entry['catalog_id'],
            'risk_class': entry['risk_class'],
            'risk_placeholder': True,
            'objective': entry['objective'],
            'simulation': True,
            'execution_enabled': False,
            'previous_id': entry['previous_id'],
            'next_id': entry['next_id'],
        }
        for entry in TRACK
    ]


def catalog_hooks():
    """Map each read-only catalog id to its curriculum id. Today those ids match."""
    return {entry['catalog_id']: entry['id'] for entry in TRACK}


def hook_for(tool_id):
    entry = BY_ID.get(tool_id)
    if entry is None:
        return None
    return {
        'id': entry['id'],
        'risk_class': entry['risk_class'],
        'risk_placeholder': True,
        'simulation': True,
        'execution_enabled': False,
    }


def tool_card(tool_id):
    entry = BY_ID.get(tool_id)
    if entry is None:
        return None
    catalog = next(tool for tool in TOOLS if tool['id'] == entry['catalog_id'])
    return {
        'id': entry['id'],
        'title': entry['title'],
        'catalog_id': entry['catalog_id'],
        'catalog_name': catalog['name'],
        'order': entry['order'],
        'objective': entry['objective'],
        'prerequisites': list(entry['prerequisites']),
        'risk': {
            'class': entry['risk_class'],
            'placeholder': True,
            'live_assessment': False,
            'note': entry['risk_note'],
        },
        'command_preview': {
            'text': entry['command_preview'],
            'label': 'SIMULATED EXAMPLE - not executed',
            'shell_command': entry['shell_command'],
            'tokens': [{'token': token, 'meaning': meaning} for token, meaning in entry['tokens']],
        },
        'simulated_output': {
            'text': entry['output'],
            'label': 'SIMULATED OUTPUT - not executed',
            'lines': [{'line': line, 'explanation': meaning} for line, meaning in entry['lines']],
        },
        'workflow': [dict(step) for step in _workflow(entry['practice'])],
        'mistakes': list(entry['mistakes']),
        'practice': entry['practice'],
        'track_count': len(TRACK),
        'previous_id': entry['previous_id'],
        'next_id': entry['next_id'],
        'docs': catalog['docs'],
        'simulation': True,
        'execution_enabled': False,
        'native_execution': False,
    }


def safety_design():
    return dict(SAFETY_DESIGN)


def index_payload():
    return {
        'execution_enabled': False,
        'native_execution': False,
        'simulation': True,
        'q1': 'BLOCKED',
        'tools': roadmap(),
        'catalog_hooks': catalog_hooks(),
        'risk_classes': dict(RISK_CLASSES),
    }
