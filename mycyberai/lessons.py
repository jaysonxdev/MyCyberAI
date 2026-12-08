"""Curated offline lessons. Data only: no commands are executed."""
from .catalog import TOOLS
from .kali_curriculum import hook_for

# Each lesson covers one small observation; sample artifacts and results are fictional.
LESSONS = {
    'nmap': (
        'Nmap checks which network doors, called ports, are available. Here we only read pretend results.',
        'A defender uses this to understand which services a lab computer offers, like checking a building directory.',
        'nmap -sV 192.0.2.10',
        'nmap is the tool name. -sV asks for service version information. 192.0.2.10 is a documentation-only address, standing in for an authorized lab computer.',
        'PORT   STATE SERVICE VERSION\n22/tcp open  ssh     OpenSSH (fictional version)',
        'Port 22 is shown as open. SSH is a service used for remote login. This result is invented, not evidence about a real computer.',
        'In this pretend result, which port offers remote login?',
    ),
    'wireshark': (
        'TShark is the text version of Wireshark. It reads recorded network messages, called packets.',
        'It helps explain how computers talk, like reading a delivery log instead of guessing what was sent.',
        'tshark -r lab.pcap -c 2',
        'tshark is the tool name. -r means read a saved capture file. lab.pcap is a fictional capture. -c 2 limits the display to two packets.',
        '1  0.000  192.0.2.10 -> 192.0.2.20  TCP  connection request\n2  0.001  192.0.2.20 -> 192.0.2.10  TCP  reply',
        'The first computer sends a message and the second replies. TCP is a set of rules for reliable network conversations.',
        'Which fictional computer sends the reply?',
    ),
    'ghidra': (
        'Ghidra helps read what a compiled program might do. Compiled means changed from source code into machine instructions.',
        'It is like reconstructing a recipe from a finished dish. Its guesses need checking.',
        'Open a fictional sample in a new Ghidra project; select Auto Analyze.',
        'This is a description of interface steps, not a shell command. A project groups analysis files. Auto Analyze asks Ghidra to identify program structures without running the sample.',
        'Fictional function: check_length\nGuessed logic: return input_length > 8;',
        'The guessed logic checks whether a length is greater than eight. It does not tell us the whole program is safe.',
        'Would an input length of nine pass this fictional check?',
    ),
    'binwalk': (
        'Binwalk looks for recognizable patterns inside a firmware file. Firmware is software stored in a device, such as a router.',
        'It helps locate possible pieces inside a file, like checking the table of contents in a book.',
        'binwalk firmware-lab.bin',
        'binwalk is the tool name. firmware-lab.bin names an invented local firmware file. This example describes inspection, not running the firmware.',
        'DECIMAL  DESCRIPTION\n1024     Possible PNG image',
        'A pattern at byte 1024 looks like an image. A byte is a small unit of data. A pattern match is a clue, not proof.',
        'Does this pretend pattern match prove there is a valid image?',
    ),
    'volatility': (
        'Volatility reads a saved copy of computer memory. Memory holds information that programs are using.',
        'It helps investigators inspect a snapshot, like looking at a photograph of a desk rather than changing the desk.',
        'vol -f lab-memory.raw windows.info',
        'vol is a common launcher name for Volatility 3. -f selects the fictional saved memory file. windows.info asks for basic Windows memory information. Real launcher names depend on installation.',
        'Field                 Value\nDetected system       Windows (fictional lab snapshot)',
        'The pretend output describes the snapshot. It does not inspect the computer you are using now.',
        'Is this example reading a saved snapshot or changing a live computer?',
    ),
    'yara': (
        'YARA finds file content that matches a written rule. A rule is a named pattern to look for.',
        'It helps sort samples, like using a checklist to find matching pages in a stack.',
        'yara lab-rules.yar sample.bin',
        'yara is the tool name. lab-rules.yar is a fictional rule file. sample.bin is the fictional file being checked. The file is not executed.',
        'training_marker sample.bin',
        'The fictional rule named training_marker matched. A match alone does not prove that a file is malware.',
        'Does a matching rule by itself prove a file is harmful?',
    ),
    'strings': (
        'Strings finds readable text inside a file. A binary file can contain both readable text and other data.',
        'It gives quick clues, like reading labels on closed boxes. A label does not reveal everything inside.',
        'strings -a sample.bin',
        'strings is the tool name. -a asks it to inspect the whole file for text. sample.bin names our fictional sample. Reading text does not run the sample.',
        'Hello from the training lab\nconfig.txt',
        'These are invented text fragments. Seeing config.txt does not prove that a file with that name was opened.',
        'Does seeing a filename in this output prove the program used that file?',
    ),
}

def tool_lesson(tool_id):
    data = LESSONS.get(tool_id)
    if data is None:
        return None
    tool = next(t for t in TOOLS if t['id'] == tool_id)
    what, why, command, explanation, output, interpretation, practice = data
    return {
        'tool_id': tool_id, 'name': tool['name'], 'simulation': True,
        'execution_enabled': False,
        'sections': [
            {'title': 'What it does', 'text': what, 'question': 'In your own words, what does this tool help you inspect?'},
            {'title': 'Why we use it', 'text': why, 'question': 'How could this help someone learning security?'},
            {'title': 'Command explained', 'text': explanation, 'code': command,
             'label': 'SIMULATED EXAMPLE - not executed', 'question': 'What does one part of this example mean?'},
            {'title': 'Example output', 'text': interpretation, 'code': output,
             'label': 'SIMULATED OUTPUT - not executed', 'question': 'What is one thing this invented output tells you?'},
            {'title': 'Practice exercise', 'text': 'Use only the invented example above. No terminal or real file is needed.',
             'question': practice},
        ],
        'curriculum': hook_for(tool_id),
    }
