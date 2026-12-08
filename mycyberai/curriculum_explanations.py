"""Beginner-to-advanced teaching text for the simulated Kali curriculum.

The prose explains the seven fixed examples already stored in
``kali_curriculum.TRACK``. It does not start a process, open a socket, read a
host file, send a packet, accept a learner command or target, grade an answer,
or make Q1 available. A walkthrough mark, a study note, and an approval record
are not permission to execute.

Each tool also has fourteen study points. The point text is pinned to that
tool's fixed example, and each point keeps a still-missing line. The points
do not complete the teaching mission, and they do not make a tool executable.
"""

from .kali_curriculum import BY_ID, TRACK, tool_card

STATUS = 'TEACHING_TEXT_ONLY'
LEVELS = ('beginner', 'intermediate', 'advanced')

# Titles match MASTER_ROADMAP.md section 3. The gap sentence is what this
# slice still does not claim. It is the same for every tool on purpose.
STUDY_POINT_ORDER = (
    ('what_and_why', 'What it is and why it exists'),
    ('problems_solved', 'The problems it solves'),
    ('when_to_use', 'When to use it, and when not to'),
    ('beginner_through_advanced', 'A path from beginner through advanced'),
    ('install_and_dependencies', 'Installation and dependencies'),
    ('syntax_and_flags', 'Syntax and flags'),
    ('safe_examples', 'Safe examples'),
    ('internals', 'How the tool works internally'),
    ('output_and_errors', 'How to interpret output and errors'),
    ('mistakes_and_troubleshooting', 'Common mistakes and troubleshooting'),
    ('authorized_defensive_use', 'Authorized defensive use'),
    ('legal_and_ethical', 'Legal and ethical considerations'),
    ('exercises', 'Exercises, quizzes, and laboratory assignments'),
    ('sources', 'Verified documentation and sources'),
)

STUDY_GAPS = {
    'what_and_why': 'The paragraph is authored study text. The public page named in the sources point was read for this note and was not stored as a reviewed document.',
    'problems_solved': 'The paragraph describes the problem this fixed example is about. It is not a case study and not a result from a run.',
    'when_to_use': 'This is study guidance for the fixed example. It is not an operational field manual, and it does not choose a target.',
    'beginner_through_advanced': 'The workflow can restart all fourteen authored study points and the fixed walkthrough. This is not adaptive teaching or a verified learning outcome.',
    'install_and_dependencies': 'This page does not install the tool. No Kali package version, dependency list, or image was verified.',
    'syntax_and_flags': 'Only the tokens of the fixed example are explained. There is no flag reference, and a different example is refused.',
    'safe_examples': 'There is one simulated example on this card. Further worked examples are not in this lesson.',
    'internals': 'The paragraph is a short reading of the checked public page. It is not a trace, a source listing, or a description of a run.',
    'output_and_errors': 'The lines are prewritten lesson text. There is no catalog of real error messages because the tool was not started.',
    'mistakes_and_troubleshooting': 'The two curriculum mistakes have an in-lesson check. There is no procedure for troubleshooting a tool on a host.',
    'authorized_defensive_use': 'The paragraph is study text. It is not an authorization to use the tool.',
    'legal_and_ethical': 'The paragraph is not legal advice and not a legal review.',
    'exercises': 'The practice prompt and the follow-up are ungraded. There is no quiz score and no laboratory assignment.',
    'sources': 'The pages named here were fetched while writing this note. Their text is not stored in this repository, and a link is not ingested source.',
}

_NOTICES = (
    'This text explains a fixed simulated example. The tool was not started.',
    'Q1 remains BLOCKED. Reading this explanation does not make Q1 available.',
    'A walkthrough mark, a study note, or an approval record is not permission to execute.',
    'Nothing here is graded. There is no score and no claim of mastery.',
)

_READING_ORDER = (
    'Start with the fixed example. Do not replace any word, file name, or address.',
    'Read the plain-language note for each part before you look at the output.',
    'Treat the output as prewritten lesson text. Its label is SIMULATED OUTPUT - not executed.',
    'Separate what a line shows in the fiction from what you are tempted to guess.',
    'Stop. Nothing was started on your computer, so there is nothing to shut down.',
)


def _flags():
    return {
        'status': STATUS,
        'execution_enabled': False,
        'native_execution': False,
        'simulation': True,
        'q1': 'BLOCKED',
        'graded': False,
        'mastery': False,
    }


def _close(tool_name):
    return (
        'Reading this explanation is not permission to run ' + tool_name + ' against a real system. '
        'The tool was not started. Q1 is not available; Q1 remains BLOCKED. '
        'A walkthrough mark, a study note, or an approval record is not permission to execute. '
        'This page does not accept a command or a target.'
    )


# Pins repeat the fixed example so a drifted curriculum fails closed instead of
# teaching these paragraphs against a different command or target.
_NOTES = {
    'strings': {
        'command_preview': 'strings -a sample.bin',
        'shell_command': True,
        'risk_class': 'static_read',
        'practice': 'Does seeing a filename in this output prove the program used that file?',
        'tokens': ('strings', '-a', 'sample.bin'),
        'lines': ('Hello from the training lab', 'config.txt'),
        'mistakes': (
            'Treating a readable string as proof of what a program did.',
            'Running an unknown sample because its text looked familiar.',
        ),
        'purpose': (
            'GNU strings is a way to look for readable characters inside a file, such as letters, digits, and short sentences, '
            'without running the file. A compiled file can hold both ordinary text and other bytes. '
            'This lesson teaches what that kind of text can suggest and what it cannot prove. '
            'The fixed example is "strings -a sample.bin". sample.bin is a fictional name. The tool was not started, and no file was opened.'
        ),
        'plains': (
            'strings is the name of the tool in the example. In plain language, it means "search for readable text." The word is a label in the lesson. It is not a command this page will run.',
            '-a means the example is talking about the whole fictional file, not only one named section of it. A section would be a labeled region inside a file format. This flag stays on the page. It is not handed to a shell.',
            'sample.bin is an invented file name so you can see where a file would be written in the example. It is not a file on your computer, and the lesson does not open it.',
        ),
        'do_not_conclude': (
            'Do not conclude that the program printed "Hello from the training lab" or that your computer produced that sentence. The line is invented readable text.',
            'Do not conclude that a program opened, wrote, or depended on a file named config.txt. A filename sitting in readable text is a clue that those characters were present, not proof of what a program did.',
            'Do not run an unknown sample because its text looked familiar. This lesson never asks you to run sample.bin.',
        ),
        'how_to_read': (
            'Read the two simulated lines from top to bottom, and keep each line next to its paired explanation. '
            'An observation is something the invented line itself shows. A guess is a story you add about who typed the text, which program used it, or what happened on a computer. '
            'The label on the output is SIMULATED OUTPUT - not executed. Nothing was observed on a real system.'
        ),
        'observations': (
            'In the fiction, the characters "Hello from the training lab" appear as one readable line.',
            'In the fiction, the characters config.txt appear as a second readable line.',
        ),
        'guesses': (
            'It would be a guess to say a person typed that greeting, that a program displayed it, or that it is a message from your computer. The line does not say any of those things.',
            'It would be a guess to say a program opened a file by that name. The curriculum explanation already calls a filename in text a clue, not proof that a program opened that file.',
        ),
        'better_answer': (
            'No. In this simulated output the characters config.txt are visible. That shows those characters occur in the fictional file sample.bin. '
            'It does not prove a program opened, created, or depended on a file by that name. The lesson did not open sample.bin, and readable text is not a record of what a program did.'
        ),
        # Checked against the GNU strings manual (sources point). General facts about the tool, none of them
        # part of the fixed example and none run here.
        'options': (
            'The GNU strings manual lists options that this fixed example does not use. They are facts about the tool, and nothing was run here. '
            '-n followed by a number sets the minimum length of a printable sequence; the manual default is 4 when no length is given. '
            '-e followed by a letter selects the character encoding to look for: s is single 7-bit bytes (the default), S is single 8-bit bytes, '
            'b and l are 16-bit big-endian and little-endian, and B and L are 32-bit. The manual says this is useful for finding wide-character strings, '
            'such as UTF-16 text. '
            '-t followed by a letter prints the offset within the file before each string, in octal (o), hexadecimal (x) or decimal (d). '
            'The offset is where the text sits in the bytes. It still does not say what a program did with that text.'
        ),
        'limits': (
            'A readable-text search misses text that is encoded, compressed, split into pieces, or too short for the search. '
            'It also cannot show which instruction used a string, or whether the text is a leftover, a decoy, or a coincidence. '
            'One familiar sentence is a weak clue. It is not an explanation of a program.'
        ),
        'defensive_context': (
            'People who review an unknown file sometimes start with readable text because it is a quiet, static look: the file is not run. '
            'A filename or a greeting can point to the next static question, such as where else that same text appears in the lesson\'s fictional bytes. '
            'Investigators do not close a case on one readable filename, and they do not run a sample to "see if the text was real."'
        ),
        'not_permission': (
            'The example names the fictional file sample.bin and returns two prewritten lines. '
            + _close('GNU strings')
        ),
    },
    'yara': {
        'command_preview': 'yara lab-rules.yar sample.bin',
        'shell_command': True,
        'risk_class': 'static_read',
        'practice': 'Does a matching rule by itself prove a file is harmful?',
        'tokens': ('yara', 'lab-rules.yar', 'sample.bin'),
        'lines': ('training_marker sample.bin',),
        'mistakes': (
            'Calling a file malware because one rule matched.',
            'Editing the rule during this lesson and expecting the app to run it.',
        ),
        'purpose': (
            'YARA compares bytes in a file with a rule a person wrote. A rule is a named pattern. '
            'A match means that pattern was found. It does not mean the file is malware, and it does not run the file. '
            'The fixed example is "yara lab-rules.yar sample.bin". Both names are fictional. The tool was not started.'
        ),
        'plains': (
            'yara is the tool name. The idea to learn is a comparison of file bytes with a written rule. In this lesson the comparison is a story. sample.bin is not executed.',
            'lab-rules.yar is a fictional rule file. You are not editing a rule here, and the application will not run a rule you type.',
            'sample.bin is the fictional file being checked. The same invented name is used in the strings lesson. It is still not a real file, and a match in this story does not run it.',
        ),
        'do_not_conclude': (
            'Do not conclude that sample.bin is harmful because the fictional rule training_marker matched. A match is not a verdict.',
            'Do not edit the rule during this lesson and expect the application to run your edit. This page accepts no rule text and no command.',
            'Do not treat the rule name as a description of what the file would do. The output line only places the rule name next to the fictional file name.',
        ),
        'how_to_read': (
            'There is one simulated line: "training_marker sample.bin". Read the rule name and the file name as a pair. '
            'The observation is the match the lesson defines. Anything about harm, intent, or behavior is a guess the line does not support. '
            'The paired explanation says the fictional rule matched the fictional file and that a match is not a verdict.'
        ),
        'observations': (
            'In the fiction, the rule name training_marker and the file name sample.bin appear on the same line, which this lesson defines as a match.',
        ),
        'guesses': (
            'It would be a guess to call the file malware, to name a family, or to say what the file would do if it were run. The line does not say that, and the file was not executed.',
        ),
        'better_answer': (
            'No. The simulated line "training_marker sample.bin" means the fictional rule matched the fictional file. '
            'A match means the written pattern was found in the invented bytes. It does not prove the file is harmful, and this lesson does not execute sample.bin.'
        ),
        'limits': (
            'A rule finds only the pattern its author wrote. The same bytes can appear in a harmless file, so one match can be a false lead. '
            'A rule does not explain why the bytes are there, who put them there, or what a program would do with them. '
            'Changing the rule is outside this lesson. The application has no place to accept a new rule.'
        ),
        'defensive_context': (
            'Detection teams use rules as written hypotheses that a reviewer can check. One hit is a reason to look again at the static file, not a reason to run it and not a finished conclusion. '
            'The rule name training_marker is part of the fiction. A name can sound certain even when the only fact in the lesson is that a pattern matched. '
            'Careful review keeps the match and the verdict separate.'
        ),
        'not_permission': (
            'The example compares two fictional names, lab-rules.yar and sample.bin, and prints one prewritten match line. '
            + _close('YARA')
        ),
    },
    'binwalk': {
        'command_preview': 'binwalk firmware-lab.bin',
        'shell_command': True,
        'risk_class': 'static_read',
        'practice': 'Does this pretend pattern match prove there is a valid image?',
        'tokens': ('binwalk', 'firmware-lab.bin'),
        'lines': ('DECIMAL  DESCRIPTION', '1024     Possible PNG image'),
        'mistakes': (
            'Extracting or running firmware from a pattern match.',
            'Treating "possible" as "confirmed".',
        ),
        'purpose': (
            'Binwalk looks for recognizable byte patterns, often called signatures, inside a firmware image. '
            'Firmware means software stored for a device. A signature hit is a clue about bytes at a position in a file. It is not proof that a valid embedded file is sitting there ready to extract. '
            'The fixed example is "binwalk firmware-lab.bin". firmware-lab.bin is fictional. It is not opened or installed, and the tool was not started.'
        ),
        'plains': (
            'binwalk is the tool name. In this lesson it means "look for recognizable patterns." No device is scanned and no firmware is installed.',
            'firmware-lab.bin is an invented firmware file name. The later pattern hit refers to this name. The file is not opened, not extracted, and not written onto hardware.',
        ),
        'do_not_conclude': (
            'Do not conclude that a valid PNG image exists. The simulated line says "Possible PNG image", and possible is not confirmed.',
            'Do not extract or run firmware because a pattern matched. This lesson does not carve bytes out of a file.',
            'Do not treat the column headings as a finding. They only name the number column and the description column.',
        ),
        'how_to_read': (
            'The first simulated line is a header: DECIMAL and DESCRIPTION. A header names columns. It is not evidence of an embedded file. '
            'The second line is the only hit in the fiction. DECIMAL 1024 is a byte offset, a position counted from the start of the fictional file. '
            'DESCRIPTION says "Possible PNG image". Keep the word Possible attached to the hit. An observation is the position plus the cautious wording. A valid, viewable image would be a guess.'
        ),
        'observations': (
            'The first invented line only labels two columns: a decimal offset and a description.',
            'The fiction places a pattern at byte offset 1024 and describes it as a possible PNG image.',
        ),
        'guesses': (
            'Treating the header as proof of an embedded file would be a guess with nothing behind it. Column labels are not a result.',
            'A valid image that could be opened is a guess. The curriculum explanation says a pattern is a clue, not proof of a valid image. The word Possible is doing that work in the line itself.',
        ),
        'better_answer': (
            'No. The simulated line says "Possible PNG image" at decimal offset 1024 in firmware-lab.bin. '
            'Possible means the bytes resembled a pattern. A resemblance is not a valid image, nothing was extracted, and the fictional file was not opened.'
        ),
        'limits': (
            'Signature tools report resemblance. Bytes can look like a file header and still be truncated, compressed, encrypted, or accidental. '
            'An offset tells you where to look in a story about a file. It does not hand you a confirmed image. '
            'Extracting those bytes and running them would be a different action. This lesson does not extract or run anything.'
        ),
        'defensive_context': (
            'Firmware review uses a signature hit as a place marker for later static questions: what else is near this offset, and does a second method agree. '
            'Defenders treat "possible" as unfinished. Confirming a file would take a separate review that this page does not perform. '
            'Installing firmware, or executing bytes taken from an image, is outside a reading lesson and is not authorized here.'
        ),
        'not_permission': (
            'The example names the fictional file firmware-lab.bin and shows one prewritten "possible" hit. '
            + _close('Binwalk')
        ),
    },
    'ghidra': {
        'command_preview': 'Open a fictional sample in a new Ghidra project; select Auto Analyze.',
        'shell_command': False,
        'risk_class': 'interface_walkthrough',
        'practice': 'Would an input length of nine pass this fictional check?',
        'tokens': ('Open a fictional sample', 'in a new Ghidra project', 'select Auto Analyze'),
        'lines': (
            'Fictional function: check_length',
            'Guessed logic: return input_length > 8;',
        ),
        'mistakes': (
            'Trusting decompiler text without checking it.',
            'Running the sample to see if the guess was right.',
        ),
        'purpose': (
            'Ghidra is a program for studying a compiled file. Compiled means source text was turned into machine instructions. '
            'A decompiler tries to guess readable logic from those instructions. The guess can help a person think, and it can also be wrong. '
            'This card is an interface walkthrough, not a shell command. The fixed example is "Open a fictional sample in a new Ghidra project; select Auto Analyze." '
            'No project is created, no sample is loaded, and Ghidra was not started.'
        ),
        'plains': (
            '"Open a fictional sample" means the lesson is describing a choice of an invented file. No sample is loaded into Ghidra.',
            '"in a new Ghidra project" means a project would group analysis files together. The lesson names that idea. None is created on this computer.',
            '"select Auto Analyze" is a described menu step. Auto Analyze would be a request for an early automatic guess. The menu is not opened, and Ghidra is not started.',
        ),
        'do_not_conclude': (
            'Do not conclude that a real program contains a function named check_length. The name is invented for the example.',
            'Do not conclude that the guessed line explains the whole program. The curriculum says it does not.',
            'Do not run a sample to see if the guess was right. Trusting decompiler text without checking it is a named mistake, and checking it by executing an unknown file is the other named mistake.',
        ),
        'how_to_read': (
            'This preview is a screen description. The semicolons and the words are the whole example. There is no shell command to rearrange. '
            'Then read the two simulated lines. The first names one fictional function. The second is explicitly labeled "Guessed logic". '
            'The observation is the comparison written on that line: a length greater than eight. Anything about a real binary, a real function name, or the rest of a program is a guess.'
        ),
        'observations': (
            'The example gives one invented function the name check_length.',
            'The written guess is the expression return input_length > 8, which is true when a length is greater than eight.',
        ),
        'guesses': (
            'It would be a guess to say the original program used the name check_length, or that this is the only function. The curriculum calls the name invented.',
            'It would be a guess to treat this one comparison as a complete explanation of a program, or to say a running copy of Ghidra produced it. The lesson says the guess does not describe the whole program, and Ghidra was not started.',
        ),
        'better_answer': (
            'In the fiction, yes. The guessed line is "return input_length > 8", and a length of nine is greater than eight, so that expression is true. '
            'The answer applies only to this written guess. It is not a description of a whole program. Ghidra was not started, and no sample was loaded.'
        ),
        'limits': (
            'A decompiler reconstructs a hypothesis. It can drop context, mis-read a value, or invent a name that was never in the source. '
            'The expression in this example is small on purpose so a beginner can evaluate it. A real function would still need the surrounding instructions, and this card does not show any. '
            'The interface was not opened, so there is no listing here to compare with the guess.'
        ),
        'defensive_context': (
            'Investigators use a decompiler guess as a question, then compare it with the instruction listing before they rely on it. This walkthrough has no listing and no loaded sample, so the only check available is the sentence written on the page. '
            'An analysis tool can be wrong even when the text looks like clean source. The prerequisites of this card say that directly. '
            'Running an unknown sample to test a guess replaces a static reading with execution. That is the mistake this lesson names, and this explanation does not do it.'
        ),
        'not_permission': (
            'The example describes a screen. It does not create a Ghidra project or load a file. '
            + _close('Ghidra')
        ),
    },
    'volatility': {
        'command_preview': 'vol -f lab-memory.raw windows.info',
        'shell_command': True,
        'risk_class': 'saved_artifact',
        'practice': 'Is this example reading a saved snapshot or changing a live computer?',
        'tokens': ('vol', '-f', 'lab-memory.raw', 'windows.info'),
        'lines': (
            'Field                 Value',
            'Detected system       Windows (fictional lab snapshot)',
        ),
        'mistakes': (
            'Assuming a memory tool always changes the live system.',
            'Treating one info field as a full investigation.',
        ),
        'purpose': (
            'Volatility 3 is used here to talk about a saved memory snapshot. Memory means information programs were using. A snapshot is a copy taken earlier, not the computer in front of you. '
            'Reading a saved copy is different from changing a live computer. '
            'The fixed example is "vol -f lab-memory.raw windows.info". lab-memory.raw is a fictional snapshot name. It is not opened, this computer\'s memory is not read, and the tool was not started.'
        ),
        'plains': (
            'vol is a common launcher name for Volatility 3. Some installations use a different name. In this example the word only labels the lesson. No launcher is started.',
            '-f means the example is selecting a saved memory file. The flag is text on the page. It is not passed to a program.',
            'lab-memory.raw is a fictional snapshot. A snapshot is a copy taken earlier. This computer\'s memory is not read, and the named file is not opened.',
            'windows.info asks for basic system information from that fictional snapshot. It is one narrow question, not a full investigation, and it is not a change to a live computer.',
        ),
        'do_not_conclude': (
            'Do not conclude that a memory example always changes the live system. This example is written as a read of a saved snapshot.',
            'Do not conclude that the detected system is the computer you are using. The pretend value says "fictional lab snapshot".',
            'Do not treat the single information field as a finished investigation. One field is one clue in a story.',
        ),
        'how_to_read': (
            'The preview chooses a file with -f and then names one request, windows.info. That shape is how you can see "saved file" rather than "live computer" in the example itself. '
            'The first output line is only the column labels Field and Value. The second line is the only value in the fiction: a Windows description tied to a fictional lab snapshot. '
            'The observation is that labeled value. Guessing that it describes your computer, or that the snapshot was fully investigated, goes past the line.'
        ),
        'observations': (
            'The first simulated line is a pair of column labels, Field and Value.',
            'The pretend value says the detected system is Windows and labels the source a fictional lab snapshot.',
        ),
        'guesses': (
            'A header is not a fact about a computer. Reading "Field" and "Value" as a finding would be a guess.',
            'It would be a guess to treat this row as a description of the computer you are using, or as a complete inventory of the snapshot. The curriculum explanation says the pretend output describes a saved snapshot, not the computer you are using.',
        ),
        'better_answer': (
            'The example is a read of a saved snapshot. The fixed preview selects lab-memory.raw and asks windows.info for basic information. '
            'It does not change a live computer. This computer\'s memory is not read, and the fictional snapshot is not opened.'
        ),
        'limits': (
            'A snapshot is a copy from one moment. It can be incomplete, taken from a system you are not looking at, or parsed with the wrong profile assumptions. This lesson does not resolve any of that, because it never opens a snapshot. '
            'windows.info, in this example, is basic identification only. Processes, network tables, and files in memory are not shown. '
            'A live-memory action would be a different and riskier kind of work. Nothing in this card performs one.'
        ),
        'defensive_context': (
            'Investigators separate artifact review from live response. A saved snapshot can be studied without changing the machine that is still running, which is the distinction this practice question asks for. '
            'One identification field is a starting label. A report that stopped there would be unfinished, and the curriculum lists that mistake. '
            'This explanation does not acquire memory from the computer you are using, and it does not claim the fictional Windows value is evidence about that computer.'
        ),
        'not_permission': (
            'The example names the fictional snapshot lab-memory.raw and shows one prewritten identification row. '
            + _close('Volatility')
        ),
    },
    'wireshark': {
        'command_preview': 'tshark -r lab.pcap -c 2',
        'shell_command': True,
        'risk_class': 'saved_artifact',
        'practice': 'Which fictional computer sends the reply?',
        'tokens': ('tshark', '-r', 'lab.pcap', '-c', '2'),
        'lines': (
            '1  0.000  192.0.2.10 -> 192.0.2.20  TCP  connection request',
            '2  0.001  192.0.2.20 -> 192.0.2.10  TCP  reply',
        ),
        'mistakes': (
            'Capturing traffic on a network you do not administer.',
            'Treating a handshake as proof that a service is safe.',
        ),
        'purpose': (
            'Wireshark and its text interface, TShark, are used here to talk about a saved packet capture. A packet is one recorded network message. A capture file is a recording, not a live connection. '
            'The fixed example is "tshark -r lab.pcap -c 2". lab.pcap is fictional. No interface is selected, no packets are collected, and the tool was not started. '
            'The addresses in the story, 192.0.2.10 and 192.0.2.20, are documentation addresses in TEST-NET-1 192.0.2.0/24. They are not contacted.'
        ),
        'plains': (
            'tshark is the text interface of Wireshark. Here it is the first word of a fixed example. No interface is selected and TShark is not started.',
            '-r means "read a saved capture file" rather than listen to a live network. This lesson does not open a capture and does not collect packets.',
            'lab.pcap is the fictional recording named in the example. The letters pcap are a common label for a saved packet file. No such file is opened.',
            '-c means the example limits how many packets are displayed. It is a display limit inside the story. This page does not accept a different limit.',
            '2 means the fictional display stops after two packets. Those two packets are the prewritten lines below. They were not observed on a network.',
        ),
        'do_not_conclude': (
            'Do not conclude that a packet left your computer or arrived on your network. 192.0.2.0/24 is documentation space, not your network.',
            'Do not conclude that the reply proves a service is safe. The curriculum lists that mistake. A handshake in the fiction is not a safety verdict.',
            'Do not capture traffic on a network you do not administer. This lesson does not select an interface, and reading it is not permission to capture.',
        ),
        'how_to_read': (
            'Each simulated line has a count, a time, a direction arrow, the name TCP, and a short description. The arrow shows who sends that fictional packet. '
            'Line 1 is an observation that 192.0.2.10 sends a connection request to 192.0.2.20. Line 2 is an observation that 192.0.2.20 sends the reply back. '
            'TCP, in this lesson, is a set of rules for reliable conversations. The times 0.000 and 0.001 are story timestamps. Guessing which application answered, or that the exchange was safe, is not in the lines.'
        ),
        'observations': (
            'In the fiction, at time 0.000, 192.0.2.10 sends a TCP connection request to 192.0.2.20. Both addresses are in 192.0.2.0/24.',
            'In the fiction, at time 0.001, 192.0.2.20 sends the TCP reply to 192.0.2.10.',
        ),
        'guesses': (
            'It would be a guess to say a real service is listening, that the request left your computer, or that the network is safe. The curriculum says 192.0.2.0/24 is documentation space, not your network.',
            'It would be a guess to treat the reply as proof that a service is safe, or as proof of which application answered. The line only says "TCP reply", and the curriculum says this reply was not observed on a real network.',
        ),
        'better_answer': (
            '192.0.2.20 sends the reply. Line 2 of the simulated capture shows 192.0.2.20 -> 192.0.2.10. '
            'Those addresses are documentation addresses in TEST-NET-1 192.0.2.0/24. lab.pcap was not opened, and the reply was not observed on a real network.'
        ),
        'limits': (
            'Two fictional packets cannot show a whole conversation, a retransmission, or what the bytes of an application would have contained. The example stops at a request and a reply on purpose. '
            'A saved capture, even a real one, is a recording of the past. It is not the same as listening now. This lesson does not open lab.pcap, so it is not evidence about any network. '
            'The documentation addresses must not be contacted. Seeing them in a lesson is not a reason to send a packet there or anywhere else.'
        ),
        'defensive_context': (
            'Investigators prefer a saved capture with a known source when they are learning to read direction, time, and protocol names. The question "who sends the reply?" is answered by the arrow on line 2, not by guessing. '
            'A TCP handshake is a normal way to begin a reliable conversation in the story. It does not certify that a service is safe to use. '
            'Capturing on a network you do not administer is the mistake named in the curriculum. This explanation selects no interface and collects no packets.'
        ),
        'not_permission': (
            'The example reads the fictional capture lab.pcap and stops at two prewritten lines. It does not contact 192.0.2.10, 192.0.2.20, or any other address. '
            + _close('TShark or Wireshark')
        ),
    },
    'nmap': {
        'command_preview': 'nmap -sV 192.0.2.10',
        'shell_command': True,
        'risk_class': 'simulated_network_example',
        'practice': 'In this pretend result, which port offers remote login?',
        'tokens': ('nmap', '-sV', '192.0.2.10'),
        'lines': (
            'PORT   STATE SERVICE VERSION',
            '22/tcp open  ssh     OpenSSH (fictional version)',
        ),
        'mistakes': (
            'Scanning an address because it appeared in a lesson.',
            'Treating an open port as a confirmed vulnerability.',
        ),
        'purpose': (
            'Nmap, in a real authorized lab, can send probes to learn which numbered services appear to be listening. A port is a numbered service endpoint. '
            'This card does not do that. It is a simulated network example with a prewritten result. '
            'The fixed example is "nmap -sV 192.0.2.10". 192.0.2.10 is a documentation address in TEST-NET-1 192.0.2.0/24. It stands in for an authorized lab computer inside the story. It is not contacted, and the tool was not started.'
        ),
        'plains': (
            'nmap is the tool name. A real use of Nmap can send probes. This lesson does not send probes. The word is here so you can learn the shape of the example.',
            '-sV means the example is asking for a service version guess. A real request of that kind can send extra probes. None are sent here. A version guess is not a confirmed fact.',
            '192.0.2.10 is a documentation address in TEST-NET-1, the block 192.0.2.0/24. It stands in for an authorized lab computer in the story. This lesson does not contact that address or any other address.',
        ),
        'do_not_conclude': (
            'Do not conclude that a real computer has port 22 open. The row is invented, and the version is labeled fictional.',
            'Do not conclude that an open port is a confirmed vulnerability. The curriculum lists that mistake.',
            'Do not scan 192.0.2.10, or any other address, because it appeared in a lesson. The example is not permission to scan.',
        ),
        'how_to_read': (
            'The first simulated line names the columns PORT, STATE, SERVICE, and VERSION. Column names are not a result about your network. '
            'The second line is the only row. Read it as four cells: port 22/tcp, state open, service ssh, and a version string that the lesson marks as fictional. '
            'The observation is that invented row. SSH, in this lesson, means a remote-login service. Guessing that a real host is exposed, or that the open port is a vulnerability, adds claims the row does not make.'
        ),
        'observations': (
            'The first simulated line names four columns: PORT, STATE, SERVICE, and VERSION.',
            'The invented row shows 22/tcp as open, names the service ssh, and gives a version string marked as a fictional version.',
        ),
        'guesses': (
            'Reading the header as a scan of your network would be a guess. The line is only a set of column labels.',
            'A confirmed vulnerability, a real OpenSSH installation, or permission to log in would all be guesses. The curriculum says the version is invented and is not evidence about a real computer.',
        ),
        'better_answer': (
            'Port 22/tcp. The simulated row labels that port ssh, which this lesson calls a remote-login service. The version text is fictional. '
            'An open port in this invented table is not a confirmed vulnerability. 192.0.2.10 was not contacted, and the example is not permission to scan.'
        ),
        'limits': (
            'A version string, even in a real authorized result, is a guess built from replies. Banners can be wrong, edited, or incomplete. This lesson\'s version is fictional on purpose, so there is nothing to confirm. '
            'One open port does not describe the whole host, the exposure of a network, or a vulnerability. State "open" in a story means the invented table says open. '
            'A real probe would send traffic. It would need its own written authorization, a defined scope, a timeout, and a human emergency stop. None of those controls are armed here, and this page does not send traffic.'
        ),
        'defensive_context': (
            'Defenders look at an authorized service inventory to see which remote-login endpoints they expect. The teaching point in this row is the difference between "the table says ssh on 22/tcp" and "a vulnerability exists." '
            'The address is TEST-NET-1 so the lesson can show a host-shaped token without pointing at a network anyone should contact. Documentation space is still not a target. '
            'Scanning because an address appeared in training material is the mistake the curriculum names. This explanation does not scan.'
        ),
        'not_permission': (
            'The example shows one prewritten row for 192.0.2.10 inside TEST-NET-1 192.0.2.0/24. No probe is sent to that address or to any other address. '
            + _close('Nmap')
        ),
    },
}


def _levels_body(title):
    return (
        title + ' is read at three levels on this card. '
        'Beginner states the purpose and the parts of the fixed example. '
        'Intermediate reads the simulated lines, separates an observation in the fiction from a guess, and gives a better answer to the practice prompt. '
        'Advanced states limits, a defensive context, and why the example is not permission. '
        'Switching levels changes only that text. Typing x.x does not restart this card.'
    )


def _exercise_text(entry, study):
    return (
        'The practice prompt on this card is: ' + entry['practice'] + ' '
        'The intermediate level gives a better answer. That answer is study text. It is not a grade. '
        'Ungraded follow-up: ' + study['follow_up'] + ' '
        'A better follow-up answer: ' + study['follow_up_answer'] + ' '
        'There is no score.'
    )


# Point bodies must not contain the full curriculum preview. _study_points
# appends that preview from the card. A body that already names a preview
# fails closed instead of explaining two examples.
_STUDY = {
    'strings': {
        'follow_up': 'Which simulated line is only a filename-shaped clue?',
        'follow_up_answer': (
            'config.txt. Those characters are visible in the fiction. '
            'They do not prove a program opened a file by that name. sample.bin was not opened.'
        ),
        'point_bodies': {
            'what_and_why': (
                'GNU strings is a Binutils program that prints readable character sequences from a file. '
                'The manual says it is mainly useful for determining the contents of non-text files. '
                'It exists so a reviewer can see letters and sentences that were stored beside other bytes, without treating that text as a story of what a program did. '
                'This card teaches that limit on a fictional file name.'
            ),
            'problems_solved': (
                'Compiled files mix readable text with other bytes. Opening the file in an editor can hide that text or tempt someone to run the file. '
                'A printable-string listing is a way to see candidate sentences, names, and messages first. '
                'The problem this card solves is the beginner habit of treating one readable line as proof of behavior.'
            ),
            'when_to_use': (
                'Use this kind of look when the question is which readable characters a file might contain, and when the file will not be executed. '
                'Do not use it when the question is what a program did, which instruction used a sentence, or whether a file is safe to run. '
                'Do not use it as a reason to open an unknown sample. The curriculum mistake is running a sample because its text looked familiar.'
            ),
            'beginner_through_advanced': _levels_body('GNU strings'),
            'install_and_dependencies': (
                'The catalog id is strings. This page does not install GNU strings, Binutils, or any package. '
                'The lesson depends on the fictional name sample.bin, which is not a file on this computer. '
                'The manual describes how a particular build chooses a default scan. This note did not inspect a Kali package, so it records no version and no dependency list.'
            ),
            'syntax_and_flags': (
                'The tool token is strings. The manual syntax takes options and then one or more file names. '
                'The flag token -a means scan the whole file regardless of which sections it contains. '
                'The manual says that whole-file scan is normally the default, and that a build can instead default to initialized, loaded data sections. '
                'This lesson does not know which default a given build uses, and it does not set a minimum length. The manual default minimum, when no length option is given, is 4. '
                'The file token sample.bin is an invented name. The manual also lists -n for the minimum length, -e for the character encoding and -t for the offset radix; '
                'the advanced level describes those three, and this lesson does not use them. Other flags in the manual are outside this lesson.'
            ),
            'safe_examples': (
                'The safe example is the one fixed simulated preview on this card. sample.bin is fictional, and the two output lines are prewritten. '
                'The catalog row stores the same example text. Neither copy was executed. '
                'A second file name, a different flag, or a real sample would be a different example, and this page refuses that.'
            ),
            'internals': (
                'The manual says that for each file given, strings prints printable character sequences that are at least 4 characters long, or longer when a length option says so, and that are followed by an unprintable character. '
                'Sequences end at control characters such as newline, unless a whitespace option says otherwise. '
                'That is a scan of bytes in a file. It does not record which instruction referenced a sequence. '
                'The -a description says the scan covers the whole file rather than only selected sections. This card does not open a file, so none of that scan happens here.'
            ),
            'output_and_errors': (
                'Read the prewritten lines, not a terminal. '
                'Hello from the training lab is one invented readable line. '
                'config.txt is a second invented line. A filename shape is a clue that those characters occur, not proof a program opened a file. '
                'The label is SIMULATED OUTPUT - not executed. The manual was not used to produce these two lines. '
                'This lesson has no error text, because no file was missing and no tool was started.'
            ),
            'mistakes_and_troubleshooting': (
                'The curriculum names two mistakes: Treating a readable string as proof of what a program did. '
                'Running an unknown sample because its text looked familiar. '
                'The in-lesson check is to put each line next to its paired explanation and to mark anything about behavior as a guess. '
                'If the line looks familiar, stay on the card. There is no host troubleshooting step, because nothing was started.'
            ),
            'authorized_defensive_use': (
                'A defensive review of an unknown file can start with readable text because the file is not run. '
                'A filename or a sentence can suggest the next static question. It cannot close a case. '
                'This paragraph does not authorize anyone to run strings on a file they were not given permission to examine.'
            ),
            'legal_and_ethical': (
                'Readable text from a file you are not allowed to examine is still someone else\'s data. '
                'This card uses an invented file name so the lesson does not need a real binary. '
                'Do not run an unknown sample to test a hunch from the text. '
                'This paragraph is not legal advice and not a legal review.'
            ),
            'sources': (
                'Catalog documentation link: https://sourceware.org/binutils/docs/binutils/strings.html . '
                'That GNU strings manual was fetched on 2026-11-09 and read again on 2026-11-11. '
                'Claims above about printable sequences, the default minimum length of 4, and the whole-file scan come from that page. '
                'So do the advanced-level descriptions of -n (minimum length), -e (encoding letters s, S, b, l, B, L) and -t (offset radix o, x, d). '
                'The page was not copied into this repository.'
            ),
        },
    },
    'yara': {
        'follow_up': 'What verdict does the simulated match line refuse?',
        'follow_up_answer': (
            'It refuses a malware verdict. The line places the fictional rule name training_marker next to sample.bin. '
            'A match is not proof the file is harmful. sample.bin was not executed.'
        ),
        'point_bodies': {
            'what_and_why': (
                'YARA is a tool for describing files with textual or binary patterns. '
                'The welcome page says it is aimed at helping malware researchers identify and classify samples, and that a rule is a set of strings plus a boolean condition. '
                'A match means the condition held for those patterns. It is not, by itself, a statement that a file is malware. '
                'This card uses a fictional rule name so that limit can be practiced without a real rule file.'
            ),
            'problems_solved': (
                'Reviewers need a way to write down a pattern they can check again, instead of remembering a hunch. '
                'A named rule makes the pattern visible to another person. '
                'The problem this card solves is calling a file malware because one rule name appeared beside a file name.'
            ),
            'when_to_use': (
                'Use a rule match when the question is whether a written pattern occurs in a file that will not be executed. '
                'Do not use one match as a verdict, a family name, or a reason to run the file. '
                'Do not use this card to edit a rule. The application accepts no rule text. '
                'The command-line page says a target may be a file, a folder, or a process. This lesson names only the fictional file. It does not name a process or a folder.'
            ),
            'beginner_through_advanced': _levels_body('YARA'),
            'install_and_dependencies': (
                'The catalog id is yara. This page does not install YARA or a compiler toolchain. '
                'The lesson depends on the fictional names lab-rules.yar and sample.bin. Neither is a file here. '
                'The welcome page lists install notes for several systems. Those notes were not followed, and no package version was recorded.'
            ),
            'syntax_and_flags': (
                'The tool token is yara. The command-line page describes the form as options, then a rules file, then a target. '
                'This example has no option token. The rules token is lab-rules.yar, a fictional source-form name. '
                'The target token is sample.bin, the same invented file name as the strings lesson, and it is still not executed. '
                'The page says that from YARA 3.9 onward, compiled rules require an explicit compiled-rules flag, because compiled rules from an untrusted source can lead to code running on the computer that loads them. '
                'This example does not use that flag and does not load a rule file. Other options on that page are outside this lesson.'
            ),
            'safe_examples': (
                'The safe example is the one fixed simulated preview. Both file names are fictional, and the single output line is prewritten. '
                'The catalog row stores the same example text. Neither copy was executed. '
                'The welcome page shows a sample rule with a different name. That rule was not copied onto this card.'
            ),
            'internals': (
                'The welcome page says a rule has strings and a condition, and that a file containing a described pattern is reported under the rule name. '
                'The command-line page says the rules are applied to the target given last. '
                'A report of a rule name next to a file name is the match. It does not explain who wrote the bytes or what a program would do. '
                'This card does not compile or load lab-rules.yar, so no comparison runs.'
            ),
            'output_and_errors': (
                'There is one prewritten line: training_marker sample.bin. '
                'This lesson defines that pair as a match of the fictional rule against the fictional file. '
                'The line does not say the file is harmful. The label is SIMULATED OUTPUT - not executed. '
                'No warning text and no error text appear here, because no rule file was loaded.'
            ),
            'mistakes_and_troubleshooting': (
                'The curriculum names two mistakes: Calling a file malware because one rule matched. '
                'Editing the rule during this lesson and expecting the app to run it. '
                'The in-lesson check is to read the rule name and the file name as a pair, then refuse any verdict the line does not state. '
                'If you want to change the rule, stop. This page has nowhere to put rule text.'
            ),
            'authorized_defensive_use': (
                'Detection work uses a rule as a written hypothesis that another reviewer can check. '
                'One hit is a reason to look again at the static file, not a reason to run it. '
                'The fictional name training_marker can sound certain. The only fact on the card is the defined match. '
                'This paragraph does not authorize a scan of a real sample.'
            ),
            'legal_and_ethical': (
                'Matching patterns still requires a file you are allowed to examine. '
                'The command-line page warns that compiled rules from an untrusted source can run code on the computer that loads them. Do not load compiled rules you do not trust. This lesson loads none. '
                'A rule name is not a finding you may publish about a real file. '
                'This paragraph is not legal advice and not a legal review.'
            ),
            'sources': (
                'Catalog documentation link: https://yara.readthedocs.io/ . '
                'On 2026-11-09 this note also fetched https://yara.readthedocs.io/en/stable/ and https://yara.readthedocs.io/en/stable/commandline.html . '
                'The rule description comes from the welcome page. The rules-file-then-target form and the compiled-rules warning come from the command-line page. '
                'Those pages were not copied into this repository. The sample rule on the welcome page is not the fictional rule training_marker.'
            ),
        },
    },
    'binwalk': {
        'follow_up': 'Which word in the simulated hit stops it from being a confirmation?',
        'follow_up_answer': (
            'Possible. The simulated line says Possible PNG image at decimal 1024. '
            'Possible is not confirmed, and firmware-lab.bin was not opened or extracted.'
        ),
        'point_bodies': {
            'what_and_why': (
                'Binwalk is a firmware analysis tool. The README fetched for this note says it can identify, and optionally extract, files and data embedded inside other files, with firmware analysis as its primary focus. '
                'A signature hit answers a narrow question: do these bytes resemble a known pattern at some position. '
                'It does not answer whether a valid file is sitting there ready to extract or run.'
            ),
            'problems_solved': (
                'Firmware images are containers of many byte regions. A reviewer needs a first clue about where a familiar pattern might sit. '
                'The problem this card solves is reading the word possible as if it said confirmed, and then extracting or running the image.'
            ),
            'when_to_use': (
                'Use a signature listing when you are allowed to inspect a firmware image and the question is where a known pattern might occur. '
                'Do not use a hit as permission to extract, install, or execute firmware. '
                'The curriculum mistake is extracting or running firmware from a pattern match. This card has no extraction step.'
            ),
            'beginner_through_advanced': _levels_body('Binwalk'),
            'install_and_dependencies': (
                'The catalog id is binwalk. This page does not install Binwalk. '
                'The README names three routes: a container image, the Rust package manager, and compiling from source. This page does not follow those routes. '
                'No dependency list from those install pages was copied here, because those pages were not fetched. '
                'The lesson depends on the fictional name firmware-lab.bin, which is not opened.'
            ),
            'syntax_and_flags': (
                'The tool token is binwalk. The file token is firmware-lab.bin. '
                'The README shows a file-name form and points to a wiki and a help flag for further options. This lesson has no option token. '
                'Extraction is described as optional on the README. It is not part of this example. Other options are outside this lesson.'
            ),
            'safe_examples': (
                'The safe example is the one fixed simulated preview. firmware-lab.bin is fictional. '
                'The catalog row stores the same example text. Neither copy was executed. '
                'The README shows a different file name and a pictured result. That file name and that picture were not copied onto this card.'
            ),
            'internals': (
                'The README says Binwalk identifies embedded files and data, and that it can also use entropy analysis to help notice unknown compression or encryption. '
                'This card discusses only the identification idea: a recognizable pattern at a byte position. '
                'It does not describe the signature database, and it does not claim the prewritten hit was produced by that database. '
                'No image is opened, so no signature scan runs.'
            ),
            'output_and_errors': (
                'The first prewritten line is a header: DECIMAL  DESCRIPTION. A header names columns. It is not a finding. '
                'The second line is 1024     Possible PNG image. Keep the word Possible attached to the hit. Decimal 1024 is a position in the fiction, counted from the start of the fictional file. '
                'The label is SIMULATED OUTPUT - not executed. These lines were not read off the README picture. '
                'There is no error line, because the fictional file was not missing at a real path.'
            ),
            'mistakes_and_troubleshooting': (
                'The curriculum names two mistakes: Extracting or running firmware from a pattern match. '
                'Treating "possible" as "confirmed". '
                'The in-lesson check is to leave the word Possible in any sentence you write about the hit. '
                'If you want to carve bytes out of an image, stop. This card does not extract.'
            ),
            'authorized_defensive_use': (
                'Firmware review on a device image the reviewer is allowed to hold can start with signature clues and stay static. '
                'A possible image type is a place to look next, not a part to install. '
                'This paragraph does not authorize extraction or execution of firmware.'
            ),
            'legal_and_ethical': (
                'A firmware image can contain software the device maker did not license you to redistribute or to run. '
                'This card uses an invented name so no device image is required. '
                'Do not extract or execute firmware because a lesson used the word possible. '
                'This paragraph is not legal advice and not a legal review.'
            ),
            'sources': (
                'Catalog documentation link: https://github.com/ReFirmLabs/binwalk . '
                'On 2026-11-09 the repository HTML page did not include the README body. '
                'The README fetched from https://raw.githubusercontent.com/ReFirmLabs/binwalk/master/README.md describes Binwalk v3 and the identify-and-optionally-extract behavior. '
                'The pictured example on that README was not available as text and was not copied here. The pages were not stored in this repository.'
            ),
        },
    },
    'ghidra': {
        'follow_up': 'Why is the guessed comparison not a complete explanation of a program?',
        'follow_up_answer': (
            'The line is labeled guessed logic and only compares a length with eight. '
            'The lesson says that does not describe the whole program. No project was created, and the screen description did not start Ghidra.'
        ),
        'point_bodies': {
            'what_and_why': (
                'Ghidra is a software reverse engineering framework. The project README describes disassembly, decompilation, graphing, and scripting, and says it was built for analyzing compiled code. '
                'A decompiler view exists so an analyst can read a guess of what a function might do. '
                'That guess is a hypothesis. This card is a screen description of opening a fictional sample, not a shell command.'
            ),
            'problems_solved': (
                'Compiled programs are not stored as the source the author typed. Analysts need a readable hypothesis before they claim to understand a function. '
                'The problem this card solves is trusting a decompiler sentence, or running the sample to see if the guess was right.'
            ),
            'when_to_use': (
                'Use a decompiler walkthrough when the sample is one you are allowed to analyze offline and the question is what a function might be doing. '
                'Do not use the guess as a complete explanation. Do not run the sample to test it. '
                'This card does not start an analysis. The menu step is described and then not performed.'
            ),
            'beginner_through_advanced': _levels_body('Ghidra'),
            'install_and_dependencies': (
                'The catalog id is ghidra. This page does not install Ghidra or a JDK. '
                'The README checked on 2026-11-09 names JDK 25, 64-bit, a downloaded release archive, and a launcher script after extraction. '
                'This lesson does not download, extract, or launch anything. No project is created. '
                'The same README warns that some versions have known vulnerabilities and points readers at security advisories. This note did not review those advisories and records no version pin.'
            ),
            'syntax_and_flags': (
                'This example is not a shell command, so it has no flag token. '
                'The first token is opening a fictional sample. No sample is loaded. '
                'The second token is a new project that would group analysis files. None is created. '
                'The third token is select Auto Analyze, a described menu step. Ghidra is not started. '
                'The fetched README did not document those menu words. They remain lesson text. Other interface actions are outside this card.'
            ),
            'safe_examples': (
                'The safe example is the screen description on this card. It is not a shell command. '
                'The catalog row stores a similar screen sentence. Neither sentence starts Ghidra. '
                'The fictional function name and the guessed comparison are prewritten. A real project, a real sample, or a different menu path would be a different example, and this page does not perform one.'
            ),
            'internals': (
                'The README lists decompilation as one capability, beside disassembly and scripting, and says the framework can run interactively or in an automated mode. '
                'This note does not describe the decompiler algorithm. The fetched pages did not provide a step-by-step account of how a decompiler line is produced, so none is invented here. '
                'What the card does teach is the stance: decompiler text is a hypothesis and can be wrong. '
                'No project is created, so no analysis runs.'
            ),
            'output_and_errors': (
                'The first prewritten line is Fictional function: check_length. The function name is invented. '
                'The second line is Guessed logic: return input_length > 8; The comparison is part of the fiction. The lesson says it does not describe the whole program. '
                'An input length of nine would pass that fictional comparison, and that answer is still about the fiction. '
                'The label is SIMULATED OUTPUT - not executed. There is no error dialog, because Ghidra was not started.'
            ),
            'mistakes_and_troubleshooting': (
                'The curriculum names two mistakes: Trusting decompiler text without checking it. '
                'Running the sample to see if the guess was right. '
                'The in-lesson check is to keep the word guessed in your answer and to refuse any claim about a real function. '
                'There is no screen to troubleshoot. If the description and the guess disagree with a belief you brought in, the card wins, because nothing was loaded.'
            ),
            'authorized_defensive_use': (
                'Defenders analyze compiled code they are allowed to hold so they can explain a function without running it. '
                'A decompiler line can suggest a question to check against a listing. This card has no listing. '
                'This paragraph does not authorize a Ghidra project or a sample run.'
            ),
            'legal_and_ethical': (
                'Reverse engineering a program can be restricted by the license and by the law that applies to you. This card does not decide that question. '
                'The project README tells readers to review security advisories before using a version, because some versions have known vulnerabilities. This lesson does not install a version and does not review those advisories. '
                'Do not run a sample to test a decompiler guess. '
                'This paragraph is not legal advice and not a legal review.'
            ),
            'sources': (
                'Catalog documentation link: https://ghidra-sre.org/ . '
                'On 2026-11-09 that URL redirected to https://github.com/NationalSecurityAgency/ghidra . '
                'The framework description, the JDK 25 note, the launcher note, and the security warning come from that README. '
                'A fetch of https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md returned no document body, so the Auto Analyze step is not attributed to that file. '
                'The pages were not copied into this repository.'
            ),
        },
    },
    'volatility': {
        'follow_up': 'Does the simulated system line describe the computer you are using?',
        'follow_up_answer': (
            'No. The line says Windows (fictional lab snapshot). '
            'The lesson treats that as a saved snapshot in the fiction. lab-memory.raw was not opened, and the memory of this computer was not read.'
        ),
        'point_bodies': {
            'what_and_why': (
                'Volatility 3 is an open-source memory forensics framework. The documentation index uses those words. '
                'It exists so an investigator can ask structured questions of a memory image, such as what operating system the image appears to be, without treating the analyst computer as the subject. '
                'This card is about that difference: a saved snapshot in a story, versus changing a live computer.'
            ),
            'problems_solved': (
                'Memory holds information programs were using at the time a snapshot was taken. A live computer keeps changing. '
                'A framework that reads an image lets the reviewer ask a small question of a copy. '
                'The problem this card solves is assuming a memory example changes the live system, or treating one info field as a full investigation.'
            ),
            'when_to_use': (
                'Use a memory-image question when you have a snapshot you are allowed to read and the question fits one plugin. '
                'Do not use it when you would be reading the memory of a live computer you were not asked to examine. '
                'Do not stop an investigation on one field. This card has one fictional system line and then stops.'
            ),
            'beginner_through_advanced': _levels_body('Volatility 3'),
            'install_and_dependencies': (
                'The catalog id is volatility. This page does not install Volatility 3 or its language runtime. '
                'The curriculum token says installations can use a different launcher name than the lesson word. '
                'The pages fetched for this note did not document that launcher spelling, so this paragraph does not claim every install uses it. '
                'No symbol-table package and no image format were verified. The lesson depends on the fictional name lab-memory.raw, which is not opened.'
            ),
            'syntax_and_flags': (
                'The launcher token in the lesson is vol. The file flag token is -f. The fictional snapshot token is lab-memory.raw. The plugin token is windows.info. '
                'The basics page describes plugins and a configuration tree. It does not, in the page fetched here, print this four-token line. '
                'The API index lists a plugin module volatility3.plugins.windows.info. That supports the lesson using the name windows.info. It does not document the column layout. '
                'Other plugins named on the Windows tutorial, such as process listings, are outside this card.'
            ),
            'safe_examples': (
                'The safe example is the one fixed simulated preview. lab-memory.raw is fictional, and the output lines are prewritten. '
                'The catalog row stores the same example text. Neither copy was executed. '
                'A real memory image, a different plugin, or a live memory read would be a different example. This page refuses that.'
            ),
            'internals': (
                'The basics page says Volatility splits analysis into memory layers, templates and objects, and symbol tables, held in a context. '
                'A plugin asks for configuration and returns a TreeGrid. Automagic can take a raw memory image and prepare a translation layer and a symbol table so the plugin does not have to name every detail. '
                'The same page says Volatility 3 reads object data when the object is constructed and does not keep re-reading it the way the older version did for live memory. '
                'This card does not build a context and does not open an image. The internals sentences are a reading of that page, not a trace of a run.'
            ),
            'output_and_errors': (
                'The first prewritten line is Field                 Value. Those are column labels in the fiction. '
                'The second line is Detected system       Windows (fictional lab snapshot). The lesson says this describes a saved snapshot, not the computer you are using. '
                'The label is SIMULATED OUTPUT - not executed. A page that lists windows.info columns was not retrieved, so these cells are not claimed to match a documented table. '
                'There is no error line. A missing image or a missing symbol table cannot appear, because no file was opened.'
            ),
            'mistakes_and_troubleshooting': (
                'The curriculum names two mistakes: Assuming a memory tool always changes the live system. '
                'Treating one info field as a full investigation. '
                'The in-lesson check is to answer whether the example reads a saved snapshot or changes a live computer, using only the prewritten line. '
                'The answer on this card is a saved snapshot in the fiction. There is no host memory problem to troubleshoot.'
            ),
            'authorized_defensive_use': (
                'Incident responders read memory images they are allowed to hold when they need artifacts from a past moment. '
                'One system field can orient the next plugin. It is not the investigation. '
                'This paragraph does not authorize reading the memory of this computer or of any other live machine.'
            ),
            'legal_and_ethical': (
                'A memory image can contain passwords, messages, and other private data from the machine that was copied. '
                'This card uses an invented snapshot name so no image is required. '
                'Do not point a memory tool at a live computer because a lesson showed a snapshot command. '
                'This paragraph is not legal advice and not a legal review.'
            ),
            'sources': (
                'Catalog documentation link: https://volatility3.readthedocs.io/ . '
                'On 2026-11-09 the documentation index was fetched, and https://volatility3.readthedocs.io/en/latest/basics.html was fetched. '
                'The framework description and the Windows tutorial list come from the index. The layer, plugin, TreeGrid, and automagic description comes from the basics page. '
                'The API index on that site lists volatility3.plugins.windows.info. '
                'https://volatility3.readthedocs.io/en/latest/getting-started.html returned 404, so no command-line chapter was taken from it. '
                'These pages were not copied into this repository.'
            ),
        },
    },
    'wireshark': {
        'follow_up': 'Why is the fictional reply not evidence about a real network?',
        'follow_up_answer': (
            'The lines are prewritten. 192.0.2.20 sends the reply to 192.0.2.10 only inside the story. '
            'Both addresses are in TEST-NET-1, 192.0.2.0/24. lab.pcap was not opened, and no packet was collected.'
        ),
        'point_bodies': {
            'what_and_why': (
                'TShark is the text interface of Wireshark. The manual calls TShark a network protocol analyzer that can capture packet data from a live network or read packets from a previously saved capture file. '
                'It exists so a person can inspect a recording of packets. '
                'This card uses the read-a-file form, on a fictional capture, so the lesson can name who sends a reply in the story without collecting packets.'
            ),
            'problems_solved': (
                'Packet bytes are hard to read without a decoder. A summary line can show direction and a protocol name. '
                'The problem this card solves is treating a saved handshake as proof a service is safe, or capturing a network you do not administer.'
            ),
            'when_to_use': (
                'Use the read-a-file form when you have a capture you are allowed to open and the question is what the saved packets show. '
                'Do not use the no-option form as a lesson. The manual says that with no options TShark captures from the first available interface. This card is not that form. '
                'Do not capture on a network you do not administer. That is a curriculum mistake. This lesson selects no interface.'
            ),
            'beginner_through_advanced': _levels_body('Wireshark / TShark'),
            'install_and_dependencies': (
                'The catalog id is wireshark. This page does not install Wireshark, TShark, or a capture library. '
                'The manual says compressed-file support depends on libraries that were present at build time, including zlib for gzip. '
                'lab.pcap is fictional and was not opened, so this note does not claim it is compressed and records no build. '
                'No package version was verified.'
            ),
            'syntax_and_flags': (
                'The tool token is tshark. The flag token -r means read a saved capture file. The manual says the file format is detected and does not have to use a particular extension. '
                'The file token is lab.pcap, a fictional name. The flag token -c sets the maximum number of packets to read. '
                'The manual says that when reading a capture file, -c counts packets including any that would not pass a display filter. This lesson has no display filter. '
                'The count token is 2. '
                'The catalog row stores a different unexecuted string, tshark -r lab.pcap -c 10. The teaching text is pinned to the count 2, not to the catalog count. '
                'Other manual options are outside this lesson.'
            ),
            'safe_examples': (
                'The safe example is the one fixed simulated preview: a fictional capture, a read flag, and a count of two. '
                'The two packet lines are prewritten. No interface is selected and no packets are collected. '
                'The catalog example uses the same fictional file and a count of 10. That string is also unexecuted. It is not the pinned example. '
                'A live interface, a different address, or a real capture would be a different example, and this page refuses that.'
            ),
            'internals': (
                'The manual says that with -r, TShark reads packets from the named file and displays a summary line for each packet read, in the same family of capture files Wireshark supports. '
                'Packet capture, when it happens, uses the pcap library. This lesson does not capture. '
                'A summary line is a decoding of saved bytes. It is not the application payload written out in full, and this card stops at two fictional lines on purpose. '
                'lab.pcap is not opened, so no file is read and no summary is decoded from bytes.'
            ),
            'output_and_errors': (
                'The first prewritten line is 1  0.000  192.0.2.10 -> 192.0.2.20  TCP  connection request. In the fiction the first computer sends the request. '
                'The second line is 2  0.001  192.0.2.20 -> 192.0.2.10  TCP  reply. In the fiction the second computer sends the reply. '
                'Both addresses are documentation addresses in TEST-NET-1, the block 192.0.2.0/24. RFC 5737 says that block is reserved for documentation and that those addresses should not appear on the public Internet. '
                'The label is SIMULATED OUTPUT - not executed. These lines were not printed by TShark. There is no error line, because no capture file was missing and no interface was selected.'
            ),
            'mistakes_and_troubleshooting': (
                'The curriculum names two mistakes: Capturing traffic on a network you do not administer. '
                'Treating a handshake as proof that a service is safe. '
                'The in-lesson check is to answer which fictional computer sends the reply by reading the arrow on the second line. '
                'If you are about to choose a network interface, stop. This card collects nothing, so there is no capture error to troubleshoot.'
            ),
            'authorized_defensive_use': (
                'Defenders learn direction, time, and protocol names from a saved capture whose source they can name. '
                'A TCP handshake in a story is a normal start of a reliable conversation in that story. It does not certify that a service is safe. '
                'This paragraph does not authorize a capture.'
            ),
            'legal_and_ethical': (
                'Packets can contain other people\'s communications. Capturing a network you do not administer is outside this lesson and can be unlawful. '
                'The addresses on the card are TEST-NET-1 documentation space from RFC 5737. They are not a target. '
                'Do not contact them, and do not collect packets because they appeared here. '
                'This paragraph is not legal advice and not a legal review.'
            ),
            'sources': (
                'Catalog documentation link: https://www.wireshark.org/docs/ . '
                'On 2026-11-09 this note fetched the tshark manual at https://www.wireshark.org/docs/man-pages/tshark.html . '
                'The description of reading a file with -r, the no-option capture behavior, and the -c packet maximum come from that manual. '
                'The catalog docs index page was not fetched as its own document. '
                'RFC 5737 was fetched at https://www.rfc-editor.org/rfc/rfc5737 for the documentation address block. '
                'Those pages were not copied into this repository.'
            ),
        },
    },
    'nmap': {
        'follow_up': 'Why is the fictional version cell not a confirmed vulnerability?',
        'follow_up_answer': (
            'The row is invented and the version text says fictional version. Port 22/tcp is labeled ssh in the story. '
            'An open port in that table is not a vulnerability finding. 192.0.2.10 was not contacted.'
        ),
        'point_bodies': {
            'what_and_why': (
                'The Nmap reference guide describes Nmap as an open source tool for network exploration and security auditing. '
                'It was designed to scan networks and also works against single hosts. Administrators use that kind of result for inventory and for seeing which services appear to be offered. '
                'This card does not scan. It teaches how to read one prewritten row, and why that row is not permission to probe any computer.'
            ),
            'problems_solved': (
                'A host can offer many numbered services. An inventory that names a port, a state, a service guess, and a version guess is one way to talk about what a scan reported. '
                'The problem this card solves is reading an open port as a confirmed vulnerability, or scanning an address because a lesson printed it.'
            ),
            'when_to_use': (
                'A real version probe belongs only on a host the operator is allowed to test, with a written scope, a timeout, and a human stop. None of those are armed here. '
                'Do not use this card as a reason to scan. The address is documentation space, not a target. '
                'Do not use an open port in a story as a vulnerability finding. That is a curriculum mistake.'
            ),
            'beginner_through_advanced': _levels_body('Nmap'),
            'install_and_dependencies': (
                'The catalog id is nmap. This page does not install Nmap. '
                'The legal notices say Nmap should not be installed with special privileges. This page does not install it at all. '
                'The version-detection section mentions a probe database and optional TLS support when Nmap is built with that library. '
                'No build, package version, or dependency list was verified. The lesson depends on the documentation address 192.0.2.10, which is not contacted.'
            ),
            'syntax_and_flags': (
                'The tool token is nmap. The flag token -sV is the version-detection option. '
                'The version-detection section says -sV enables version detection, and that after ports are discovered the feature sends probes and compares replies with a probe database. '
                'The same section says a service guess from a port number alone is not something to bet security on, because services can listen on unexpected ports. '
                'The host token is 192.0.2.10, inside TEST-NET-1 192.0.2.0/24. '
                'The catalog row stores a different unexecuted string, nmap --help. This teaching text is pinned to the version-detection example, not to the help string. '
                'The section documents further version-detection controls. This lesson does not use them. A representative scan printed on the reference guide uses a different command and a different address. That scan is not this example and is not copied here.'
            ),
            'safe_examples': (
                'The safe example is the one fixed simulated preview. It names a documentation address and asks, in the story, for a version guess. '
                'No probe is sent. The result row is prewritten, and the version cell is labeled fictional. '
                'The catalog example is the help string named above. It was not executed either. '
                'Any other address, any other flag, or a real host would be a different example. This page refuses that.'
            ),
            'internals': (
                'The reference guide says Nmap uses raw IP packets, in a real scan, to learn about hosts and services. This lesson sends no packet. '
                'The version-detection section says the feature runs after ports are found, sends probes, and matches replies. It can report a protocol, an application name, a version, and sometimes further details. Most services do not provide every detail. '
                'A version string is a match against replies, and replies can be incomplete. The version on this card is fictional on purpose, so there is nothing to confirm. '
                'No probe is sent, so the probe database is not consulted.'
            ),
            'output_and_errors': (
                'The first prewritten line is PORT   STATE SERVICE VERSION. Those are column labels, not a result about your network. '
                'The second line is 22/tcp open  ssh     OpenSSH (fictional version). The lesson calls ssh a remote-login service in this story. The version words say the version is fictional. '
                'State open in the story means the invented table says open. It does not mean a vulnerability was confirmed. '
                'The label is SIMULATED OUTPUT - not executed. There is no error line and no timeout line, because no probe was sent. '
                '192.0.2.10 was not contacted.'
            ),
            'mistakes_and_troubleshooting': (
                'The curriculum names two mistakes: Scanning an address because it appeared in a lesson. '
                'Treating an open port as a confirmed vulnerability. '
                'The in-lesson check is to name the port the story labels as remote login, then say the version is fictional and the address was not contacted. '
                'If you are about to type the address into a scanner, stop. There is no scan error to troubleshoot, because nothing was sent.'
            ),
            'authorized_defensive_use': (
                'Defenders compare an authorized service inventory with the remote-login endpoints they expect. '
                'The teaching point in the prewritten row is the difference between a table that says ssh on 22/tcp and a claim that a vulnerability exists. '
                'This paragraph does not authorize a scan. A real inventory would need its own written scope.'
            ),
            'legal_and_ethical': (
                'The Nmap legal notices say it is often advisable to request permission before even a light scan, because a scan can upset administrators and because Nmap has occasionally crashed systems. '
                'They say Nmap should never be run against mission-critical systems unless the operator is prepared for downtime, and they disclaim warranty. '
                'They also say Nmap should not be installed with special privileges. '
                'RFC 5737 reserves 192.0.2.0/24 as TEST-NET-1 for documentation and says those addresses should not appear on the public Internet. This lesson does not contact 192.0.2.10. '
                'The curriculum prerequisite is unchanged: testing a real host needs its own written authorization. '
                'This paragraph is not legal advice and not a legal review.'
            ),
            'sources': (
                'Catalog documentation link: https://nmap.org/book/man.html . '
                'On 2026-11-09 this note fetched that reference guide, https://nmap.org/book/man-version-detection.html , and https://nmap.org/book/man-legal.html . '
                'The description of Nmap comes from the reference guide. The -sV behavior comes from the version-detection section. The permission and crash warnings come from the legal notices. '
                'RFC 5737 was fetched at https://www.rfc-editor.org/rfc/rfc5737 . '
                'A representative scan on the reference guide was not copied and was not run. These pages were not stored in this repository.'
            ),
        },
    },
}


def _study_points(entry):
    tool_id = entry['id']
    study = _STUDY[tool_id]
    preview = entry['command_preview']
    others = [item['command_preview'] for item in TRACK if item['id'] != tool_id]
    bodies = dict(study['point_bodies'])
    bodies['exercises'] = _exercise_text(entry, study)
    expected = tuple(point_id for point_id, _title in STUDY_POINT_ORDER)
    if set(bodies) != set(expected):
        raise ValueError(tool_id + ': study points do not match the fourteen teaching points')
    docs = tool_card(tool_id)['docs']
    points = []
    for point_id, title in STUDY_POINT_ORDER:
        body = bodies[point_id].strip()
        if not body:
            raise ValueError(tool_id + ': empty study point ' + point_id)
        if preview in body:
            raise ValueError(tool_id + ': study point ' + point_id + ' must leave the fixed example to the curriculum pin')
        for other in others:
            if other in body:
                raise ValueError(tool_id + ': study point ' + point_id + ' names another lesson example')
        if point_id == 'output_and_errors':
            for line, _meaning in entry['lines']:
                if line not in body:
                    raise ValueError(tool_id + ': output study point is not pinned to a simulated line')
        if point_id == 'mistakes_and_troubleshooting':
            for mistake in entry['mistakes']:
                if mistake not in body:
                    raise ValueError(tool_id + ': troubleshooting study point dropped a curriculum mistake')
        if point_id == 'sources' and docs not in body:
            raise ValueError(tool_id + ': sources study point is not pinned to the catalog documentation link')
        if point_id == 'install_and_dependencies' and 'does not install' not in body:
            raise ValueError(tool_id + ': install study point must say this page does not install the tool')
        if point_id == 'legal_and_ethical' and 'not legal advice' not in body:
            raise ValueError(tool_id + ': legal study point must stay short of a legal opinion')
        if point_id == 'safe_examples' and entry['shell_command'] is False and 'screen description' not in body:
            raise ValueError(tool_id + ': the screen description must stay a screen description')
        if point_id == 'exercises':
            if entry['practice'] not in body or study['follow_up'] not in body or study['follow_up_answer'] not in body:
                raise ValueError(tool_id + ': exercise study point drifted from the practice prompt')
            if 'no score' not in body:
                raise ValueError(tool_id + ': exercise study point must stay ungraded')
        text = body + ' The fixed example remains "' + preview + '". The tool was not started.'
        if point_id == 'syntax_and_flags':
            for token, _meaning in entry['tokens']:
                if token not in text:
                    raise ValueError(tool_id + ': syntax study point dropped an example token')
        gap = STUDY_GAPS[point_id]
        if not gap:
            raise ValueError(tool_id + ': missing still-missing line for ' + point_id)
        points.append({
            'id': point_id,
            'title': title,
            'text': text,
            'still_missing': gap,
        })
    return points


def _bind(entry, note):
    tool_id = entry['id']
    if entry['command_preview'] != note['command_preview']:
        raise ValueError(tool_id + ': teaching text is pinned to a different example than the curriculum')
    if entry['shell_command'] != note['shell_command']:
        raise ValueError(tool_id + ': teaching text does not match the curriculum example shape')
    if entry['risk_class'] != note['risk_class']:
        raise ValueError(tool_id + ': teaching text does not match the curriculum risk class')
    if entry['practice'] != note['practice']:
        raise ValueError(tool_id + ': teaching text is pinned to a different practice question')
    if tuple(token for token, _meaning in entry['tokens']) != tuple(note['tokens']):
        raise ValueError(tool_id + ': teaching text does not match the curriculum example parts')
    if tuple(line for line, _meaning in entry['lines']) != tuple(note['lines']):
        raise ValueError(tool_id + ': teaching text does not match the curriculum simulated lines')
    if tuple(entry['mistakes']) != tuple(note['mistakes']):
        raise ValueError(tool_id + ': teaching text does not match the curriculum mistakes')
    if len(note['plains']) != len(entry['tokens']):
        raise ValueError(tool_id + ': each example part needs one plain-language explanation')
    if len(note['observations']) != len(entry['lines']) or len(note['guesses']) != len(entry['lines']):
        raise ValueError(tool_id + ': each simulated line needs one observation and one guess')


def _check_bindings():
    ids = tuple(entry['id'] for entry in TRACK)
    if ids != ('strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap'):
        raise RuntimeError('Teaching text is locked to the seven-tool simulated track')
    if set(_NOTES) != set(ids):
        raise RuntimeError('Teaching notes do not match the simulated track')
    if set(_STUDY) != set(ids):
        raise RuntimeError('Study points do not match the simulated track')
    for entry in TRACK:
        _bind(entry, _NOTES[entry['id']])
        _study_points(entry)


def _level(body):
    level = _flags()
    level.update(body)
    return level


def _payload(entry):
    note = _NOTES[entry['id']]
    _bind(entry, note)
    parts = [
        {'token': token, 'curriculum_meaning': meaning, 'plain_language': plain}
        for (token, meaning), plain in zip(entry['tokens'], note['plains'])
    ]
    readings = [
        {
            'line': line,
            'curriculum_explanation': meaning,
            'observation': observation,
            'guess': guess,
        }
        for (line, meaning), observation, guess in zip(entry['lines'], note['observations'], note['guesses'])
    ]
    payload = _flags()
    payload.update({
        'id': entry['id'],
        'catalog_id': entry['catalog_id'],
        'title': entry['title'],
        'order': entry['order'],
        'objective': entry['objective'],
        'prerequisites': list(entry['prerequisites']),
        'risk_class': entry['risk_class'],
        'label': 'TEACHING TEXT - not executed',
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
        'mistakes': list(entry['mistakes']),
        'practice': {
            'prompt': entry['practice'],
            'better_answer': note['better_answer'],
            'follow_up': _STUDY[entry['id']]['follow_up'],
            'follow_up_answer': _STUDY[entry['id']]['follow_up_answer'],
        },
        'study_points': _study_points(entry),
        'levels': {
            'beginner': _level({
                'continue_at': 'intermediate',
                'reading_order': list(_READING_ORDER),
                'purpose': note['purpose'],
                'parts': parts,
                'do_not_conclude': list(note['do_not_conclude']),
            }),
            'intermediate': _level({
                'continue_at': 'advanced',
                'how_to_read': note['how_to_read'],
                'line_readings': readings,
                'practice_prompt': entry['practice'],
                'better_answer': note['better_answer'],
            }),
            'advanced': _level({
                'continue_at': None,
                **({'options': note['options']} if 'options' in note else {}),
                'limits': note['limits'],
                'defensive_context': note['defensive_context'],
                'not_permission': note['not_permission'],
            }),
        },
        'notices': list(_NOTICES),
    })
    return payload


def explanation(tool_id):
    """Return teaching text for one fixed curriculum id, or None.

    The only accepted values are the seven catalog ids on the simulated track.
    A command line, a target, or any other value returns None. Nothing is executed.
    """
    if not isinstance(tool_id, str):
        return None
    entry = BY_ID.get(tool_id)
    if entry is None:
        return None
    return _payload(entry)


def index_payload():
    """List the seven lessons and the safety flags. No command is accepted."""
    payload = _flags()
    payload['tools'] = [
        {
            'id': entry['id'],
            'title': entry['title'],
            'order': entry['order'],
            'levels': list(LEVELS),
            'command_preview': entry['command_preview'],
            'execution_enabled': False,
            'simulation': True,
        }
        for entry in TRACK
    ]
    return payload


def all_explanations():
    """Return the seven teaching payloads in curriculum order."""
    return [_payload(entry) for entry in TRACK]


_check_bindings()
