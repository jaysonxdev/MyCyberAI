"""Curriculum architecture for the Kali Learning Academy (Phase 8A).

Defines structured learning paths across 10 security domains with progressive
depths (Beginner, Intermediate, Advanced), safe worked examples, common mistakes,
evidence-based quizzes, and prerequisite tracking.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class WorkedExample(BaseModel):
    title: str
    description: str
    command: str
    simulated_output: str
    explanation: str


class PracticeQuestion(BaseModel):
    id: str
    question: str
    hint: str
    model_answer: str


class QuizQuestion(BaseModel):
    id: str
    question: str
    options: List[str]
    correct_index: int
    explanation: str
    competency_tag: str


class Lesson(BaseModel):
    id: str
    path_id: str
    order: int
    title: str
    summary: str
    learning_objectives: List[str]
    prerequisites: List[str] = Field(default_factory=list)
    beginner_explanation: str
    intermediate_explanation: str
    advanced_explanation: str
    simplification_levels: List[str] = Field(default_factory=list)
    worked_examples: List[WorkedExample] = Field(default_factory=list)
    common_mistakes: List[str] = Field(default_factory=list)
    practice_questions: List[PracticeQuestion] = Field(default_factory=list)
    quiz: List[QuizQuestion] = Field(default_factory=list)
    suggested_next_lesson: Optional[str] = None
    lab_fixture_id: Optional[str] = None


class LearningPath(BaseModel):
    id: str
    title: str
    description: str
    icon: str
    lessons: List[Lesson] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Curriculum Data Definition (10 Core Security Domains)
# ---------------------------------------------------------------------------

CURRICULUM_PATHS: Dict[str, LearningPath] = {
    "linux_fundamentals": LearningPath(
        id="linux_fundamentals",
        title="Linux Fundamentals & Terminal Navigation",
        description="Master the Linux shell, core commands, directory hierarchy, and terminal navigation.",
        icon="terminal",
        lessons=[
            Lesson(
                id="linux_shell_and_navigation",
                path_id="linux_fundamentals",
                order=1,
                title="Terminal Navigation and Shell Commands",
                summary="Understand the command line interface, current working directory, relative vs absolute paths, and listing contents.",
                learning_objectives=[
                    "Distinguish between standard shell prompts and privileged root prompts.",
                    "Execute pwd to locate the current working directory.",
                    "Navigate the filesystem using cd with absolute and relative paths.",
                    "List directory contents and hidden files using ls with common flags.",
                ],
                prerequisites=[],
                beginner_explanation=(
                    "The terminal is a text-based conversational interface with the computer operating system. "
                    "Instead of clicking folders on a desktop, you type precise commands. When you open a terminal, "
                    "you start in a specific folder called your 'working directory'. The `pwd` command prints this location. "
                    "To see what files are inside, you type `ls`. To move to another folder, you use `cd` followed by the destination."
                ),
                intermediate_explanation=(
                    "Linux organizes everything under a single unified root filesystem (`/`). "
                    "Paths can be absolute (beginning with `/`, such as `/var/log`) or relative (evaluated from the current directory, such as `../bin`). "
                    "The shell uses standard tokens: `.` represents the current directory, `..` represents the parent directory, and `~` represents the user's home directory. "
                    "Command flags modify behavior: `ls -la` lists all entries including hidden files (starting with `.`) with detailed permissions, owner, size, and timestamp."
                ),
                advanced_explanation=(
                    "In Linux kernel semantics, process execution relies on the working directory attribute (`cwd`) maintained in the process control block. "
                    "System calls such as `chdir(2)` and `getcwd(3)` operate directly on inode structures. "
                    "Directory entries (dentries) link human-readable filenames to filesystem inodes. "
                    "Security professionals inspect filesystem layouts to understand default installation paths, identify world-writable sticky-bit locations like `/tmp`, and locate sensitive configuration files in `/etc`."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): Think of the terminal like a GPS navigation app. `pwd` tells you your current GPS coordinate, `ls` looks out the window to see what buildings are nearby, and `cd` drives you to a new street address.",
                    "Level 2 (Decomposition): Run `pwd` to see where you are. Run `ls -l` to see what is there. Run `cd <folder>` to move into that folder. Run `cd ..` to back up one folder.",
                    "Level 3 (Minimal mental model): Terminal = text file browser. `pwd` = where am I? `ls` = what is here? `cd` = go there.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Finding current path and inspecting directory contents",
                        description="Check current location, list files with hidden entries, and move to documentation.",
                        command="pwd && ls -la && cd /usr/share/doc && pwd",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "/home/student\n"
                            "total 24\n"
                            "drwxr-xr-x 4 student student 4096 Nov 14 09:00 .\n"
                            "drwxr-xr-x 3 root    root    4096 Nov 14 08:30 ..\n"
                            "-rw-r--r-- 1 student student  220 Nov 14 08:30 .bash_logout\n"
                            "-rw-r--r-- 1 student student 3526 Nov 14 08:30 .bashrc\n"
                            "-rw-r--r-- 1 student student  807 Nov 14 08:30 .profile\n"
                            "drwxr-xr-x 2 student student 4096 Nov 14 09:00 notes\n"
                            "/usr/share/doc"
                        ),
                        explanation="`pwd` prints `/home/student`. `ls -la` shows hidden dotfiles (`.bashrc`) and permissions. `cd /usr/share/doc` changes directory using an absolute path.",
                    )
                ],
                common_mistakes=[
                    "Confusing absolute paths (`/etc/passwd`) with relative paths (`etc/passwd`), which fails if you are not currently in `/`.",
                    "Forgetting that Linux filenames are strictly case-sensitive (`Notes` is not `notes`).",
                    "Assuming hidden files starting with `.` are encrypted or secure; they are merely concealed from plain `ls`.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_lin_1",
                        question="If you are in `/home/student/notes` and type `cd ..`, what directory will you be in?",
                        hint="The `..` symbol always refers to the immediate parent folder.",
                        model_answer="/home/student",
                    ),
                    PracticeQuestion(
                        id="pq_lin_2",
                        question="Which flag causes `ls` to display hidden files and detailed metadata?",
                        hint="Combine the flag for all entries and the flag for long-listing format.",
                        model_answer="-la (or -l -a)",
                    ),
                ],
                quiz=[
                    QuizQuestion(
                        id="q_lin_1",
                        question="What does the leading slash `/` represent in the path `/etc/shadow`?",
                        options=[
                            "The root of the entire Linux filesystem hierarchy",
                            "The root user's personal home directory (/root)",
                            "A relative path pointer to the current folder",
                            "A command substitution escape sequence",
                        ],
                        correct_index=0,
                        explanation="The single leading slash `/` designates the root directory of the entire filesystem hierarchy. In contrast, `/root` is the specific home directory of the root superuser.",
                        competency_tag="linux_filesystem_paths",
                    ),
                    QuizQuestion(
                        id="q_lin_2",
                        question="Why are dotfiles (like `.bashrc`) hidden from a standard `ls` command?",
                        options=[
                            "They are encrypted by the operating system kernel",
                            "It is a visual convention to keep routine configuration files from cluttering everyday listings",
                            "Only users with sudo privileges can read their filenames",
                            "They are executable scripts that run in the background",
                        ],
                        correct_index=1,
                        explanation="In UNIX and Linux, prefixing a filename with a dot is simply a display convention to keep configuration files hidden during routine navigation. They are regular files with standard permissions.",
                        competency_tag="linux_directory_conventions",
                    ),
                ],
                suggested_next_lesson="linux_file_manipulation",
                lab_fixture_id="lab_linux_nav_whoami",
            ),
            Lesson(
                id="linux_file_manipulation",
                path_id="linux_fundamentals",
                order=2,
                title="File Viewing, Creation, and Text Manipulation",
                summary="Create, copy, move, view, and inspect files using cat, head, tail, grep, and touch.",
                learning_objectives=[
                    "Create empty files with touch and view full contents with cat.",
                    "Inspect large log files safely using head, tail, and less without loading entire files into memory.",
                    "Filter textual output and search patterns using grep.",
                ],
                prerequisites=["linux_shell_and_navigation"],
                beginner_explanation=(
                    "In Linux, everything is treated as a stream of bytes or a file. "
                    "To create a new empty file, use `touch filename.txt`. "
                    "To print the entire contents of a file on the screen, use `cat filename.txt`. "
                    "When files are hundreds of lines long, `cat` can overwhelm your screen; instead, `head` views the beginning, "
                    "`tail` views the end, and `grep` searches for specific words."
                ),
                intermediate_explanation=(
                    "Security analysis frequently involves inspecting high-volume log files. "
                    "The `tail -n 20 -f /var/log/auth.log` command streams live updates to auth events. "
                    "The `grep` utility searches lines matching regular expressions. Combining commands with the pipe operator (`|`) "
                    "allows modular stream processing: e.g., `cat /etc/passwd | grep -v 'nologin'` filters out system accounts lacking interactive shells."
                ),
                advanced_explanation=(
                    "Standard POSIX input/output streams are represented by file descriptors: `0` (stdin), `1` (stdout), and `2` (stderr). "
                    "Redirection operators (`>`, `>>`, `2>`, `&>`) control stream routing without spawning subshells. "
                    "Understanding atomic writes versus appends is vital for preserving evidentiary audit trails in forensic collection scripts. "
                    "Binary files must never be inspected with raw `cat` as control sequences can corrupt terminal state; use `strings`, `xxd`, or `hexdump` instead."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): `cat` is like reading a whole letter at once. `head` reads the title and intro. `tail` reads the postscript at the bottom. `grep` is using a highlighter to find every line containing a specific word.",
                    "Level 2 (Decomposition): `touch` creates. `cat` shows everything. `head` shows first 10 lines. `tail` shows last 10 lines. `grep <word>` finds matches.",
                    "Level 3 (Minimal mental model): Text tools: create (`touch`), read (`cat`/`head`/`tail`), search (`grep`).",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Searching for failed login attempts in auth logs",
                        description="Filter simulated authentication log for failed attempts using grep.",
                        command="grep 'Failed password' /var/log/auth.log | tail -n 3",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "Nov 14 09:12:01 kali sshd[2841]: Failed password for invalid user admin from 192.168.1.55 port 44321 ssh2\n"
                            "Nov 14 09:12:04 kali sshd[2844]: Failed password for invalid user test from 192.168.1.55 port 44324 ssh2\n"
                            "Nov 14 09:12:07 kali sshd[2847]: Failed password for root from 192.168.1.55 port 44328 ssh2"
                        ),
                        explanation="`grep` extracts lines matching 'Failed password', and `tail -n 3` restricts output to the three most recent entries, identifying a potential brute-force sequence from IP 192.168.1.55.",
                    )
                ],
                common_mistakes=[
                    "Using `>` instead of `>>`, accidentally truncating and overwriting existing log files.",
                    "Running `cat` on a gigabyte-sized log file, which can freeze the terminal session.",
                    "Case sensitivity in grep searches without the `-i` (ignore case) flag.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_fm_1",
                        question="Which command appends text to a file without overwriting existing contents: `>` or `>>`?",
                        hint="The single bracket overwrites; double brackets append.",
                        model_answer=">>",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_fm_1",
                        question="Which flag causes grep to perform a case-insensitive search?",
                        options=["-i", "-v", "-r", "-n"],
                        correct_index=0,
                        explanation="The `-i` flag instructs grep to ignore case distinctions, matching both 'password' and 'Password'. `-v` inverts the match, `-r` searches recursively, and `-n` prefixes line numbers.",
                        competency_tag="linux_text_filtering",
                    )
                ],
                suggested_next_lesson="linux_permissions_and_ownership",
                lab_fixture_id="lab_linux_log_analysis",
            ),
        ],
    ),
    "files_permissions": LearningPath(
        id="files_permissions",
        title="Files, Permissions, Users & Services",
        description="Master Linux access control models, chmod/chown, user/group management, process inspection, and systemd services.",
        icon="shield",
        lessons=[
            Lesson(
                id="linux_permissions_and_ownership",
                path_id="files_permissions",
                order=1,
                title="File Permissions, Ownership, and Access Control",
                summary="Understand Linux discretionary access control (DAC), read/write/execute permissions, octal notation, and chmod/chown.",
                learning_objectives=[
                    "Deconstruct 10-character permission strings into type, owner, group, and others.",
                    "Calculate and apply octal permissions (e.g. 755, 644, 600).",
                    "Understand security risks of overly permissive permissions (e.g., 777).",
                    "Modify ownership with chown and chgrp in administrative contexts.",
                ],
                prerequisites=["linux_shell_and_navigation"],
                beginner_explanation=(
                    "Every file in Linux has an owner and permission rules. "
                    "Permissions determine who can read (`r`), write or edit (`w`), and run as a program (`x`). "
                    "These rules apply to three categories: the Owner (User), the Group, and Everyone else (Others). "
                    "If a private key or password file is readable by Others, any user on that computer can see it."
                ),
                intermediate_explanation=(
                    "Linux permission strings consist of 10 characters: `drwxr-xr--`. "
                    "Character 1 is the file type (`-` regular file, `d` directory, `l` symlink). "
                    "Characters 2-4 represent User permissions (`rwx`), 5-7 Group (`r-x`), and 8-10 Others (`r--`). "
                    "In octal notation: Read = 4, Write = 2, Execute = 1. "
                    "Therefore, `chmod 755 file` yields `rwxr-xr-x` (User=7, Group=5, Others=5). "
                    "Private SSH keys require `chmod 600` (`rw-------`) or SSH clients will reject the key for insecure permissions."
                ),
                advanced_explanation=(
                    "Linux enforces standard Discretionary Access Control (DAC) via kernel inode metadata (`i_mode`, `i_uid`, `i_gid`). "
                    "Beyond standard bits, special permission bits include SUID (octal 4000, executes with owner's privileges), "
                    "SGID (octal 2000, executes with group's privileges / inherits directory group), and Sticky Bit (octal 1000, only file owner or root can delete entries in directory, e.g., `/tmp`). "
                    "Misconfigured SUID binaries owned by root (e.g. vulnerable utilities listed in GTFOBins) represent a major local privilege escalation vector."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): Think of a file like a house. User permissions are for you (the homeowner), Group permissions are for your family, and Other permissions are for strangers walking past on the street.",
                    "Level 2 (Decomposition): Octal values: Read=4, Write=2, Execute=1. Add them up for each category: 7=4+2+1 (all), 6=4+2 (read+write), 5=4+1 (read+execute), 4=read only, 0=no access.",
                    "Level 3 (Minimal mental model): `rwx` = read, write, execute. Octal: 4, 2, 1. User / Group / Others.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Analyzing sensitive file permissions and securing an SSH private key",
                        description="Inspect overly permissive key file and apply least-privilege permissions.",
                        command="ls -l id_rsa && chmod 600 id_rsa && ls -l id_rsa",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "-rw-r--r-- 1 student student 1876 Nov 14 09:15 id_rsa\n"
                            "-rw------- 1 student student 1876 Nov 14 09:15 id_rsa"
                        ),
                        explanation="Before: `-rw-r--r--` allows others to read the private key. `chmod 600` removes group and others access, leaving only owner read/write (`rw-------`).",
                    )
                ],
                common_mistakes=[
                    "Running `chmod 777` to fix permission errors; this grants full read, write, and execute permissions to all local users, creating a major vulnerability.",
                    "Confusing directory execute permissions: on directories, `x` is required to enter (`cd`) and search the directory.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_perm_1",
                        question="What octal number corresponds to permissions `rwxr-xr-x`?",
                        hint="User has r+w+x (4+2+1), Group has r+x (4+1), Others has r+x (4+1).",
                        model_answer="755",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_perm_1",
                        question="What is the numerical octal representation for read-only permissions across User, Group, and Others?",
                        options=["444", "666", "755", "400"],
                        correct_index=0,
                        explanation="Read has a numeric value of 4. Therefore, read-only for User (4), Group (4), and Others (4) is 444.",
                        competency_tag="linux_octal_permissions",
                    ),
                    QuizQuestion(
                        id="q_perm_2",
                        question="Why does SSH refuse to authenticate when an id_rsa private key has permissions 644 (-rw-r--r--)?",
                        options=[
                            "The file cannot be read by the owner",
                            "SSH requires private keys to be protected against read access by other system users",
                            "The file lacks the execute bit needed to run cryptographic algorithms",
                            "Group ownership must always be set to root",
                        ],
                        correct_index=1,
                        explanation="SSH client security policy enforces that private key files must be accessible only by the owner (e.g. 600 or 400). If other users can read the file, the key is considered compromised.",
                        competency_tag="ssh_key_security",
                    ),
                ],
                suggested_next_lesson="linux_processes_and_services",
                lab_fixture_id="lab_linux_permissions_inspect",
            ),
            Lesson(
                id="linux_processes_and_services",
                path_id="files_permissions",
                order=2,
                title="Process Management, Signals, and Systemd Services",
                summary="Inspect running processes with ps/top, control processes with kill/signals, and manage background services with systemctl.",
                learning_objectives=[
                    "Inspect active processes, process IDs (PIDs), and resource consumption with ps and top.",
                    "Send POSIX signals (SIGTERM, SIGKILL) to manage unruly processes safely.",
                    "Query and control systemd service states (status, start, stop, restart) using systemctl.",
                ],
                prerequisites=["linux_permissions_and_ownership"],
                beginner_explanation=(
                    "Whenever you run a command or application, Linux creates a 'process' with a unique Process ID number (PID). "
                    "Background services (like web servers or SSH servers) are processes that run continuously without an open window. "
                    "You can see what is running using `ps aux` or `top`. If a program freezes, you can stop it using `kill` with its PID."
                ),
                intermediate_explanation=(
                    "The `ps aux` command lists processes: User, PID, %CPU, %MEM, TTY, STAT, and command. "
                    "Process termination relies on signals: `kill -15 <PID>` sends `SIGTERM` (graceful termination, allowing cleanup), "
                    "whereas `kill -9 <PID>` sends `SIGKILL` (immediate kernel-level termination). "
                    "On modern Linux systems, systemd manages daemons: `systemctl status ssh` verifies daemon health, listening sockets, and unit configuration."
                ),
                advanced_explanation=(
                    "The Linux process model is initialized by PID 1 (`systemd` or `init`). "
                    "Processes fork (`fork(2)`) and execute (`execve(2)`). Orphaned processes are re-parented to PID 1, while child processes whose exit status has not been collected become 'zombies' (`Z` state). "
                    "Security auditors examine process trees (`ps -ef --forest`) to detect reverse shells spawned by compromised web servers (e.g., `www-data` spawning `/bin/bash` or `python -c ...`)."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): A process is like an employee working on a task. The PID is their employee badge number. `ps` takes roll call. `systemctl` is the manager telling workers to start or stop.",
                    "Level 2 (Decomposition): `ps aux` = see all running tasks. `kill -15 <PID>` = ask task to close nicely. `kill -9 <PID>` = force task closed. `systemctl status <name>` = check service health.",
                    "Level 3 (Minimal mental model): Process = running program (PID). Service = persistent background process. Inspect (`ps`), control (`kill`), manage (`systemctl`).",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Identifying an unexpected background listener and checking service status",
                        description="Inspect processes to find an anomalous Python listener and check service state.",
                        command="ps aux | grep python && systemctl status apache2",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "www-data  1421  0.1  0.4  34200 16400 ?  S  09:20  0:01 python3 -m http.server 8000\n"
                            "● apache2.service - The Apache HTTP Server\n"
                            "     Loaded: loaded (/lib/systemd/system/apache2.service; enabled)\n"
                            "     Active: active (running) since Thu 2026-11-14 08:30:15 UTC; 1h ago"
                        ),
                        explanation="`ps aux` reveals a python HTTP server running under the `www-data` service account on port 8000, while `systemctl` confirms the standard Apache web server is also active.",
                    )
                ],
                common_mistakes=[
                    "Immediately jumping to `kill -9` without trying graceful `kill -15` (SIGTERM), which can cause database corruption or leave lock files uncleaned.",
                    "Confusing service enablement (`systemctl enable`) which configures auto-start at boot with service activation (`systemctl start`) which starts it immediately.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_ps_1",
                        question="Which signal number corresponds to SIGKILL (unconditional immediate process termination)?",
                        hint="Commonly invoked as `kill -9 <PID>`.",
                        model_answer="9",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_ps_1",
                        question="What is the purpose of the PID (Process Identifier) in Linux?",
                        options=[
                            "A unique numeric identifier assigned by the kernel to distinguish each running process",
                            "The port number used for network communication",
                            "The cryptographic hash of the executable binary on disk",
                            "The memory address where the process stack is allocated",
                        ],
                        correct_index=0,
                        explanation="The PID is an integer assigned by the operating system kernel to uniquely identify every active process instance running on the host.",
                        competency_tag="linux_process_management",
                    )
                ],
                suggested_next_lesson="networking_tcp_ip_fundamentals",
                lab_fixture_id="lab_linux_process_inspect",
            ),
        ],
    ),
    "networking_fundamentals": LearningPath(
        id="networking_fundamentals",
        title="Networking, TCP/IP, DNS, HTTP & SSH",
        description="Understand network protocols, packet structure, socket addressing, DNS resolution, and secure communications.",
        icon="network",
        lessons=[
            Lesson(
                id="networking_tcp_ip_fundamentals",
                path_id="networking_fundamentals",
                order=1,
                title="TCP/IP Model, Addressing, and Port Multiplexing",
                summary="Understand the TCP/IP stack layers, IPv4 addressing, subnets, and transport layer port numbers.",
                learning_objectives=[
                    "Map network communications to Link, Internet, Transport, and Application layers.",
                    "Understand IPv4 private address spaces (RFC 1918) and CIDR notation.",
                    "Differentiate TCP (connection-oriented reliable) from UDP (connectionless datagrams).",
                    "Identify standard ports (HTTP 80, HTTPS 443, SSH 22, DNS 53).",
                ],
                prerequisites=["linux_shell_and_navigation"],
                beginner_explanation=(
                    "Computer networks allow computers to talk to each other by sending packets of information. "
                    "Every computer has an IP address (like a street address). "
                    "Because a single computer can do many things at once (browse the web, receive emails, play audio), "
                    "it uses 'ports' (like apartment unit numbers) to direct incoming traffic to the right application."
                ),
                intermediate_explanation=(
                    "The TCP/IP suite operates across four layers: Link (Ethernet, Wi-Fi), Internet (IPv4, IPv6, ICMP), "
                    "Transport (TCP, UDP), and Application (HTTP, DNS, SSH). "
                    "TCP provides reliable, sequenced byte-stream delivery through a three-way handshake (SYN, SYN-ACK, ACK) and flow control. "
                    "UDP provides lightweight, connectionless datagram delivery preferred for DNS queries and streaming. "
                    "Private IPv4 ranges reserved by RFC 1918 include `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`."
                ),
                advanced_explanation=(
                    "At the transport layer, TCP segment headers contain 16-bit source and destination port fields, sequence numbers, acknowledgment numbers, "
                    "window sizes, and control flags (SYN, ACK, PSH, RST, FIN, URG). "
                    "Port multiplexing allows an operating system to maintain thousands of concurrent connections distinguished by a 5-tuple: "
                    "(Source IP, Source Port, Destination IP, Destination Port, Transport Protocol). "
                    "Port states reported by scanners: `OPEN` (service listening and responding with SYN-ACK), `CLOSED` (host reachable, kernel resets with RST), "
                    "or `FILTERED` (firewall drops packets without response or returns ICMP admin prohibited)."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): An IP address is like the address of an office building. The port number is the department room number inside (Room 80 for web, Room 22 for secure login).",
                    "Level 2 (Decomposition): IP address locates host. Port number locates program. TCP checks that messages arrived; UDP sends without waiting for receipt confirmation.",
                    "Level 3 (Minimal mental model): IP = which computer. Port = which application. TCP = guaranteed handshake; UDP = fast broadcast.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Inspecting local network interfaces and active TCP sockets",
                        description="Examine network interfaces and verify listening network sockets with ip and ss.",
                        command="ip -brief addr && ss -tlpn",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "lo               UNKNOWN        127.0.0.1/8 ::1/128\n"
                            "eth0             UP             192.168.236.131/24 fe80::20c:29ff:fe48:5122/64\n"
                            "State      Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n"
                            "LISTEN     0      128          0.0.0.0:22        0.0.0.0:*    users:((\"sshd\",pid=945,fd=3))\n"
                            "LISTEN     0      511        127.0.0.1:8000      0.0.0.0:*    users:((\"python3\",pid=1421,fd=4))"
                        ),
                        explanation="`ip -brief addr` shows `eth0` has private IP `192.168.236.131/24`. `ss -tlpn` shows SSH listening on all interfaces (`0.0.0.0:22`) and a python server bound strictly to loopback (`127.0.0.1:8000`).",
                    )
                ],
                common_mistakes=[
                    "Assuming port 8000 bound to `127.0.0.1` is accessible across the external LAN; loopback is accessible only to local host processes.",
                    "Confusing MAC addresses (Layer 2 physical link) with IP addresses (Layer 3 logical routing).",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_net_1",
                        question="What three TCP flags make up the standard three-way handshake?",
                        hint="First the client synchronizes, then the server acknowledges and synchronizes, then client acknowledges.",
                        model_answer="SYN, SYN-ACK, ACK",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_net_1",
                        question="Which of the following IPv4 ranges is defined as private (RFC 1918) and non-routable on the public internet?",
                        options=[
                            "192.168.0.0/16",
                            "8.8.8.0/24",
                            "1.1.1.0/24",
                            "128.0.0.0/16",
                        ],
                        correct_index=0,
                        explanation="RFC 1918 defines three private IPv4 address blocks: 10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16. The others are public IP blocks.",
                        competency_tag="networking_ip_addressing",
                    ),
                    QuizQuestion(
                        id="q_net_2",
                        question="What socket state indicates an application is actively waiting for incoming client connections?",
                        options=["LISTEN", "ESTABLISHED", "TIME_WAIT", "SYN_SENT"],
                        correct_index=0,
                        explanation="The LISTEN state indicates that a server process has bound a port and is waiting for incoming client connection requests.",
                        competency_tag="networking_socket_states",
                    ),
                ],
                suggested_next_lesson="networking_dns_and_http",
                lab_fixture_id="lab_network_interface_inspect",
            ),
            Lesson(
                id="networking_dns_and_http",
                path_id="networking_fundamentals",
                order=2,
                title="DNS Resolution, HTTP Protocol, and Secure Transport",
                summary="Analyze Domain Name System (DNS) lookups, HTTP request/response semantics, status codes, and TLS encryption.",
                learning_objectives=[
                    "Trace recursive and iterative DNS resolution mechanisms.",
                    "Inspect HTTP methods (GET, POST), headers, cookies, and status codes.",
                    "Understand how TLS encrypts application traffic to safeguard credentials.",
                ],
                prerequisites=["networking_tcp_ip_fundamentals"],
                beginner_explanation=(
                    "When you type a domain name like `kali.org`, your computer queries the Domain Name System (DNS) to translate that name into an IP address. "
                    "Once it has the IP, your browser uses HTTP to ask the web server for the webpage. "
                    "HTTP sends text in cleartext, meaning anyone on your Wi-Fi could read your passwords. "
                    "HTTPS wraps HTTP in TLS encryption so eavesdroppers only see scrambled random characters."
                ),
                intermediate_explanation=(
                    "DNS queries typically use UDP port 53. Common record types include `A` (IPv4), `AAAA` (IPv6), `CNAME` (canonical alias), `MX` (mail exchange), and `TXT` (SPF/DKIM/verification). "
                    "HTTP requests comprise a request line (`METHOD /path HTTP/1.1`), headers (Host, User-Agent, Authorization, Cookie), and an optional body. "
                    "Responses include a status line (e.g. `HTTP/1.1 200 OK` or `404 Not Found`), response headers (`Content-Type`, `Set-Cookie`), and payload data. "
                    "HTTP status code families: `2xx` Success, `3xx` Redirection, `4xx` Client Error, `5xx` Server Error."
                ),
                advanced_explanation=(
                    "In secure web communication, TLS handshakes establish symmetric session keys using asymmetric public-key cryptography (e.g., ECDHE) and X.509 certificate verification. "
                    "Security headers mitigate web vulnerabilities: `Strict-Transport-Security` (HSTS) enforces HTTPS, `Content-Security-Policy` (CSP) restricts executable scripts, and `X-Content-Type-Options: nosniff` blocks MIME confusion. "
                    "Cookie security flags: `HttpOnly` blocks JavaScript `document.cookie` access (mitigating XSS theft), `Secure` requires HTTPS transmission, and `SameSite=Strict/Lax` restricts cross-site sharing (mitigating CSRF)."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): DNS is a phonebook that turns names into phone numbers. HTTP is asking a shopkeeper for an item and getting an answer. HTTPS is whispering through an encrypted walkie-talkie so no one can listen in.",
                    "Level 2 (Decomposition): DNS converts name -> IP. HTTP sends request (`GET`) and receives status + content (`200 OK`). HTTPS encrypts the conversation.",
                    "Level 3 (Minimal mental model): DNS = IP lookup. HTTP = request/response text. HTTPS = HTTP inside encrypted tunnel.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Analyzing a synthetic HTTP authentication request and response",
                        description="Examine HTTP headers, authentication tokens, and security flags.",
                        command="curl -i https://internal-lab.test/login",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "HTTP/1.1 200 OK\n"
                            "Date: Thu, 14 Nov 2026 09:30:00 GMT\n"
                            "Content-Type: application/json\n"
                            "Set-Cookie: session_id=abc123xyz456; Path=/; Secure; HttpOnly; SameSite=Strict\n"
                            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
                            "\n"
                            "{\"status\":\"authenticated\",\"user\":\"analyst\"}"
                        ),
                        explanation="The response returns `200 OK` with JSON payload. Crucially, the `Set-Cookie` header includes `Secure` (HTTPS only), `HttpOnly` (inaccessible to JavaScript), and `SameSite=Strict`.",
                    )
                ],
                common_mistakes=[
                    "Omitting `HttpOnly` on sensitive session cookies, leaving them vulnerable to theft via Cross-Site Scripting (XSS).",
                    "Confusing DNS caching issues with network connectivity failure.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_dns_1",
                        question="Which DNS record type maps a domain name to an IPv4 address?",
                        hint="A single letter.",
                        model_answer="A",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_dns_1",
                        question="What security risk is directly mitigated by setting the 'HttpOnly' flag on a session cookie?",
                        options=[
                            "Cookie theft by malicious JavaScript in Cross-Site Scripting (XSS) attacks",
                            "Packet sniffing over unencrypted Wi-Fi networks",
                            "SQL injection in the login database query",
                            "Denial of service against the web server",
                        ],
                        correct_index=0,
                        explanation="The HttpOnly flag directs browsers to prevent client-side scripts (such as JavaScript) from accessing document.cookie, directly defending session tokens against theft via XSS.",
                        competency_tag="web_cookie_security",
                    )
                ],
                suggested_next_lesson="scripting_bash_automation",
                lab_fixture_id="lab_http_traffic_inspect",
            ),
        ],
    ),
    "scripting_automation": LearningPath(
        id="scripting_automation",
        title="Python & Bash for Security Automation",
        description="Automate repetitive security workflows, parse log data, and build defensive tooling with Bash and Python.",
        icon="code",
        lessons=[
            Lesson(
                id="scripting_bash_automation",
                path_id="scripting_automation",
                order=1,
                title="Bash Scripting for Triage and Automation",
                summary="Write modular Bash scripts with variables, conditionals, loops, exit codes, and robust error handling.",
                learning_objectives=[
                    "Structure executable scripts with shebang lines (`#!/usr/bin/env bash`).",
                    "Handle positional parameters, variables, and command substitution.",
                    "Implement conditional branching (`if [ ... ]`) and loop constructs.",
                    "Verify exit codes (`$?`) to ensure pipeline reliability.",
                ],
                prerequisites=["linux_file_manipulation"],
                beginner_explanation=(
                    "Instead of typing twenty commands by hand every morning, you can write them into a text file called a Bash script. "
                    "When you execute the script, the computer runs every command automatically in order. "
                    "Scripts can make decisions (like 'if this folder does not exist, create it') and repeat tasks on many files."
                ),
                intermediate_explanation=(
                    "Bash scripts start with `#!/usr/bin/env bash`. "
                    "Scripts receive arguments via `$1`, `$2`, and `$@` (all arguments). "
                    "Command substitution syntax `$(command)` captures stdout into variables. "
                    "Exit codes signify status: `0` means success, while non-zero values (1-255) indicate error conditions. "
                    "Defensive scripting practice uses `set -euo pipefail` to abort execution on errors, unassigned variables, or failed pipes."
                ),
                advanced_explanation=(
                    "In security automation, Bash scripts must avoid command injection vulnerabilities when handling untrusted input. "
                    "Never pass unvalidated variables directly to `eval` or shell interpretation. "
                    "Always quote parameter expansions (`\"$var\"`) to prevent word splitting and globbing attacks. "
                    "Use temporary files securely with `mktemp -d` and trap exits (`trap 'rm -rf \"$tmp_dir\"' EXIT`) to guarantee cleanup of sensitive intermediate triage artifacts."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): A Bash script is like a cooking recipe. Instead of you telling a chef each step one by one, you hand them the recipe card and they follow every instruction from top to bottom.",
                    "Level 2 (Decomposition): `#!/usr/bin/env bash` at top. Make it runnable with `chmod +x script.sh`. Use `$1` for user input. Check `$?` for success (0) or error.",
                    "Level 3 (Minimal mental model): Script = list of shell commands in a file. Automates tasks, checks exit codes (0 = OK).",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Triage script checking listening ports and auth failures",
                        description="A defensive health check script collecting local security indicators.",
                        command="cat check_host.sh",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "#!/usr/bin/env bash\n"
                            "set -euo pipefail\n"
                            "echo \"=== Host Security Triage ===\"\n"
                            "echo \"Logged-in users: $(who | wc -l)\"\n"
                            "echo \"Listening TCP sockets: $(ss -tlpn | grep -c LISTEN)\"\n"
                            "exit 0"
                        ),
                        explanation="The script uses strict error modes (`set -euo pipefail`), command substitution `$(...)`, and exits cleanly with status code 0.",
                    )
                ],
                common_mistakes=[
                    "Forgetting `chmod +x script.sh` to make the script executable.",
                    "Leaving variables unquoted (`$file` instead of `\"$file\"`), causing scripts to break or behave dangerously when filenames contain spaces.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_bash_1",
                        question="In Bash, what variable holds the exit status of the most recently executed command?",
                        hint="A dollar sign followed by a punctuation mark.",
                        model_answer="$?",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_bash_1",
                        question="In a Bash script, what does an exit code of 0 represent?",
                        options=[
                            "Successful execution with no errors",
                            "A fatal syntax error",
                            "The process was terminated by SIGKILL",
                            "Zero output bytes were returned",
                        ],
                        correct_index=0,
                        explanation="By POSIX convention, an exit status code of 0 signifies that the command or script finished successfully without errors.",
                        competency_tag="bash_exit_codes",
                    )
                ],
                suggested_next_lesson="scripting_python_security",
                lab_fixture_id="lab_linux_script_inspect",
            ),
            Lesson(
                id="scripting_python_security",
                path_id="scripting_automation",
                order=2,
                title="Python Scripting for Security Analysis",
                summary="Build reliable Python tools to parse JSON, extract indicators, validate hashes, and query HTTP APIs.",
                learning_objectives=[
                    "Use Python standard library modules (`json`, `re`, `hashlib`, `sys`).",
                    "Parse structured logs and API responses safely.",
                    "Calculate file hashes (SHA-256) for artifact integrity verification.",
                ],
                prerequisites=["scripting_bash_automation"],
                beginner_explanation=(
                    "Python is a readable, powerful programming language widely used in cybersecurity. "
                    "When log files contain thousands of lines or complex JSON data, Python can read the file, "
                    "extract IP addresses, count how many times each address attacked, and output a clean summary report."
                ),
                intermediate_explanation=(
                    "Python security scripts rely heavily on standard libraries: `hashlib` computes cryptographic checksums, "
                    "`json` parses structured logs, `re` extracts indicators of compromise (IOCs) such as CVE IDs and IPv4 addresses with regex. "
                    "Using `with open(...) as f:` ensures file descriptors are closed deterministically even if exceptions occur."
                ),
                advanced_explanation=(
                    "In defensive engineering, Python automation must handle untrusted inputs safely. "
                    "Avoid `pickle` for deserializing external data as it allows arbitrary code execution; use `json` instead. "
                    "When computing hashes of multi-gigabyte disk images or memory dumps, read files in chunks (e.g. 64KB buffers) "
                    "to prevent out-of-memory errors. Use `ipaddress` module to validate IP strings against RFC 1918 ranges rather than naive regex."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): If Bash is like a swiss-army pocket knife, Python is like a full electronic workbench. It lets you inspect, parse, calculate, and format complex data cleanly.",
                    "Level 2 (Decomposition): Import library (`json`, `hashlib`). Open file with `with open()`. Loop over data and extract what you need. Print report.",
                    "Level 3 (Minimal mental model): Python = structured automation. Reads JSON/logs, computes hashes (SHA-256), filters indicators.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Calculating SHA-256 hash of a file for integrity verification",
                        description="Python script computing cryptographic hash of a sample file.",
                        command="python3 -c \"import hashlib; print(hashlib.sha256(b'test evidence').hexdigest())\"",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "f4c6e9a6e0ebc5c96767677ebf96f30e625a6b0c363989b531cd8c17b87550e6"
                        ),
                        explanation="`hashlib.sha256` generates a unique 64-character hexadecimal digest representing the exact contents of the input bytes.",
                    )
                ],
                common_mistakes=[
                    "Loading an entire 10GB log file into RAM at once with `f.read()` rather than iterating line-by-line (`for line in f:`).",
                    "Using MD5 or SHA-1 for security integrity verification; SHA-256 or SHA-512 should be used due to collision resistance.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_py_1",
                        question="Which Python standard library module is used to calculate SHA-256 checksums?",
                        hint="Begins with 'hash'.",
                        model_answer="hashlib",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_py_1",
                        question="Why is reading large files in chunks (e.g. 64KB) recommended when calculating cryptographic hashes in Python?",
                        options=[
                            "It avoids exhausting system memory (RAM) when processing large forensic images or logs",
                            "Hash algorithms cannot process more than 64KB of data total",
                            "Chunking encrypts the file during the calculation",
                            "It prevents CPU utilization from exceeding 10%",
                        ],
                        correct_index=0,
                        explanation="Reading in chunks streams data into the hash function incrementally, allowing multi-gigabyte files to be hashed with minimal memory consumption.",
                        competency_tag="python_forensic_hashing",
                    )
                ],
                suggested_next_lesson="kali_tools_overview",
                lab_fixture_id="lab_python_hash_check",
            ),
        ],
    ),
    "kali_tool_categories": LearningPath(
        id="kali_tool_categories",
        title="Kali Linux Tool Categories & Catalog",
        description="Explore Kali Linux tool suites across Information Gathering, Vulnerability Analysis, Web, Passwords, Forensics, and Reverse Engineering.",
        icon="terminal-square",
        lessons=[
            Lesson(
                id="kali_tools_overview",
                path_id="kali_tool_categories",
                order=1,
                title="Kali Linux Tool Categories and Methodologies",
                summary="Understand the functional categories of Kali Linux tools and the ethical methodology governing their use.",
                learning_objectives=[
                    "Classify security tools into standard lifecycle phases.",
                    "Understand tool metadata from Nmap, Wireshark, Ghidra, Volatility, and YARA.",
                    "Distinguish active network interactions from safe offline analysis tools.",
                ],
                prerequisites=["linux_shell_and_navigation"],
                beginner_explanation=(
                    "Kali Linux is a specialized Linux distribution packed with hundreds of cybersecurity utilities. "
                    "These tools are categorized by their role in security testing: reconnaissance (finding information), "
                    "vulnerability analysis (checking for known weaknesses), analysis (examining files or packets offline), "
                    "and defense. Using any security tool against a computer or network without explicit written authorization is illegal."
                ),
                intermediate_explanation=(
                    "The Kali menu organizes tools systematically: "
                    "1. Information Gathering: `nmap`, `whois`, `dig` "
                    "2. Vulnerability Analysis: `nikto` "
                    "3. Web Application Analysis: `burpsuite`, `sqlmap` "
                    "4. Password Attacks: `john`, `hashcat` "
                    "5. Forensics: `volatility3`, `autopsy` "
                    "6. Reverse Engineering: `ghidra`, `strings` "
                    "Offline analysis tools (Ghidra, Volatility, YARA) analyze isolated data copies without generating network packets."
                ),
                advanced_explanation=(
                    "In structured security evaluations (PTES / OSSTMM), tool selection aligns with engagement phases. "
                    "Active reconnaissance tools emit packets that register in intrusion detection systems (IDS/IPS) and network flow logs. "
                    "Passive tools query public archives, DNS caches, or certificates without touching target systems. "
                    "Security professionals validate tool outputs against independent telemetry rather than treating automated reports as confirmed facts."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): A mechanic's toolbox has different drawers: one for diagnostic scanners, one for wrenches, and one for measuring calipers. Kali organizes security tools into similar specialized drawers.",
                    "Level 2 (Decomposition): Network recon (Nmap), packet inspection (Wireshark), offline binary analysis (Ghidra), memory forensics (Volatility), pattern matching (YARA).",
                    "Level 3 (Minimal mental model): Kali tools = specialized diagnostic instruments. Organized by phase. Only used with written permission.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Querying tool purpose and documentation from internal catalog",
                        description="Inspect tool metadata from the MyCyberAI security catalog.",
                        command="mycyberai catalog show nmap",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "Tool: Nmap\n"
                            "Category: Networking\n"
                            "Purpose: Discover hosts and services in authorized lab networks.\n"
                            "Documentation: https://nmap.org/book/man.html\n"
                            "Safe example: nmap --help"
                        ),
                        explanation="Displays structured metadata for Nmap, emphasizing that live network scanning requires explicit authorization.",
                    )
                ],
                common_mistakes=[
                    "Running active scanning tools against systems without explicit written scope and legal permission.",
                    "Assuming an automated tool scan finding is always a verified vulnerability without manual confirmation.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_kt_1",
                        question="Which tool category does Ghidra belong to: Networking, Reverse Engineering, or Password Attacks?",
                        hint="It disassembles and decompiles compiled binaries.",
                        model_answer="Reverse Engineering",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_kt_1",
                        question="Which of the following utilities is strictly an offline static analysis tool that does not emit network packets?",
                        options=["Ghidra", "Nmap", "Nikto", "SQLmap"],
                        correct_index=0,
                        explanation="Ghidra is an offline software reverse engineering suite that analyzes binaries on disk. Nmap, Nikto, and SQLmap send network packets to target endpoints.",
                        competency_tag="security_tool_classification",
                    )
                ],
                suggested_next_lesson="web_security_owasp_top10",
                lab_fixture_id="lab_tools_catalog_query",
            )
        ],
    ),
    "web_security": LearningPath(
        id="web_security",
        title="Web Application Security Fundamentals",
        description="Learn web security principles, OWASP Top 10 vulnerabilities, injection flaws, cross-site scripting, and defenses.",
        icon="globe",
        lessons=[
            Lesson(
                id="web_security_owasp_top10",
                path_id="web_security",
                order=1,
                title="OWASP Top 10 and Common Web Vulnerabilities",
                summary="Understand core web risks including Injection, Broken Authentication, XSS, and Security Misconfigurations.",
                learning_objectives=[
                    "Define the OWASP Top 10 vulnerability categories.",
                    "Explain the root cause of injection flaws.",
                    "Contrast client-side vulnerabilities (XSS) with server-side vulnerabilities (SQLi).",
                    "Identify defense-in-depth principles: input validation, output encoding, parameterization.",
                ],
                prerequisites=["networking_dns_and_http"],
                beginner_explanation=(
                    "Websites often handle sensitive user information like credit cards and passwords. "
                    "The Open Web Application Security Project (OWASP) maintains a list of the top ten most critical web security risks. "
                    "The most common flaw happens when a website mixes untrusted user data with program instructions, "
                    "tricking the computer into running unexpected commands."
                ),
                intermediate_explanation=(
                    "Injection vulnerabilities (such as SQL Injection) occur when untrusted input is concatenated into an interpreter query without parameterization. "
                    "Cross-Site Scripting (XSS) occurs when an application includes unescaped user input in web pages delivered to other users' browsers. "
                    "Broken Access Control occurs when authorization checks are missing, allowing users to view or modify resources belonging to other accounts simply by tampering with an ID."
                ),
                advanced_explanation=(
                    "Modern web architectures must adhere to defense-in-depth principles. "
                    "To neutralize SQL Injection, use parameterized prepared statements (`PreparedStatement` or ORMs) where user input is strictly bound as typed data rather than parsed as SQL syntax. "
                    "To prevent XSS, apply context-aware output encoding (HTML, attribute, JavaScript, CSS) and deploy restrictive Content Security Policy (CSP) headers. "
                    "Enforce server-side role-based access control (RBAC) on every endpoint rather than relying on client-side UI visibility toggles."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): Imagine filling out a name tag form at an office. If you write 'DROP DATABASE' and the receptionist tears down the building, the receptionist had an injection flaw. They should have treated your words as a name, not an instruction.",
                    "Level 2 (Decomposition): SQLi attacks the database server. XSS attacks other users in their browsers. Broken access control lets users see data they don't own. Fixes: parameterized queries, output encoding, server-side permission checks.",
                    "Level 3 (Minimal mental model): Web flaws: mixing data and code. Fix: treat user input strictly as inert data.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Vulnerable vs secure SQL query construction",
                        description="Compare dangerous string concatenation with secure parameterized queries.",
                        command="# Vulnerable vs Secure code pattern comparison",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "# DANGEROUS (Vulnerable to SQL Injection):\n"
                            "query = \"SELECT * FROM users WHERE username = '\" + user_input + \"'\"\n"
                            "\n"
                            "# SECURE (Parameterized query):\n"
                            "cursor.execute(\"SELECT * FROM users WHERE username = ?\", (user_input,))"
                        ),
                        explanation="In the secure parameterized version, the SQL engine compiles the query structure first; `user_input` is sent as literal data and cannot alter the SQL syntax.",
                    )
                ],
                common_mistakes=[
                    "Relying on client-side JavaScript validation for security; attackers bypass browser scripts effortlessly using curl or intercepting proxies.",
                    "Attempting to sanitize input by blacklisting certain characters (like `'` or `<script>`) instead of using parameterization and contextual encoding.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_web_1",
                        question="What is the primary technical defense against SQL Injection?",
                        hint="Separating code from data by binding variables.",
                        model_answer="Parameterized queries (prepared statements)",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_web_1",
                        question="Why are client-side input validations (such as HTML5 'required' or JavaScript length checks) insufficient for security?",
                        options=[
                            "Attackers can send HTTP requests directly to the server (e.g. via curl), bypassing browser JavaScript entirely",
                            "Client-side scripts always run with root privileges",
                            "Browsers do not support regular expressions",
                            "HTML5 forms automatically encrypt data",
                        ],
                        correct_index=0,
                        explanation="Client-side checks provide a smooth user experience, but provide zero security enforcement because an attacker can generate raw HTTP requests directly to the API endpoint without running browser scripts.",
                        competency_tag="web_input_validation",
                    )
                ],
                suggested_next_lesson="network_traffic_analysis",
                lab_fixture_id="lab_web_sqli_inspection",
            )
        ],
    ),
    "network_defense": LearningPath(
        id="network_defense",
        title="Network Defense & Traffic Analysis",
        description="Capture, filter, and analyze network packet traces, identify anomalous traffic patterns, and understand defensive detection.",
        icon="activity",
        lessons=[
            Lesson(
                id="network_traffic_analysis",
                path_id="network_defense",
                order=1,
                title="Packet Capture, Wireshark Filtering, and Traffic Analysis",
                summary="Inspect PCAP captures, write display filters, identify protocol anomalies, and detect reconnaissance patterns.",
                learning_objectives=[
                    "Understand packet capture fundamentals and PCAP file structure.",
                    "Apply Wireshark / TShark display filters to isolate protocols and endpoints.",
                    "Identify port scan patterns (SYN sweeps) in packet telemetry.",
                    "Analyze basic defensive firewall rules and intrusion detection concepts.",
                ],
                prerequisites=["networking_tcp_ip_fundamentals"],
                beginner_explanation=(
                    "Network defense is like monitoring security cameras on a highway. "
                    "Packet captures (PCAPs) record every packet of data that crosses the network wire. "
                    "Tools like Wireshark let defenders inspect these recordings to see who is connecting, "
                    "what services they are accessing, and whether someone is testing unauthorized ports."
                ),
                intermediate_explanation=(
                    "Wireshark display filters isolate traffic: `ip.addr == 192.168.1.50` restricts by IP, "
                    "`tcp.port == 80` filters by port, and `http.request.method == \"POST\"` filters HTTP write requests. "
                    "A SYN scan displays a rapid sequence of outgoing SYN packets to dozens of sequential ports with no subsequent data payloads. "
                    "Network Intrusion Detection Systems (NIDS) like Snort/Suricata evaluate packet signatures against rule bases to raise alerts."
                ),
                advanced_explanation=(
                    "Deep packet inspection (DPI) analyzes application layer payloads within reassembled TCP streams. "
                    "Defenders look for protocol violations, such as HTTP traffic on non-standard ports, out-of-order sequence flags, "
                    "or anomalous TCP window sizes that may indicate covert tunneling or evasion techniques. "
                    "PCAP analysis in forensic investigations requires establishing chain of custody and validating SHA-256 capture hashes before analysis."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): A packet capture is like an audio recording of a crowded room. Display filters are like tuning your ear to listen only to one person speaking a specific language.",
                    "Level 2 (Decomposition): Packet capture records traffic. Display filters narrow down by IP (`ip.addr`) or port (`tcp.port`). Port scans show up as many SYN packets to different doors.",
                    "Level 3 (Minimal mental model): PCAP = network recording. Wireshark = packet player/filter. Look for port scans and anomalies.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Filtering packet capture for failed TCP connections",
                        description="Identify connection resets indicating closed ports during a port scan.",
                        command="tshark -r capture.pcap -Y \"tcp.flags.reset == 1\" -c 3",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "  1   0.001200 192.168.1.100 -> 192.168.1.50  TCP 54 80 -> 45210 [RST, ACK] Seq=1 Ack=1\n"
                            "  2   0.001400 192.168.1.100 -> 192.168.1.50  TCP 54 81 -> 45212 [RST, ACK] Seq=1 Ack=1\n"
                            "  3   0.001600 192.168.1.100 -> 192.168.1.50  TCP 54 82 -> 45214 [RST, ACK] Seq=1 Ack=1"
                        ),
                        explanation="The target (`192.168.1.100`) sends RST packets for ports 80, 81, and 82, confirming a sequential port probe from scanner `192.168.1.50`.",
                    )
                ],
                common_mistakes=[
                    "Confusing capture filters (set before capture begins, using BPF syntax) with display filters (applied during PCAP viewing).",
                    "Assuming encrypted HTTPS packets can be read in plain text without session key logging or endpoint TLS interception.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_pcap_1",
                        question="In Wireshark, what display filter isolates all traffic involving IP address 10.0.0.1?",
                        hint="Starts with `ip.addr`.",
                        model_answer="ip.addr == 10.0.0.1",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_pcap_1",
                        question="What network traffic pattern strongly suggests an automated TCP SYN port scan in progress?",
                        options=[
                            "A single source IP transmitting rapid TCP SYN packets across many ports without completing handshakes",
                            "A steady stream of large UDP packets between two DNS servers",
                            "An HTTP GET request followed by a 200 OK and complete file download",
                            "Periodic ARP broadcasts resolving gateway MAC addresses",
                        ],
                        correct_index=0,
                        explanation="A TCP SYN scan sends synchronization probes across multiple ports in rapid succession, rarely completing the three-way handshake with an ACK, leaving closed ports to respond with RST.",
                        competency_tag="traffic_analysis_scan_detection",
                    )
                ],
                suggested_next_lesson="forensics_artifacts_and_triage",
                lab_fixture_id="lab_pcap_scan_inspect",
            )
        ],
    ),
    "forensics_incident_response": LearningPath(
        id="forensics_incident_response",
        title="Digital Forensics & Incident Response (DFIR)",
        description="Learn evidentiary principles, order of volatility, memory/disk forensics, artifact extraction, and incident handling lifecycles.",
        icon="search",
        lessons=[
            Lesson(
                id="forensics_artifacts_and_triage",
                path_id="forensics_incident_response",
                order=1,
                title="Forensic Evidence, Order of Volatility, and System Artifacts",
                summary="Understand evidence preservation, chain of custody, order of volatility, and triage analysis of forensic artifacts.",
                learning_objectives=[
                    "Apply the Order of Volatility (RFC 3227) when prioritizing evidence collection.",
                    "Maintain chain of custody and cryptographic integrity records.",
                    "Identify key forensic artifacts: bash history, auth logs, cron jobs, temporary directories.",
                    "Execute standard incident response phases (PICERL).",
                ],
                prerequisites=["linux_permissions_and_ownership"],
                beginner_explanation=(
                    "When a security incident occurs, defenders investigate like digital detectives. "
                    "Digital forensics is the science of finding, preserving, and analyzing digital evidence. "
                    "Because turning off a computer erases everything in its RAM memory, investigators must collect "
                    "the most fragile evidence first (Order of Volatility) before taking permanent disk copies."
                ),
                intermediate_explanation=(
                    "The Order of Volatility (RFC 3227): "
                    "1. Registers, cache "
                    "2. Routing table, ARP cache, process table, kernel stats, physical memory (RAM) "
                    "3. Temporary filesystem state (`/tmp`) "
                    "4. Disk storage and persistent files "
                    "5. Remote logging and monitoring data "
                    "6. Physical topology and media. "
                    "Incident response follows the PICERL lifecycle: Preparation, Identification, Containment, Eradication, Recovery, and Lessons Learned."
                ),
                advanced_explanation=(
                    "Forensic triage focuses on high-yield artifacts without requiring full dead-box acquisitions. "
                    "On Linux systems, key artifacts include: `/var/log/auth.log` (authentication events), `~/.bash_history` (operator commands, though easily modified), "
                    "`/etc/cron*` and `/var/spool/cron/crontabs` (persistence mechanisms), and `/proc/<PID>/` (virtual filesystem exposing running process memory, open file descriptors, and deleted executable paths). "
                    "Evidence must be hashed immediately upon collection and logged in an immutable chain of custody document."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): Digital evidence is like physical crime scene evidence. RAM memory is like footprints in melting snow (it disappears fast if you don't record it first), while hard drives are like carved stone tablets that last.",
                    "Level 2 (Decomposition): Volatility order: RAM first, disk second, backups last. PICERL: Prepare, Identify, Contain, Eradicate, Recover, Learn. Always hash evidence (SHA-256).",
                    "Level 3 (Minimal mental model): Forensics = collect fragile evidence first (RAM), verify hash, analyze artifacts (logs/cron), contain incident.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Triage inspection of cron persistence artifacts",
                        description="Check scheduled task directories for suspicious persistence entries.",
                        command="cat /etc/crontab && ls -la /etc/cron.d",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "SHELL=/bin/sh\n"
                            "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
                            "\n"
                            "# m h dom mon dow user  command\n"
                            "17 * * * * root    cd / && run-parts --report /etc/cron.hourly\n"
                            "*/10 * * * * root  /tmp/.hidden_beacon.sh > /dev/null 2>&1"
                        ),
                        explanation="Triage identifies an anomalous crontab entry executing `/tmp/.hidden_beacon.sh` every 10 minutes under the root user account.",
                    )
                ],
                common_mistakes=[
                    "Rebooting a compromised system immediately, destroying all in-memory volatile evidence, network connection states, and unwritten keys.",
                    "Modifying evidence files in place during analysis without creating a verified forensic duplicate first.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_dfir_1",
                        question="According to RFC 3227, which is more volatile: physical RAM memory or hard disk drive data?",
                        hint="Which one vanishes when power is cut?",
                        model_answer="Physical RAM memory",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_dfir_1",
                        question="Why must forensic investigators calculate and record a cryptographic hash (e.g. SHA-256) immediately after acquiring a digital evidence image?",
                        options=[
                            "To prove the evidence was not altered or corrupted during later analysis (chain of custody / integrity)",
                            "To encrypt the evidence file so defense attorneys cannot view it",
                            "To compress the evidence file to reduce storage consumption",
                            "To automatically search for malware signatures",
                        ],
                        correct_index=0,
                        explanation="Hashing digital evidence establishes a mathematical baseline. Any subsequent verification matching that hash proves the image remained identical and unaltered throughout the investigative lifecycle.",
                        competency_tag="forensics_evidence_integrity",
                    )
                ],
                suggested_next_lesson="malware_analysis_fundamentals",
                lab_fixture_id="lab_forensics_triage_inspect",
            )
        ],
    ),
    "malware_analysis_concepts": LearningPath(
        id="malware_analysis_concepts",
        title="Malware Analysis in Safe Environments",
        description="Explore static and dynamic malware analysis methodologies, YARA pattern matching, sandbox execution safety, and quarantine protocols.",
        icon="bug",
        lessons=[
            Lesson(
                id="malware_analysis_fundamentals",
                path_id="malware_analysis_concepts",
                order=1,
                title="Static Analysis, Sandboxing, and YARA Pattern Matching",
                summary="Analyze suspicious files safely using static properties, string extraction, PE/ELF headers, and YARA signatures.",
                learning_objectives=[
                    "Differentiate static analysis (code examination) from dynamic analysis (behavioral observation).",
                    "Understand strict air-gapping and sandbox quarantine safety protocols.",
                    "Extract strings, import tables, and hashes without executing code.",
                    "Write and interpret simple YARA detection rules.",
                ],
                prerequisites=["linux_file_manipulation"],
                beginner_explanation=(
                    "Malware is software intentionally designed to cause harm or gain unauthorized access. "
                    "Security analysts study malware to understand what it does and how to stop it. "
                    "In 'static analysis', you examine the file without ever running it—like reading the label on a bottle of poison. "
                    "In 'dynamic analysis', you run the file inside an isolated, disconnected virtual sandbox and watch its behavior safely."
                ),
                intermediate_explanation=(
                    "Static analysis begins with cryptographic hashing (`sha256sum`), file type identification (`file`), "
                    "and printable string extraction (`strings`). Strings often reveal embedded URLs, registry keys, error messages, or IP addresses. "
                    "YARA is a pattern-matching tool that allows analysts to create descriptive rules based on textual or binary patterns. "
                    "A YARA rule contains three sections: `meta` (documentation), `strings` (patterns to look for), and `condition` (boolean logic defining when to alert)."
                ),
                advanced_explanation=(
                    "Advanced static analysis inspects Portable Executable (PE) headers or Executable and Linkable Format (ELF) structures. "
                    "The Import Address Table (IAT) reveals API capabilities: functions like `VirtualAlloc`, `WriteProcessMemory`, and `CreateRemoteThread` strongly suggest process injection. "
                    "Packed or obfuscated samples exhibit unusually high Shannon entropy ($>7.0$) and sparse import tables. "
                    "Strict safety protocol: analysis environments must disable shared folders, clipboard sharing, and network adapters to prevent sandbox escape."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): Static analysis is like studying an unexploded firework under a microscope. Dynamic analysis is setting it off inside a blast-proof bunker with high-speed cameras.",
                    "Level 2 (Decomposition): Static = inspect without running (strings, hashes, headers). Dynamic = run in isolated sandbox. YARA = custom keyword search rule for files.",
                    "Level 3 (Minimal mental model): Static analysis: safe, examines code/strings without executing. Quarantine always required.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Inspecting simulated strings and writing a YARA detection rule",
                        description="Examine sample strings and match with a simple YARA rule.",
                        command="strings sample.bin && cat rule.yar",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "http://suspicious-c2.test/gate.php\n"
                            "cmd.exe /c whoami\n"
                            "rule Suspicious_C2_Beacon {\n"
                            "    meta:\n"
                            "        description = \"Detects test C2 beacon endpoint\"\n"
                            "    strings:\n"
                            "        $c2 = \"http://suspicious-c2.test/gate.php\"\n"
                            "    condition:\n"
                            "        $c2\n"
                            "}"
                        ),
                        explanation="Static extraction found an embedded C2 URL string, which was codified into a YARA rule for automated detection.",
                    )
                ],
                common_mistakes=[
                    "Double-clicking or executing an untrusted sample on a live host instead of keeping it in an air-gapped quarantine.",
                    "Assuming a sample is benign simply because antivirus scanners reported zero detections (novel or packed malware).",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_mal_1",
                        question="Does static analysis require executing the untrusted binary: yes or no?",
                        hint="Think about reading code versus running code.",
                        model_answer="no",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_mal_1",
                        question="What is the primary distinguishing characteristic between static and dynamic malware analysis?",
                        options=[
                            "Static analysis examines the file without executing it; dynamic analysis observes the file while it executes in an isolated environment",
                            "Static analysis is only for Windows; dynamic analysis is only for Linux",
                            "Static analysis requires an active internet connection; dynamic analysis requires no electricity",
                            "Static analysis decrypts ransomware; dynamic analysis pays the ransom",
                        ],
                        correct_index=0,
                        explanation="Static analysis studies the code, headers, and metadata without running the file. Dynamic analysis executes the malware in an isolated, monitored environment to observe its behavioral telemetry.",
                        competency_tag="malware_analysis_methodology",
                    )
                ],
                suggested_next_lesson="ethical_hacking_methodology",
                lab_fixture_id="lab_malware_strings_inspect",
            )
        ],
    ),
    "ethical_hacking_methodology": LearningPath(
        id="ethical_hacking_methodology",
        title="Ethical Hacking Methodology & Remediation",
        description="Learn the authorization lifecycle, Rules of Engagement (RoE), CVSS vulnerability scoring, reporting, and defensive remediation.",
        icon="award",
        lessons=[
            Lesson(
                id="ethical_hacking_methodology",
                path_id="ethical_hacking_methodology",
                order=1,
                title="Ethical Methodology, Authorization, and Professional Reporting",
                summary="Understand rules of engagement, legal boundaries, CVSS scoring criteria, report writing, and remediation strategies.",
                learning_objectives=[
                    "Differentiate authorized security assessment from unauthorized computer misuse.",
                    "Define key elements of Rules of Engagement (RoE) and scoping agreements.",
                    "Calculate and interpret Common Vulnerability Scoring System (CVSS) metrics.",
                    "Structure professional assessment reports with executive summaries and remediation roadmaps.",
                ],
                prerequisites=["kali_tools_overview"],
                beginner_explanation=(
                    "The difference between an attacker and an ethical security professional is not the tools they use—it is permission. "
                    "Ethical hackers work only with explicit, written legal authorization. "
                    "Their primary goal is not to break things, but to identify weaknesses and provide clear instructions "
                    "so the organization can fix them before real attackers take advantage."
                ),
                intermediate_explanation=(
                    "Professional security assessments operate under a signed Rules of Engagement (RoE) contract specifying: "
                    "explicit IP ranges/URLs in scope, excluded critical production assets, authorized testing windows, emergency contact protocols, "
                    "and communication channels for critical findings. "
                    "Findings are scored using the Common Vulnerability Scoring System (CVSS v3.1/v4.0) based on Attack Vector, Attack Complexity, "
                    "Privileges Required, User Interaction, Scope, and Confidentiality/Integrity/Availability impact."
                ),
                advanced_explanation=(
                    "Assessment reporting requires two distinct audiences: "
                    "1. Executive Summary: business-risk translation, strategic overview, resource impact, and high-level posture without technical jargon. "
                    "2. Technical Findings: detailed vulnerability title, CVSS breakdown, evidence-backed proof of concept (reproduction procedure), "
                    "root-cause analysis, and specific defensive remediation recommendations (e.g. exact configuration settings or code patches). "
                    "Remediation verification testing (re-testing) ensures fixes were implemented without introducing regressions."
                ),
                simplification_levels=[
                    "Level 1 (Analogy): An ethical hacker is like an authorized building safety inspector. They have written permission from the owner to test the locks, check the fire escapes, and write a report explaining how to make the building safer.",
                    "Level 2 (Decomposition): Always get written permission first (Rules of Engagement). Assess findings with CVSS score (0.0 to 10.0). Write clear report: summary for management, exact technical fix for engineers.",
                    "Level 3 (Minimal mental model): Ethics = written permission + scope. Goal = find flaw and provide the fix.",
                ],
                worked_examples=[
                    WorkedExample(
                        title="Structure of an evidence-backed vulnerability finding",
                        description="Professional vulnerability finding documentation template.",
                        command="cat finding_report.md",
                        simulated_output=(
                            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
                            "### Finding: Insecure SUID Binary Leading to Privilege Escalation\n"
                            "- Severity: High (CVSS 7.8: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)\n"
                            "- Affected Asset: internal-srv-01 (/usr/local/bin/backup_tool)\n"
                            "- Root Cause: SUID bit enabled on custom script executing relative paths.\n"
                            "- Remediation: Remove SUID bit (`chmod u-s /usr/local/bin/backup_tool`) and enforce absolute execution paths."
                        ),
                        explanation="The finding includes standard metadata: severity, CVSS vector string, root cause, affected asset, and direct remediation advice.",
                    )
                ],
                common_mistakes=[
                    "Testing IP addresses or domains outside the explicitly approved scope agreed upon in the Rules of Engagement.",
                    "Submitting reports containing only automated tool screenshots without verifying findings or explaining the business impact.",
                ],
                practice_questions=[
                    PracticeQuestion(
                        id="pq_eth_1",
                        question="What legal document defines the permitted targets, testing windows, and boundaries of a security evaluation?",
                        hint="Often abbreviated as RoE.",
                        model_answer="Rules of Engagement",
                    )
                ],
                quiz=[
                    QuizQuestion(
                        id="q_eth_1",
                        question="What is the single most critical prerequisite before conducting any security assessment against a target system?",
                        options=[
                            "Explicit written authorization from the system owner (Rules of Engagement)",
                            "Installing the latest Kali Linux rolling release",
                            "A minimum of 16 GB of RAM on the assessment laptop",
                            "A commercial VPN subscription",
                        ],
                        correct_index=0,
                        explanation="Without explicit, documented legal authorization from the verified system owner, accessing or testing any computing system is unlawful, regardless of intention.",
                        competency_tag="ethical_authorization",
                    )
                ],
                suggested_next_lesson=None,
                lab_fixture_id="lab_methodology_scope_check",
            )
        ],
    ),
}


# ---------------------------------------------------------------------------
# Helper and Lookup Functions
# ---------------------------------------------------------------------------

def list_learning_paths() -> List[Dict[str, Any]]:
    """Return all learning paths without full lesson text for summary views."""
    summary = []
    for path in CURRICULUM_PATHS.values():
        summary.append({
            "id": path.id,
            "title": path.title,
            "description": path.description,
            "icon": path.icon,
            "lesson_count": len(path.lessons),
            "lessons": [
                {
                    "id": l.id,
                    "order": l.order,
                    "title": l.title,
                    "summary": l.summary,
                    "prerequisites": l.prerequisites,
                    "has_quiz": len(l.quiz) > 0,
                    "has_lab": l.lab_fixture_id is not None,
                }
                for l in path.lessons
            ],
        })
    return summary


def get_learning_path(path_id: str) -> Optional[LearningPath]:
    """Retrieve full learning path by ID."""
    return CURRICULUM_PATHS.get(path_id)


def get_lesson(lesson_id: str) -> Optional[Lesson]:
    """Retrieve specific lesson by its unique identifier across all paths."""
    for path in CURRICULUM_PATHS.values():
        for lesson in path.lessons:
            if lesson.id == lesson_id:
                return lesson
    return None


def list_all_lessons() -> List[Lesson]:
    """Return flat list of all lessons in curriculum order."""
    all_lessons = []
    for path in CURRICULUM_PATHS.values():
        all_lessons.extend(path.lessons)
    return all_lessons


def validate_curriculum_integrity() -> Dict[str, Any]:
    """Validates that all prerequisites exist, no circular dependencies occur,

    and that every lesson has required fields.
    """
    all_ids = {l.id for l in list_all_lessons()}
    errors = []

    # 1. Verify existence of prerequisites and suggested next lessons
    for l in list_all_lessons():
        for prereq in l.prerequisites:
            if prereq not in all_ids:
                errors.append(f"Lesson '{l.id}' has non-existent prerequisite '{prereq}'")
        if l.suggested_next_lesson and l.suggested_next_lesson not in all_ids:
            errors.append(f"Lesson '{l.id}' has non-existent suggested_next_lesson '{l.suggested_next_lesson}'")

    # 2. Check for dependency cycles in prerequisites using DFS
    visited: Dict[str, int] = {}  # 0: unvisited, 1: visiting, 2: visited

    def has_cycle(node: str, stack: List[str]) -> bool:
        visited[node] = 1
        lesson = get_lesson(node)
        if lesson:
            for dep in lesson.prerequisites:
                if visited.get(dep, 0) == 1:
                    errors.append(f"Cyclic prerequisite dependency: {' -> '.join(stack + [dep])}")
                    return True
                if visited.get(dep, 0) == 0:
                    if has_cycle(dep, stack + [dep]):
                        return True
        visited[node] = 2
        return False

    for lid in all_ids:
        if visited.get(lid, 0) == 0:
            has_cycle(lid, [lid])

    return {
        "valid": len(errors) == 0,
        "total_paths": len(CURRICULUM_PATHS),
        "total_lessons": len(all_ids),
        "errors": errors,
    }
