"""Simulated Practice Labs for the Kali Learning Academy (Phase 8C).

Provides offline, predefined educational exercise fixtures with strictly labeled
simulated terminal outputs. Zero host execution, zero network sockets, zero privileged commands.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class LabCheck(BaseModel):
    id: str
    prompt: str
    expected_answer: str
    accepted_synonyms: List[str] = Field(default_factory=list)
    explanation: str


class LabFixture(BaseModel):
    id: str
    title: str
    category: str
    scenario: str
    simulated_command: str
    simulated_output: str
    guidance: str
    checks: List[LabCheck] = Field(default_factory=list)
    safety_label: str = "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]"


class LabSubmission(BaseModel):
    fixture_id: str
    answers: Dict[str, str]  # check_id -> user answer string
    notes: Optional[str] = None


class LabCheckResult(BaseModel):
    check_id: str
    prompt: str
    user_answer: str
    is_correct: bool
    expected_answer: str
    explanation: str


class LabEvaluationResult(BaseModel):
    fixture_id: str
    title: str
    passed: bool
    score_percent: float
    total_checks: int
    correct_count: int
    results: List[LabCheckResult]
    feedback: str


# ---------------------------------------------------------------------------
# Predefined Lab Fixtures
# ---------------------------------------------------------------------------

LAB_FIXTURES: Dict[str, LabFixture] = {
    "lab_linux_nav_whoami": LabFixture(
        id="lab_linux_nav_whoami",
        title="Interpreting Identity, Working Directory, and Directory Contents",
        category="Linux Fundamentals",
        scenario=(
            "You have logged into an educational Linux lab workstation. "
            "You run standard diagnostic commands to verify your user identity, your active path, "
            "and the files residing in your home directory."
        ),
        simulated_command="whoami && pwd && ls -la",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "student\n"
            "/home/student\n"
            "total 32\n"
            "drwxr-xr-x 4 student student 4096 Nov 14 09:00 .\n"
            "drwxr-xr-x 3 root    root    4096 Nov 14 08:30 ..\n"
            "-rw-r--r-- 1 student student  220 Nov 14 08:30 .bash_logout\n"
            "-rw-r--r-- 1 student student 3526 Nov 14 08:30 .bashrc\n"
            "-rw------- 1 student student 1876 Nov 14 08:35 .secret_key\n"
            "drwxr-xr-x 2 student student 4096 Nov 14 09:05 lab_exercises"
        ),
        guidance="Inspect the output above to determine the current user, current directory path, and private files.",
        checks=[
            LabCheck(
                id="check_user",
                prompt="What is the active user account name reported by whoami?",
                expected_answer="student",
                accepted_synonyms=["student user", "user student"],
                explanation="The first line of output shows `student`, which is the return value of `whoami`.",
            ),
            LabCheck(
                id="check_pwd",
                prompt="What is the absolute path of the current working directory reported by pwd?",
                expected_answer="/home/student",
                accepted_synonyms=["home/student", "/home/student/"],
                explanation="The second line prints `/home/student`, the user's home directory.",
            ),
            LabCheck(
                id="check_hidden_secret",
                prompt="Which hidden file has restrictive permissions (-rw-------) accessible only to the owner?",
                expected_answer=".secret_key",
                accepted_synonyms=[".secret_key file", "secret_key"],
                explanation="`-rw------- 1 student student ... .secret_key` shows read/write for owner only (mode 600).",
            ),
        ],
    ),
    "lab_linux_permissions_inspect": LabFixture(
        id="lab_linux_permissions_inspect",
        title="Analyzing File Permissions and Group Access Control",
        category="Files & Permissions",
        scenario=(
            "A web application directory was recently deployed on a server. "
            "You are reviewing file access control to identify any permissions that violate least-privilege principles."
        ),
        simulated_command="ls -l /var/www/html",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "total 16\n"
            "-rw-r--r-- 1 root     root     2412 Nov 14 08:00 index.html\n"
            "-rwxrwxrwx 1 www-data www-data  412 Nov 14 08:15 config.php\n"
            "-rw-r----- 1 root     www-data  890 Nov 14 08:10 db_creds.env\n"
            "drwxr-xr-x 2 root     root     4096 Nov 14 08:05 assets"
        ),
        guidance="Analyze the permission strings for each file in `/var/www/html`.",
        checks=[
            LabCheck(
                id="check_config_perms",
                prompt="What octal permission number corresponds to the permissions on config.php (-rwxrwxrwx)?",
                expected_answer="777",
                accepted_synonyms=["0777", "mode 777"],
                explanation="`-rwxrwxrwx` grants read, write, and execute to User (7), Group (7), and Others (7) = 777. This is dangerously permissive.",
            ),
            LabCheck(
                id="check_db_others_access",
                prompt="Can users outside the root user and www-data group read db_creds.env? (yes/no)",
                expected_answer="no",
                accepted_synonyms=["n", "false"],
                explanation="`db_creds.env` has permissions `-rw-r-----`. Others have `---` (no read, write, or execute).",
            ),
        ],
    ),
    "lab_network_interface_inspect": LabFixture(
        id="lab_network_interface_inspect",
        title="Reading Network Interface Configurations and Sockets",
        category="Networking Fundamentals",
        scenario=(
            "You are verifying the network configuration of a virtual machine to ensure "
            "it is communicating on an authorized private subnet and not listening on untrusted external interfaces."
        ),
        simulated_command="ip a && ss -tlpn",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
            "    inet 127.0.0.1/8 scope host lo\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
            "    inet 192.168.236.131/24 brd 192.168.236.255 scope global dynamic eth0\n"
            "LISTEN 0 128   0.0.0.0:22        0.0.0.0:*  users:((\"sshd\",pid=945,fd=3))\n"
            "LISTEN 0 511 127.0.0.1:8080      0.0.0.0:*  users:((\"node\",pid=1120,fd=18))"
        ),
        guidance="Review IP addresses, subnet masks, and listening socket bindings.",
        checks=[
            LabCheck(
                id="check_eth0_ip",
                prompt="What is the IPv4 address assigned to network interface eth0?",
                expected_answer="192.168.236.131",
                accepted_synonyms=["192.168.236.131/24"],
                explanation="The line `inet 192.168.236.131/24 ... eth0` provides the IPv4 address.",
            ),
            LabCheck(
                id="check_node_binding",
                prompt="Is the node process on port 8080 accessible from outside the local machine? (yes/no)",
                expected_answer="no",
                accepted_synonyms=["n", "false"],
                explanation="The socket is bound to `127.0.0.1:8080` (loopback only), meaning external network devices cannot connect directly to it.",
            ),
        ],
    ),
    "lab_dns_lookup_inspect": LabFixture(
        id="lab_dns_lookup_inspect",
        title="Interpreting a Mock DNS Resolution Response",
        category="Networking Fundamentals",
        scenario=(
            "You are diagnosing a domain name resolution issue using the dig utility. "
            "Inspect the response headers, question section, and answer section."
        ),
        simulated_command="dig internal-lab.test A",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 48921\n"
            ";; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n"
            "\n"
            ";; QUESTION SECTION:\n"
            ";internal-lab.test.            IN      A\n"
            "\n"
            ";; ANSWER SECTION:\n"
            "internal-lab.test.     300     IN      A       10.10.5.25\n"
            "\n"
            ";; Query time: 1 msec\n"
            ";; SERVER: 192.168.1.1#53(192.168.1.1)\n"
            ";; WHEN: Thu Nov 14 09:40:00 UTC 2026"
        ),
        guidance="Identify the resolved IP address, response status, and TTL.",
        checks=[
            LabCheck(
                id="check_dns_status",
                prompt="What is the DNS response status code reported in the header (e.g. NOERROR, NXDOMAIN)?",
                expected_answer="NOERROR",
                accepted_synonyms=["noerror"],
                explanation="`status: NOERROR` indicates the DNS query succeeded with a valid answer.",
            ),
            LabCheck(
                id="check_resolved_ip",
                prompt="What IPv4 address was resolved for internal-lab.test?",
                expected_answer="10.10.5.25",
                accepted_synonyms=["10.10.5.25."],
                explanation="The ANSWER SECTION shows `internal-lab.test. 300 IN A 10.10.5.25`.",
            ),
        ],
    ),
    "lab_http_traffic_inspect": LabFixture(
        id="lab_http_traffic_inspect",
        title="Examing HTTP Request and Response Headers",
        category="Web Application Security",
        scenario=(
            "An API client sent an authentication request to an internal service. "
            "Examine the raw HTTP transaction headers and cookies."
        ),
        simulated_command="curl -i https://internal-lab.test/api/auth",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "HTTP/1.1 200 OK\n"
            "Server: nginx/1.22.1\n"
            "Content-Type: application/json; charset=utf-8\n"
            "Set-Cookie: session_token=tok_991823; Path=/; Secure; HttpOnly; SameSite=Lax\n"
            "X-Frame-Options: DENY\n"
            "Content-Length: 42\n"
            "\n"
            "{\"auth\":true,\"user\":\"auditor\",\"role\":\"read\"}"
        ),
        guidance="Review the HTTP status code, cookie security flags, and response payload.",
        checks=[
            LabCheck(
                id="check_http_status",
                prompt="What HTTP status code was returned by the server?",
                expected_answer="200",
                accepted_synonyms=["200 OK"],
                explanation="`HTTP/1.1 200 OK` indicates a successful request.",
            ),
            LabCheck(
                id="check_cookie_flags",
                prompt="Which flag in the Set-Cookie header prevents JavaScript from reading the session token?",
                expected_answer="HttpOnly",
                accepted_synonyms=["httponly", "Http-Only"],
                explanation="The `HttpOnly` cookie directive prevents client-side scripts from reading `document.cookie`.",
            ),
        ],
    ),
    "lab_linux_log_analysis": LabFixture(
        id="lab_linux_log_analysis",
        title="Detecting Brute-Force SSH Attempts in Authentication Logs",
        category="Linux Fundamentals",
        scenario=(
            "The system administrator noticed an alert regarding high authentication failure volume. "
            "Inspect the synthetic `/var/log/auth.log` extract to identify the attacking IP."
        ),
        simulated_command="grep 'Failed password' /var/log/auth.log | tail -n 4",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "Nov 14 09:15:20 server sshd[4102]: Failed password for invalid user admin from 10.0.0.88 port 51234 ssh2\n"
            "Nov 14 09:15:22 server sshd[4105]: Failed password for invalid user oracle from 10.0.0.88 port 51236 ssh2\n"
            "Nov 14 09:15:24 server sshd[4108]: Failed password for invalid user guest from 10.0.0.88 port 51238 ssh2\n"
            "Nov 14 09:15:26 server sshd[4111]: Failed password for root from 10.0.0.88 port 51240 ssh2"
        ),
        guidance="Identify the offending source IP address and target usernames.",
        checks=[
            LabCheck(
                id="check_attacker_ip",
                prompt="What source IP address generated these repeated failed SSH login attempts?",
                expected_answer="10.0.0.88",
                accepted_synonyms=["IP 10.0.0.88"],
                explanation="Each log line states `from 10.0.0.88`, indicating the brute force source.",
            ),
            LabCheck(
                id="check_target_user",
                prompt="What privileged account username was targeted in the most recent attempt at 09:15:26?",
                expected_answer="root",
                accepted_synonyms=["user root", "root account"],
                explanation="The entry at 09:15:26 states `Failed password for root`.",
            ),
        ],
    ),
    "lab_forensics_triage_inspect": LabFixture(
        id="lab_forensics_triage_inspect",
        title="Identifying Malicious Persistence Indicators in Crontab Triage",
        category="Digital Forensics & Incident Response",
        scenario=(
            "During a scheduled triage audit of an isolated Linux host, "
            "you examine system-wide scheduled tasks to uncover unauthorized persistence mechanisms."
        ),
        simulated_command="cat /etc/crontab",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "SHELL=/bin/sh\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
            "\n"
            "# m h dom mon dow user  command\n"
            "17 * * * * root    cd / && run-parts --report /etc/cron.hourly\n"
            "25 6 * * * root    test -x /usr/sbin/anacron || run-parts --report /etc/cron.daily\n"
            "*/5 * * * * root    /tmp/.systemd_updater.sh >/dev/null 2>&1"
        ),
        guidance="Identify anomalous binaries or scripts scheduled in crontab.",
        checks=[
            LabCheck(
                id="check_malicious_path",
                prompt="What suspicious script path is scheduled to execute every 5 minutes?",
                expected_answer="/tmp/.systemd_updater.sh",
                accepted_synonyms=[".systemd_updater.sh", "/tmp/.systemd_updater"],
                explanation="`*/5 * * * * root /tmp/.systemd_updater.sh` attempts to disguise itself using systemd in the `/tmp` directory.",
            ),
            LabCheck(
                id="check_frequency",
                prompt="How often does this scheduled job trigger according to the cron syntax '*/5 * * * *'?",
                expected_answer="every 5 minutes",
                accepted_synonyms=["5 minutes", "every five minutes"],
                explanation="`*/5` in the minute column executes the task every 5 minutes.",
            ),
        ],
    ),
    "lab_tools_catalog_query": LabFixture(
        id="lab_tools_catalog_query",
        title="Inspecting Internal Tool Catalog Metadata Safely",
        category="Kali Tool Categories",
        scenario=(
            "You are reviewing the capabilities of GNU strings and Ghidra "
            "from the internal offline security toolkit catalog."
        ),
        simulated_command="cat catalog_entry.json",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "{\n"
            "  \"id\": \"strings\",\n"
            "  \"name\": \"GNU strings\",\n"
            "  \"category\": \"Static analysis\",\n"
            "  \"description\": \"Extract printable strings from binary files.\",\n"
            "  \"safe_example\": \"strings -a sample.bin\",\n"
            "  \"network_traffic\": false\n"
            "}"
        ),
        guidance="Review the tool's classification and network behavior.",
        checks=[
            LabCheck(
                id="check_strings_category",
                prompt="What category is GNU strings assigned to in the catalog?",
                expected_answer="Static analysis",
                accepted_synonyms=["static analysis", "Static Analysis"],
                explanation="The catalog JSON clearly specifies `\"category\": \"Static analysis\"`.",
            ),
            LabCheck(
                id="check_network_flag",
                prompt="Does GNU strings generate network traffic according to the catalog? (yes/no)",
                expected_answer="no",
                accepted_synonyms=["false", "n"],
                explanation="`\"network_traffic\": false` verifies that strings operates purely on local files offline.",
            ),
        ],
    ),
    "lab_web_sqli_inspection": LabFixture(
        id="lab_web_sqli_inspection",
        title="Identifying Vulnerable SQL Query Construction Patterns",
        category="Web Application Security",
        scenario=(
            "You are conducting a secure code review of a legacy user lookup endpoint. "
            "Evaluate the database query structure."
        ),
        simulated_command="cat UserLookupService.py",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "def get_user_by_username(user_input):\n"
            "    # Line 2: Insecure query string concatenation\n"
            "    query = f\"SELECT id, email FROM accounts WHERE username = '{user_input}'\"\n"
            "    cursor.execute(query)\n"
            "    return cursor.fetchone()"
        ),
        guidance="Analyze the string formatting method used in the database call.",
        checks=[
            LabCheck(
                id="check_sqli_cause",
                prompt="What coding pattern creates the SQL injection risk in get_user_by_username?",
                expected_answer="string concatenation",
                accepted_synonyms=["f-string", "string formatting", "concatenation", "unparameterized string"],
                explanation="Using an f-string / string concatenation to interpolate `user_input` directly into the query allows malicious SQL syntax injection.",
            ),
            LabCheck(
                id="check_sqli_fix",
                prompt="What standard database mechanism should replace string concatenation to secure this query?",
                expected_answer="parameterized query",
                accepted_synonyms=["prepared statement", "parameterization", "parameterized queries", "prepared statements"],
                explanation="Parameterized queries (prepared statements) bind user input as literal data parameters, preventing SQL syntax alteration.",
            ),
        ],
    ),
    "lab_pcap_scan_inspect": LabFixture(
        id="lab_pcap_scan_inspect",
        title="Identifying TCP SYN Port Sweep in Packet Capture",
        category="Network Defense",
        scenario=(
            "An intrusion detection alert reported suspected reconnaissance activity. "
            "Review the summarized TShark packet output."
        ),
        simulated_command="tshark -r probe.pcap -Y \"tcp.flags.syn == 1 && tcp.flags.ack == 0\" -c 4",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "  1 0.000000 192.168.1.75 -> 192.168.1.10 TCP 60 49152 -> 21 [SYN] Seq=0\n"
            "  2 0.000150 192.168.1.75 -> 192.168.1.10 TCP 60 49153 -> 22 [SYN] Seq=0\n"
            "  3 0.000280 192.168.1.75 -> 192.168.1.10 TCP 60 49154 -> 23 [SYN] Seq=0\n"
            "  4 0.000410 192.168.1.75 -> 192.168.1.10 TCP 60 49155 -> 25 [SYN] Seq=0"
        ),
        guidance="Examine source IP, destination IP, and sequential destination ports.",
        checks=[
            LabCheck(
                id="check_probe_ports",
                prompt="What four well-known ports were probed in sequence by 192.168.1.75?",
                expected_answer="21, 22, 23, 25",
                accepted_synonyms=["21 22 23 25", "21,22,23,25"],
                explanation="The packets target ports 21 (FTP), 22 (SSH), 23 (Telnet), and 25 (SMTP).",
            ),
            LabCheck(
                id="check_scan_type",
                prompt="What type of scan is indicated by SYN packets sent without subsequent ACK completions?",
                expected_answer="SYN scan",
                accepted_synonyms=["TCP SYN scan", "half-open scan", "syn stealth scan"],
                explanation="A TCP SYN scan (or half-open scan) sends SYN packets without completing the full handshake.",
            ),
        ],
    ),
    "lab_malware_strings_inspect": LabFixture(
        id="lab_malware_strings_inspect",
        title="Extracting Observable Indicators via Static Strings",
        category="Malware Analysis",
        scenario=(
            "An analyst quarantined an unidentified executable file `invoice_tracker.exe`. "
            "Without running the binary, static printable strings were extracted offline."
        ),
        simulated_command="strings -n 8 invoice_tracker.exe | grep -iE 'http|key|cmd'",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "cmd.exe /c powershell -enc\n"
            "http://198.51.100.42:8080/stage2.bin\n"
            "RegSetValueExA\n"
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        ),
        guidance="Identify persistence registry keys and C2 download endpoints.",
        checks=[
            LabCheck(
                id="check_c2_url",
                prompt="What full HTTP URL was discovered embedded inside the executable strings?",
                expected_answer="http://198.51.100.42:8080/stage2.bin",
                accepted_synonyms=["198.51.100.42:8080/stage2.bin"],
                explanation="The string extraction clearly shows the staging download URL.",
            ),
            LabCheck(
                id="check_persistence_reg",
                prompt="What Windows registry key path is referenced for persistence?",
                expected_answer="Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                accepted_synonyms=["CurrentVersion\\Run", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
                explanation="The `CurrentVersion\\Run` key is a standard persistence mechanism used to launch programs at logon.",
            ),
        ],
    ),
    "lab_methodology_scope_check": LabFixture(
        id="lab_methodology_scope_check",
        title="Verifying Rules of Engagement Target Scope",
        category="Ethical Methodology",
        scenario=(
            "You are reviewing the approved Rules of Engagement (RoE) document for an upcoming evaluation. "
            "Verify which assets are in scope versus explicitly prohibited."
        ),
        simulated_command="cat roe_scope.txt",
        simulated_output=(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
            "RULES OF ENGAGEMENT - SCOPE DOCUMENT\n"
            "Authorized CIDR: 192.168.10.0/24 (Lab subnet only)\n"
            "Explicitly Excluded Targets:\n"
            "- 192.168.10.1 (Default Gateway / Core Router)\n"
            "- 192.168.10.254 (Domain Controller - Production Backup)\n"
            "Permitted Hours: 09:00 - 17:00 UTC"
        ),
        guidance="Identify target permissions and exclusions.",
        checks=[
            LabCheck(
                id="check_gateway_scope",
                prompt="Is target 192.168.10.1 permitted for active evaluation? (yes/no)",
                expected_answer="no",
                accepted_synonyms=["false", "n"],
                explanation="192.168.10.1 is explicitly listed under 'Explicitly Excluded Targets'.",
            ),
            LabCheck(
                id="check_approved_subnet",
                prompt="What CIDR network block is authorized for evaluation?",
                expected_answer="192.168.10.0/24",
                accepted_synonyms=["192.168.10.0/24 subnet"],
                explanation="The document lists `Authorized CIDR: 192.168.10.0/24`.",
            ),
        ],
    ),
}


# ---------------------------------------------------------------------------
# Lab Evaluation Engine
# ---------------------------------------------------------------------------

def list_lab_fixtures() -> List[Dict[str, Any]]:
    """Return summary of all available simulated lab fixtures."""
    return [
        {
            "id": f.id,
            "title": f.title,
            "category": f.category,
            "scenario": f.scenario,
            "check_count": len(f.checks),
            "safety_label": f.safety_label,
        }
        for f in LAB_FIXTURES.values()
    ]


def get_lab_fixture(fixture_id: str) -> Optional[LabFixture]:
    """Retrieve full lab fixture by ID."""
    return LAB_FIXTURES.get(fixture_id)


def evaluate_lab_exercise(submission: LabSubmission) -> LabEvaluationResult:
    """Evaluate submitted lab answers against the fixture checks."""
    fixture = get_lab_fixture(submission.fixture_id)
    if not fixture:
        return LabEvaluationResult(
            fixture_id=submission.fixture_id,
            title="Unknown Fixture",
            passed=False,
            score_percent=0.0,
            total_checks=0,
            correct_count=0,
            results=[],
            feedback=f"Lab fixture '{submission.fixture_id}' not found.",
        )

    results: List[LabCheckResult] = []
    correct_count = 0

    for check in fixture.checks:
        raw_ans = submission.answers.get(check.id, "").strip()
        user_norm = raw_ans.lower()
        expected_norm = check.expected_answer.lower()
        synonyms = [s.lower() for s in check.accepted_synonyms]

        is_correct = (user_norm == expected_norm) or (user_norm in synonyms)
        if is_correct:
            correct_count += 1

        results.append(
            LabCheckResult(
                check_id=check.id,
                prompt=check.prompt,
                user_answer=raw_ans,
                is_correct=is_correct,
                expected_answer=check.expected_answer,
                explanation=check.explanation,
            )
        )

    total = len(fixture.checks)
    score_percent = round((correct_count / total) * 100, 1) if total > 0 else 0.0
    passed = (score_percent >= 80.0)

    if passed:
        feedback = f"Lab exercise completed successfully! Score: {score_percent}% ({correct_count}/{total} findings verified)."
    else:
        feedback = f"Lab exercise incomplete. Score: {score_percent}% ({correct_count}/{total} findings verified). Review the explanations and retry."

    return LabEvaluationResult(
        fixture_id=fixture.id,
        title=fixture.title,
        passed=passed,
        score_percent=score_percent,
        total_checks=total,
        correct_count=correct_count,
        results=results,
        feedback=feedback,
    )
