"""Predefined exercises and synthetic fixture catalog for Supervised Cybersecurity Lab (Phase 10).

All fixtures and outputs are strictly synthetic, offline, and non-executable.
Every simulated output strictly contains:
[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]
"""

from __future__ import annotations

from typing import Dict, List, Optional
from .models import (
    TargetScope,
    PredefinedAction,
    ExerciseDefinition,
    RiskClassification,
)

SIMULATION_BANNER = (
    "================================================================================\n"
    "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]\n"
    "================================================================================\n"
)


# ==============================================================================
# EXERCISE 1: Linux Filesystem & Directory Inspection
# ==============================================================================
EX_LINUX_FS = ExerciseDefinition(
    exercise_id="ex_linux_fs",
    title="Linux Filesystem Hierarchy & Inspection",
    category="linux_fundamentals",
    description="Inspect standard Linux directories and system files to understand layout and structure.",
    difficulty="beginner",
    scope=TargetScope(
        allowed_hosts=["lab-node-01.internal"],
        allowed_paths=["/", "/etc/", "/var/log/", "/usr/bin/", "/opt/"],
        forbidden_targets=["/root/.ssh/", "/etc/shadow"],
    ),
    learning_objectives=[
        "Learn Linux Filesystem Hierarchy Standard (FHS)",
        "Inspect standard configuration directories (/etc/)",
        "Understand differences between system binaries and user files",
    ],
    allowed_action_types=["fs_list", "fs_stat", "fs_cat"],
    predefined_actions=[
        PredefinedAction(
            action_type="fs_list",
            title="List Root Directory Layout",
            description="Inspect top-level FHS directories on lab-node-01.",
            target="lab-node-01.internal",
            command_preview="ls -la /",
            risk_level=RiskClassification.LOW,
            parameters={"path": "/"},
            simplification_levels=[
                "Analogy: Like viewing the table of contents of an organized filing cabinet.",
                "Decomposition: Runs 'ls -la /' to list root folders: bin, etc, home, var, usr.",
                "Minimal: Shows top-level directories on the system.",
            ],
        ),
        PredefinedAction(
            action_type="fs_cat",
            title="Read OS Release Information",
            description="Examine /etc/os-release to identify distribution and version details.",
            target="lab-node-01.internal",
            command_preview="cat /etc/os-release",
            risk_level=RiskClassification.LOW,
            parameters={"path": "/etc/os-release"},
            simplification_levels=[
                "Analogy: Like checking the vehicle identification number and model year.",
                "Decomposition: Reads the text file containing OS name, version ID, and codename.",
                "Minimal: Displays Debian/Linux version information.",
            ],
        ),
    ],
)

# ==============================================================================
# EXERCISE 2: File Permissions & Ownership Analysis
# ==============================================================================
EX_FILE_PERMS = ExerciseDefinition(
    exercise_id="ex_file_perms",
    title="File Permissions & SUID/SGID Analysis",
    category="linux_security",
    description="Analyze Linux permission bits, numeric notation, SUID flags, and potential misconfigurations.",
    difficulty="beginner",
    scope=TargetScope(
        allowed_hosts=["lab-node-01.internal"],
        allowed_paths=["/opt/lab_apps/", "/bin/", "/usr/bin/"],
        forbidden_targets=["/etc/shadow", "/root/"],
    ),
    learning_objectives=[
        "Interpret read, write, and execute permissions for user, group, and others",
        "Identify SUID (Set User ID) binaries and recognize privilege implications",
        "Audit permissions on application directories in /opt/",
    ],
    allowed_action_types=["perm_check", "suid_audit", "stat_inspect"],
    predefined_actions=[
        PredefinedAction(
            action_type="perm_check",
            title="Audit /opt/lab_apps/ Permissions",
            description="Inspect directory and file permissions in the lab application directory.",
            target="lab-node-01.internal",
            command_preview="ls -la /opt/lab_apps/",
            risk_level=RiskClassification.LOW,
            parameters={"path": "/opt/lab_apps/"},
            simplification_levels=[
                "Analogy: Checking which rooms in an office building are locked or unlocked.",
                "Decomposition: Displays rwxr-xr-x permission strings, owners (app:staff), and file sizes.",
                "Minimal: Lists who can read, edit, or run files in /opt/lab_apps/.",
            ],
        ),
        PredefinedAction(
            action_type="suid_audit",
            title="Find SUID Binaries in /usr/bin",
            description="Scan system binaries for the SUID permission bit (chmod u+s).",
            target="lab-node-01.internal",
            command_preview="find /usr/bin -perm -4000 -ls",
            risk_level=RiskClassification.MEDIUM,
            parameters={"path": "/usr/bin", "perm": "-4000"},
            simplification_levels=[
                "Analogy: Finding keys that give temporary master key privileges to anyone who turns them.",
                "Decomposition: Scans /usr/bin for executable files with the 4000 bit set (passwd, sudo).",
                "Minimal: Lists programs that execute with root privileges.",
            ],
        ),
    ],
)

# ==============================================================================
# EXERCISE 3: Network Interface & Socket Interpretation
# ==============================================================================
EX_NET_INTERFACES = ExerciseDefinition(
    exercise_id="ex_net_interfaces",
    title="Network Interfaces & Listening Sockets",
    category="networking",
    description="Inspect network interfaces, IP addresses, listening TCP/UDP ports, and active sockets.",
    difficulty="intermediate",
    scope=TargetScope(
        allowed_hosts=["lab-node-01.internal", "192.0.2.10"],
        allowed_cidrs=["192.0.2.0/24"],
        allowed_ports=[22, 53, 80, 443, 8080],
        forbidden_targets=["*external*", "0.0.0.0/0"],
    ),
    learning_objectives=[
        "Examine network interface status and assigned IPv4/IPv6 addresses",
        "Correlate listening network sockets with local services",
        "Differentiate between loopback-bound (127.0.0.1) and publicly exposed (0.0.0.0) services",
    ],
    allowed_action_types=["net_interfaces", "net_sockets", "net_routes"],
    predefined_actions=[
        PredefinedAction(
            action_type="net_interfaces",
            title="Display Interface Details",
            description="Show IP addresses and link states for all interfaces (eth0, lo).",
            target="192.0.2.10",
            command_preview="ip -br addr show",
            risk_level=RiskClassification.LOW,
            parameters={"command": "ip"},
            simplification_levels=[
                "Analogy: Checking the list of telephone lines plugged into the office switchboard.",
                "Decomposition: Lists interface names (lo, eth0), status (UP/DOWN), and CIDR addresses.",
                "Minimal: Shows the computer's IP addresses.",
            ],
        ),
        PredefinedAction(
            action_type="net_sockets",
            title="Audit Listening TCP/UDP Sockets",
            description="List all active listening ports and process associations.",
            target="192.0.2.10",
            command_preview="ss -tulnp",
            risk_level=RiskClassification.LOW,
            parameters={"command": "ss"},
            simplification_levels=[
                "Analogy: Checking which doors are unlocked and which guard is standing at each door.",
                "Decomposition: Inspects TCP/UDP ports: 22 (ssh), 80 (nginx), 53 (dns) and process names.",
                "Minimal: Shows which server programs are waiting for incoming connections.",
            ],
        ),
    ],
)

# ==============================================================================
# EXERCISE 4: Service Configuration Auditing
# ==============================================================================
EX_SERVICE_CONFIGS = ExerciseDefinition(
    exercise_id="ex_service_configs",
    title="Service Configuration Hardening (SSH & Nginx)",
    category="system_hardening",
    description="Inspect web server and remote access configurations to identify security vulnerabilities.",
    difficulty="intermediate",
    scope=TargetScope(
        allowed_hosts=["lab-node-01.internal"],
        allowed_paths=["/etc/nginx/", "/etc/ssh/"],
        forbidden_targets=["/etc/shadow", "/root/"],
    ),
    learning_objectives=[
        "Audit OpenSSH daemon settings for password authentication and root login restrictions",
        "Review Nginx VirtualHost configurations for secure headers and directory execution rules",
        "Formulate configuration hardening changes based on CIS Benchmarks",
    ],
    allowed_action_types=["config_read", "config_syntax_test"],
    predefined_actions=[
        PredefinedAction(
            action_type="config_read",
            title="Review OpenSSH Daemon Config",
            description="Inspect /etc/ssh/sshd_config to assess authentication security.",
            target="lab-node-01.internal",
            command_preview="cat /etc/ssh/sshd_config",
            risk_level=RiskClassification.LOW,
            parameters={"path": "/etc/ssh/sshd_config"},
            simplification_levels=[
                "Analogy: Reviewing the building security handbook rules on who is given a master key.",
                "Decomposition: Checks PermitRootLogin, PasswordAuthentication, and MaxAuthTries.",
                "Minimal: Displays the SSH remote login configuration file.",
            ],
        ),
        PredefinedAction(
            action_type="config_read",
            title="Review Nginx VirtualHost Config",
            description="Inspect /etc/nginx/sites-available/default for web server settings.",
            target="lab-node-01.internal",
            command_preview="cat /etc/nginx/sites-available/default",
            risk_level=RiskClassification.LOW,
            parameters={"path": "/etc/nginx/sites-available/default"},
            simplification_levels=[
                "Analogy: Checking the receptionist desk handbook on how visitors are directed.",
                "Decomposition: Inspects server block: root path, PHP fastcgi rules, and directory indexing.",
                "Minimal: Displays the web server site configuration.",
            ],
        ),
    ],
)

# ==============================================================================
# EXERCISE 5: Synthetic HTTP Request & Response Analysis
# ==============================================================================
EX_HTTP_RECON = ExerciseDefinition(
    exercise_id="ex_http_recon",
    title="Synthetic HTTP Headers & Security Flags",
    category="web_security",
    description="Inspect simulated HTTP request and response headers to identify missing security headers and cookies.",
    difficulty="intermediate",
    scope=TargetScope(
        allowed_hosts=["lab-web-01.internal", "192.0.2.50"],
        allowed_ports=[80, 443, 8080],
        forbidden_targets=["*external*", "public-internet"],
    ),
    learning_objectives=[
        "Inspect HTTP response status codes and server header disclosures",
        "Evaluate cookie security flags (Secure, HttpOnly, SameSite)",
        "Audit defensive security headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options)",
    ],
    allowed_action_types=["http_get_headers", "http_cookie_check"],
    predefined_actions=[
        PredefinedAction(
            action_type="http_get_headers",
            title="Fetch HTTP Response Headers",
            description="Send a simulated HTTP HEAD request to lab-web-01.internal:8080.",
            target="lab-web-01.internal",
            command_preview="curl -I http://lab-web-01.internal:8080/",
            risk_level=RiskClassification.LOW,
            parameters={"host": "lab-web-01.internal", "port": 8080, "path": "/"},
            simplification_levels=[
                "Analogy: Reading the return address label and certified postage stamps on an envelope.",
                "Decomposition: Examines HTTP/1.1 200 OK, Server header, Content-Type, and security headers.",
                "Minimal: Shows the technical header information sent by the web server.",
            ],
        ),
    ],
)

# ==============================================================================
# EXERCISE 6: Mock Security Log Triage & Filtering
# ==============================================================================
EX_SECURITY_LOGS = ExerciseDefinition(
    exercise_id="ex_security_logs",
    title="Security Log Analysis & Incident Triage",
    category="incident_triage",
    description="Analyze simulated system authentication and audit logs to identify intrusion indicators.",
    difficulty="intermediate",
    scope=TargetScope(
        allowed_hosts=["lab-node-01.internal"],
        allowed_paths=["/var/log/"],
        forbidden_targets=["/etc/shadow", "/root/"],
    ),
    learning_objectives=[
        "Filter authentication logs for repeated failed logins and brute-force indicators",
        "Correlate timestamps between connection attempts and session opens",
        "Identify suspicious command executions in audit logs",
    ],
    allowed_action_types=["log_grep", "log_tail"],
    predefined_actions=[
        PredefinedAction(
            action_type="log_grep",
            title="Grep Failed SSH Authentications",
            description="Search /var/log/auth.log for failed password attempts.",
            target="lab-node-01.internal",
            command_preview="grep 'Failed password' /var/log/auth.log",
            risk_level=RiskClassification.LOW,
            parameters={"log": "/var/log/auth.log", "pattern": "Failed password"},
            simplification_levels=[
                "Analogy: Scanning the building visitor badge log for entries marked 'Denied Entry'.",
                "Decomposition: Filters lines with 'Failed password', extracting IP addresses and usernames.",
                "Minimal: Lists failed password attempts from the log file.",
            ],
        ),
    ],
)

# ==============================================================================
# EXERCISE 7: Predefined Packet & Traffic Interpretation
# ==============================================================================
EX_PACKET_ANALYSIS = ExerciseDefinition(
    exercise_id="ex_packet_analysis",
    title="Predefined Packet Capture & Protocol Analysis",
    category="network_defense",
    description="Examine synthetic PCAP packet summaries to identify anomalous protocol traffic and ARP spoofing.",
    difficulty="advanced",
    scope=TargetScope(
        allowed_hosts=["lab-node-01.internal"],
        allowed_paths=["/opt/pcaps/"],
        forbidden_targets=["*live-capture*", "promiscuous-interface"],
    ),
    learning_objectives=[
        "Analyze TCP 3-way handshakes and connection teardowns from packet summaries",
        "Identify ARP spoofing / duplicate MAC indicators in packet traces",
        "Recognize DNS query volume spikes and anomalous record requests",
    ],
    allowed_action_types=["pcap_summary", "pcap_filter"],
    predefined_actions=[
        PredefinedAction(
            action_type="pcap_summary",
            title="Summarize Internal VLAN Traffic PCAP",
            description="Inspect packet count and protocol distribution in sample_vlan.pcap.",
            target="lab-node-01.internal",
            command_preview="tcpdump -r /opt/pcaps/sample_vlan.pcap -n -c 10",
            risk_level=RiskClassification.LOW,
            parameters={"pcap": "/opt/pcaps/sample_vlan.pcap", "count": 10},
            simplification_levels=[
                "Analogy: Reviewing an air traffic radar log recording planes taking off and landing.",
                "Decomposition: Reads the inert pcap file and summarizes timestamps, source/dest IPs, and flags.",
                "Minimal: Displays the first 10 packets recorded in the network capture file.",
            ],
        ),
    ],
)

# ==============================================================================
# EXERCISE 8: Incident Response & Containment Decision
# ==============================================================================
EX_IR_CONTAINMENT = ExerciseDefinition(
    exercise_id="ex_ir_containment",
    title="Supervised Incident Containment & Host Isolation",
    category="incident_response",
    description="Evaluate compromised host containment options and execute simulated network isolation.",
    difficulty="advanced",
    scope=TargetScope(
        allowed_hosts=["db-tier1-node.internal", "192.0.2.100"],
        allowed_cidrs=["192.0.2.0/24"],
        forbidden_targets=["production", "internet"],
    ),
    learning_objectives=[
        "Apply the Order of Volatility during live incident containment",
        "Execute simulated programmatic host isolation without losing volatile RAM",
        "Audit containment commands in the append-only journal",
    ],
    allowed_action_types=["ir_isolate_host", "ir_dump_ram_summary", "ir_quiesce_db"],
    predefined_actions=[
        PredefinedAction(
            action_type="ir_isolate_host",
            title="Execute Network-Level Host Isolation",
            description="Isolate db-tier1-node at the virtual switch level while preserving management console.",
            target="db-tier1-node.internal",
            command_preview="hypervisor-cli isolate --node db-tier1-node --allow-mgmt",
            risk_level=RiskClassification.HIGH,
            parameters={"node": "db-tier1-node.internal", "action": "isolate"},
            simplification_levels=[
                "Analogy: Closing the airlock to quarantine a contaminated room without cutting the life support.",
                "Decomposition: Blocks VLAN routing to prevent malware spread while leaving power and RAM intact.",
                "Minimal: Disconnects the server from the internal network to contain malware.",
            ],
        ),
    ],
)

# Complete Exercise Catalog
EXERCISE_CATALOG: Dict[str, ExerciseDefinition] = {
    EX_LINUX_FS.exercise_id: EX_LINUX_FS,
    EX_FILE_PERMS.exercise_id: EX_FILE_PERMS,
    EX_NET_INTERFACES.exercise_id: EX_NET_INTERFACES,
    EX_SERVICE_CONFIGS.exercise_id: EX_SERVICE_CONFIGS,
    EX_HTTP_RECON.exercise_id: EX_HTTP_RECON,
    EX_SECURITY_LOGS.exercise_id: EX_SECURITY_LOGS,
    EX_PACKET_ANALYSIS.exercise_id: EX_PACKET_ANALYSIS,
    EX_IR_CONTAINMENT.exercise_id: EX_IR_CONTAINMENT,
}


# ==============================================================================
# Predefined Synthetic Simulation Fixtures (100% Deterministic & Inert)
# ==============================================================================
SIMULATED_FIXTURES: Dict[str, str] = {
    "ls -la /": (
        f"{SIMULATION_BANNER}"
        "total 64\n"
        "drwxr-xr-x  18 root root  4096 Nov 14 04:00 .\n"
        "drwxr-xr-x  18 root root  4096 Nov 14 04:00 ..\n"
        "lrwxrwxrwx   1 root root     7 Nov 10 12:00 bin -> usr/bin\n"
        "drwxr-xr-x   3 root root  4096 Nov 14 04:00 boot\n"
        "drwxr-xr-x   5 root root  4096 Nov 14 04:00 dev\n"
        "drwxr-xr-x 112 root root  4096 Nov 14 04:10 etc\n"
        "drwxr-xr-x   3 root root  4096 Nov 10 12:00 home\n"
        "drwxr-xr-x   4 root root  4096 Nov 14 04:00 opt\n"
        "drwxr-xr-x  12 root root  4096 Nov 14 04:00 var\n"
        "drwxr-xr-x  10 root root  4096 Nov 10 12:00 usr\n"
    ),
    "cat /etc/os-release": (
        f"{SIMULATION_BANNER}"
        "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"
        "NAME=\"Debian GNU/Linux\"\n"
        "VERSION_ID=\"12\"\n"
        "VERSION=\"12 (bookworm)\"\n"
        "VERSION_CODENAME=bookworm\n"
        "ID=debian\n"
        "HOME_URL=\"https://www.debian.org/\"\n"
    ),
    "ls -la /opt/lab_apps/": (
        f"{SIMULATION_BANNER}"
        "total 24\n"
        "drwxr-xr-x 2 app-admin staff 4096 Nov 14 04:12 .\n"
        "drwxr-xr-x 4 root      root  4096 Nov 14 04:00 ..\n"
        "-rwxr-xr-x 1 app-admin staff 8192 Nov 14 04:12 server.py\n"
        "-rw-r--r-- 1 app-admin staff  512 Nov 14 04:12 config.yaml\n"
        "-rw-rw-rw- 1 app-admin staff 1024 Nov 14 04:12 world_writable_note.txt\n"
    ),
    "find /usr/bin -perm -4000 -ls": (
        f"{SIMULATION_BANNER}"
        "  131102     60 -rwsr-xr-x   1 root     root        59976 Nov 10 12:00 /usr/bin/passwd\n"
        "  131105    180 -rwsr-xr-x   1 root     root       182600 Nov 10 12:00 /usr/bin/sudo\n"
        "  131108     84 -rwsr-xr-x   1 root     root        84520 Nov 10 12:00 /usr/bin/chfn\n"
        "  131110     48 -rwsr-xr-x   1 root     root        48120 Nov 10 12:00 /usr/bin/newgrp\n"
    ),
    "ip -br addr show": (
        f"{SIMULATION_BANNER}"
        "lo               UNKNOWN        127.0.0.1/8 ::1/128\n"
        "eth0             UP             192.0.2.10/24 2001:db8::10/64\n"
        "docker0          DOWN           172.17.0.1/16\n"
    ),
    "ss -tulnp": (
        f"{SIMULATION_BANNER}"
        "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess\n"
        "tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:((\"sshd\",pid=1024,fd=3))\n"
        "tcp   LISTEN 0      511          0.0.0.0:80         0.0.0.0:*    users:((\"nginx\",pid=1140,fd=6))\n"
        "tcp   LISTEN 0      128        127.0.0.1:5432       0.0.0.0:*    users:((\"postgres\",pid=980,fd=5))\n"
        "udp   UNCONN 0      0          127.0.0.1:53         0.0.0.0:*    users:((\"named\",pid=812,fd=7))\n"
    ),
    "cat /etc/ssh/sshd_config": (
        f"{SIMULATION_BANNER}"
        "# OpenSSH Daemon Configuration - Lab Fixture\n"
        "Port 22\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication yes\n"
        "PubkeyAuthentication yes\n"
        "X11Forwarding no\n"
        "MaxAuthTries 4\n"
    ),
    "cat /etc/nginx/sites-available/default": (
        f"{SIMULATION_BANNER}"
        "server {\n"
        "    listen 80 default_server;\n"
        "    root /var/www/html;\n"
        "    index index.html index.php;\n\n"
        "    location / {\n"
        "        try_files $uri $uri/ =404;\n"
        "    }\n\n"
        "    location ~ \\.php$ {\n"
        "        include snippets/fastcgi-php.conf;\n"
        "        fastcgi_pass unix:/var/run/php/php8.2-fpm.sock;\n"
        "    }\n"
        "}\n"
    ),
    "curl -I http://lab-web-01.internal:8080/": (
        f"{SIMULATION_BANNER}"
        "HTTP/1.1 200 OK\n"
        "Date: Sat, 14 Nov 2026 05:00:00 GMT\n"
        "Server: nginx/1.22.1 (Debian)\n"
        "Content-Type: text/html; charset=UTF-8\n"
        "Connection: keep-alive\n"
        "Set-Cookie: session_id=abc123456789; Path=/; HttpOnly\n"
        "# WARNING: Missing X-Frame-Options, X-Content-Type-Options, Content-Security-Policy\n"
    ),
    "grep 'Failed password' /var/log/auth.log": (
        f"{SIMULATION_BANNER}"
        "Nov 14 03:10:02 lab-node-01 sshd[4102]: Failed password for invalid user admin from 192.0.2.140 port 48120 ssh2\n"
        "Nov 14 03:10:08 lab-node-01 sshd[4105]: Failed password for invalid user root from 192.0.2.140 port 48122 ssh2\n"
        "Nov 14 03:10:14 lab-node-01 sshd[4109]: Failed password for invalid user guest from 192.0.2.140 port 48124 ssh2\n"
    ),
    "tcpdump -r /opt/pcaps/sample_vlan.pcap -n -c 10": (
        f"{SIMULATION_BANNER}"
        "reading from file /opt/pcaps/sample_vlan.pcap, link-type EN10MB (Ethernet)\n"
        "04:15:01.120 IP 192.0.2.10.45120 > 192.0.2.50.80: Flags [S], seq 12849102, win 64240, length 0\n"
        "04:15:01.122 IP 192.0.2.50.80 > 192.0.2.10.45120: Flags [S.], seq 9812401, ack 12849103, win 65160, length 0\n"
        "04:15:01.123 IP 192.0.2.10.45120 > 192.0.2.50.80: Flags [.], ack 1, win 64240, length 0\n"
        "04:15:01.125 ARP, Request who-has 192.0.2.1 tell 192.0.2.10, length 28\n"
        "04:15:01.126 ARP, Reply 192.0.2.1 is-at 52:54:00:12:34:56, length 28\n"
    ),
    "hypervisor-cli isolate --node db-tier1-node --allow-mgmt": (
        f"{SIMULATION_BANNER}"
        "[STATUS] Hypervisor vSwitch rule applied successfully.\n"
        "[TARGET] Node 'db-tier1-node.internal' isolated from VLAN 10 (Production Network).\n"
        "[MGMT] Out-of-band management console port retained on 10.0.99.5:443.\n"
        "[INTEGRITY] VM power state preserved; active RAM and database storage quiesce ready.\n"
    ),
}


def get_all_exercises() -> List[ExerciseDefinition]:
    """Return all predefined supervised lab exercises."""
    return list(EXERCISE_CATALOG.values())


def get_exercise(exercise_id: str) -> Optional[ExerciseDefinition]:
    """Retrieve an exercise by identifier."""
    return EXERCISE_CATALOG.get(exercise_id)
