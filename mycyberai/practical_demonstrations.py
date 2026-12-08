"""Practical Demonstration Mode: Educational Cybersecurity Experiments Catalog and Workflow.

Implements the 11-experiment catalog:
1. C programming and compilation
2. Toy firmware structure
3. ELF file inspection
4. Binary strings and symbols
5. Assembly and disassembly basics
6. File permissions
7. Process inspection
8. Network protocol simulation
9. Secure versus insecure input handling
10. Firmware update signature verification using synthetic data
11. Vulnerability identification and remediation in toy programs

Includes:
- Natural request intent matching
- Explicit plan proposal and approval token generation
- Isolated offline execution via OfflineExperimentExecutor
- Beginner-friendly line-by-line explanations
- Clear distinction between Linux demonstration binaries and physical microcontroller firmware
- x.x simplification support
- Complete audit receipts
"""
from dataclasses import dataclass, field
import hashlib
import json
import re
from typing import Any

from .offline_executor import (
    OfflineExperimentExecutor,
    compute_plan_hash,
)

_DEFAULT_EXECUTOR = OfflineExperimentExecutor()


# -------------------------------------------------------------------------------------------------
# 11-Experiment Catalog Definitions
# -------------------------------------------------------------------------------------------------

EXPERIMENTS: dict[str, dict[str, Any]] = {
    'c_compilation': {
        'id': 'c_compilation',
        'title': 'C Programming and Compilation',
        'category': 'Software Fundamentals',
        'objective': 'Understand how C source code compiles into machine code and CPU instructions.',
        'keywords': ('c program', 'compile', 'compilation', 'gcc', 'source code to binary', 'build c'),
        'fixture_files': {
            'main.c': (
                '#include <stdio.h>\n\n'
                'int compute_value(int a, int b) {\n'
                '    return a * b + 42;\n'
                '}\n\n'
                'int main(void) {\n'
                '    int result = compute_value(10, 5);\n'
                '    printf("[MyCyberAI Demo] Toy C calculation: %d\\n", result);\n'
                '    return 0;\n'
                '}\n'
            )
        },
        'commands': [
            'gcc -Wall -O2 -o toy_program main.c',
            './toy_program',
        ],
        'expected_effects': [
            'Compiles main.c into an executable binary "toy_program" with all compiler warnings enabled (-Wall) and optimization level 2 (-O2).',
            'Executes the compiled binary within the isolated sandbox and captures stdout.',
        ],
        'simulated_outputs': {
            'gcc -Wall -O2 -o toy_program main.c': (0, '', ''),
            './toy_program': (0, '[MyCyberAI Demo] Toy C calculation: 92\n', ''),
        },
        'beginner_explanation': (
            '### 1. What happens during C compilation?\n'
            '- **Source Code (`main.c`)**: Human-readable text written in the C language.\n'
            '- **Compiler (`gcc`)**: A program that translates C code into machine code (raw 1s and 0s) that the CPU understands.\n'
            '- **Compiler Flags**:\n'
            '  - `-Wall`: Enables "all compiler warnings" to help programmers identify potential logic and syntax issues early.\n'
            '  - `-O2`: Applies standard optimization passes to make the code faster and more compact.\n'
            '  - `-o toy_program`: Names the output binary file.\n\n'
            '### 2. Execution Observation:\n'
            '- The resulting executable ran and produced output `Toy C calculation: 92`.\n'
            '- Exit code was `0`, signaling normal successful completion.\n\n'
            '### 3. Key Takeaway:\n'
            'Compiling code converts human logic into binary CPU instructions. In cybersecurity, understanding compilation '
            'helps security analysts inspect compiled software when original source code is unavailable.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. You write C code in a text file.\n'
            '2. The compiler checks for errors and builds an executable binary.\n'
            '3. The computer runs the binary instructions directly.'
        ),
        'hardware_distinction': (
            'Note: This demonstration creates an x86_64 or ARM Linux executable running in user-space. '
            'It is not bare-metal firmware running on physical microcontroller hardware.'
        ),
    },

    'toy_firmware_struct': {
        'id': 'toy_firmware_struct',
        'title': 'Toy Firmware Structure',
        'category': 'Firmware Security',
        'objective': 'Inspect the binary structure of a firmware image, including magic bytes, headers, and payload offsets.',
        'keywords': ('firmware', 'firmware structure', 'toy firmware', 'firmware security', 'magic bytes', 'bootloader image'),
        'fixture_files': {
            'toy_firmware.bin': (
                # 16-byte synthetic header: 'FIRM' (4) + Version 0x0100 (4) + Size 256 (4) + CRC 0x9E2B5A10 (4) + payload
                b'FIRM\x00\x01\x00\x00\x00\x01\x00\x00\x10\x5a\x2b\x9e' + b'\x90' * 64 + b'HELLO_BOOTLOADER' + b'\x00' * 176
            ),
            'parse_header.py': (
                'import struct\n'
                'with open("toy_firmware.bin", "rb") as f:\n'
                '    data = f.read(16)\n'
                'magic, ver, size, crc = struct.unpack("<4sIII", data)\n'
                'print(f"Magic: {magic.decode(errors=\'replace\')} (Hex: {magic.hex()})")\n'
                'print(f"Version: {ver >> 8}.{ver & 0xFF}")\n'
                'print(f"Payload Size: {size} bytes")\n'
                'print(f"Header Checksum: 0x{crc:08X}")\n'
            ),
        },
        'commands': [
            'python3 parse_header.py',
            'strings toy_firmware.bin',
        ],
        'expected_effects': [
            'Parses the 16-byte binary header of toy_firmware.bin and displays metadata fields.',
            'Extracts printable ASCII strings embedded within the firmware payload.',
        ],
        'simulated_outputs': {
            'python3 parse_header.py': (
                0,
                'Magic: FIRM (Hex: 4649524d)\nVersion: 1.0\nPayload Size: 256 bytes\nHeader Checksum: 0x9E2B5A10\n',
                '',
            ),
            'strings toy_firmware.bin': (
                0,
                'FIRM\nHELLO_BOOTLOADER\n',
                '',
            ),
        },
        'beginner_explanation': (
            '### 1. What is a Firmware Image?\n'
            '- In embedded systems, firmware is stored in non-volatile flash memory.\n'
            '- The bootloader (like U-Boot) must verify what it is about to boot before executing it.\n\n'
            '### 2. Header Dissection:\n'
            '- **Magic Bytes (`4649524d` / "FIRM")**: A unique signature at byte 0 confirming this file is indeed firmware intended for this device.\n'
            '- **Version (`1.0`)**: Prevents accidental downgrades to older vulnerable software.\n'
            '- **Payload Size (`256 bytes`)**: Tells the bootloader how many bytes to copy into RAM.\n'
            '- **Checksum / CRC32 (`0x9E2B5A10`)**: Detects accidental flash corruption during transmission.\n\n'
            '### 3. Strings Inside the Image:\n'
            '- Running `strings` reveals embedded ASCII markers like `HELLO_BOOTLOADER`, giving clues about the binary purpose.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. Firmware has a "name tag" (magic bytes) so the device knows it is valid.\n'
            '2. The header tells the device how big the code is and what version it is.\n'
            '3. The rest of the file is the actual machine instructions the device executes.'
        ),
        'hardware_distinction': (
            'CRITICAL DISTINCTION: This is a synthetic toy image analyzed in an isolated software folder. '
            'It does NOT interact with physical hardware buses (JTAG, UART, SPI) or flash actual microcontroller ROM chips.'
        ),
    },

    'elf_inspection': {
        'id': 'elf_inspection',
        'title': 'ELF File Inspection (readelf)',
        'category': 'Binary Analysis',
        'objective': 'Examine the standard Linux executable format (ELF) headers and section table.',
        'keywords': ('elf', 'readelf', 'binary header', 'executable format', 'elf inspection', 'elf sections'),
        'fixture_files': {
            'toy_app.elf': (
                b'\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00'  # 64-bit ELF header magic
                b'\x02\x00\x3e\x00\x01\x00\x00\x00\x60\x10\x00\x00\x00\x00\x00\x00'
                + b'\x00' * 128
            )
        },
        'commands': [
            'readelf -h toy_app.elf',
            'readelf -S toy_app.elf',
        ],
        'expected_effects': [
            'Reads and formats the ELF file header (architecture, entry point, endianness).',
            'Lists ELF section headers (.text, .rodata, .data, .bss).',
        ],
        'simulated_outputs': {
            'readelf -h toy_app.elf': (
                0,
                'ELF Header:\n'
                '  Magic:   7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00\n'
                '  Class:                             ELF64\n'
                '  Data:                              2\'s complement, little endian\n'
                '  Version:                           1 (current)\n'
                '  OS/ABI:                            UNIX - System V\n'
                '  Type:                              EXEC (Executable file)\n'
                '  Machine:                           Advanced Micro Devices X86-64\n'
                '  Entry point address:               0x1060\n',
                '',
            ),
            'readelf -S toy_app.elf': (
                0,
                'There are 4 section headers, starting at offset 0x40:\n\n'
                'Section Headers:\n'
                '  [Nr] Name              Type             Address           Offset   Size\n'
                '  [ 1] .text             PROGBITS         0000000000001060  00001060 00000200\n'
                '  [ 2] .rodata           PROGBITS         0000000000002000  00002000 00000080\n'
                '  [ 3] .data             PROGBITS         0000000000003000  00003000 00000040\n'
                '  [ 4] .bss              NOBITS           0000000000003040  00003040 00000020\n',
                '',
            ),
        },
        'beginner_explanation': (
            '### 1. What is an ELF file?\n'
            '- ELF stands for **Executable and Linkable Format**. It is the standard format used by Linux for executables, object files, and shared libraries.\n\n'
            '### 2. Header Fields Explained:\n'
            '- `Magic: 7f 45 4c 46`: The 4 bytes that spell `\\x7fELF` identifying this file format.\n'
            '- `Class: ELF64`: Designed for 64-bit processors.\n'
            '- `Data: 2\'s complement, little endian`: Lowest-order byte is stored at the lowest address.\n'
            '- `Entry point address: 0x1060`: The exact memory location where execution begins when the program starts.\n\n'
            '### 3. Key Sections:\n'
            '- `.text`: Contains the actual compiled CPU machine instructions (read-only and executable).\n'
            '- `.rodata`: Holds read-only data, such as hardcoded string literals.\n'
            '- `.data`: Holds initialized global and static variables.\n'
            '- `.bss`: Reserves memory space for uninitialized global variables.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. ELF is the blueprint of a Linux program.\n'
            '2. The header tells the OS what CPU it needs and where to start.\n'
            '3. The sections separate code from data so the program runs safely.'
        ),
        'hardware_distinction': (
            'Note: Microcontrollers often boot raw flat binaries (.bin) or Intel HEX files directly from address 0x08000000, '
            'without the ELF headers Linux uses to manage dynamic memory.'
        ),
    },

    'binary_strings': {
        'id': 'binary_strings',
        'title': 'Binary Strings and Symbols',
        'category': 'Reverse Engineering Clues',
        'objective': 'Extract human-readable strings and function symbols to gather analytical clues.',
        'keywords': ('strings', 'symbols', 'nm', 'symbol table', 'extract strings', 'binary inspection'),
        'fixture_files': {
            'toy_binary': (
                b'\x7fELF\x02\x01\x01\x00' + b'\x00' * 20
                + b'/etc/service_config.json\x00'
                + b'Authorization token verification started\x00'
                + b'Error: Access denied for unauthenticated role\x00'
                + b'\x90' * 50
            )
        },
        'commands': [
            'strings toy_binary',
            'nm toy_binary',
        ],
        'expected_effects': [
            'Extracts printable ASCII sequences of 4 or more characters from the binary.',
            'Lists symbol names defined or referenced in the binary.',
        ],
        'simulated_outputs': {
            'strings toy_binary': (
                0,
                '/etc/service_config.json\n'
                'Authorization token verification started\n'
                'Error: Access denied for unauthenticated role\n',
                '',
            ),
            'nm toy_binary': (
                0,
                '0000000000001149 T main\n'
                '0000000000001129 T verify_auth_token\n'
                '                 U printf\n',
                '',
            ),
        },
        'beginner_explanation': (
            '### 1. What does `strings` do?\n'
            '- Scans the binary file for sequences of 4 or more consecutive printable ASCII characters.\n'
            '- In this demo, it uncovers `/etc/service_config.json` and error messages.\n'
            '- **Important Security Insight**: Strings are clues, not vulnerabilities. They give researchers hints about file paths and behavior, but human analysis is needed to identify any flaws.\n\n'
            '### 2. What does `nm` do?\n'
            '- Displays the symbol table (function and variable names).\n'
            '- `T main`: Function `main` is defined in the text section.\n'
            '- `T verify_auth_token`: A function name giving clues about authentication logic.\n'
            '- `U printf`: An undefined symbol imported from the C standard library (glibc).'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. `strings` finds readable words hidden in binary files.\n'
            '2. `nm` lists function names.\n'
            '3. They are helpful clues for researchers studying how a program works.'
        ),
        'hardware_distinction': (
            'Note: In stripped production binaries or embedded microcontrollers, symbol tables are often removed to save flash storage.'
        ),
    },

    'assembly_basics': {
        'id': 'assembly_basics',
        'title': 'Assembly and Disassembly Basics',
        'category': 'Reverse Engineering',
        'objective': 'Read disassembled x86_64 CPU instructions using objdump.',
        'keywords': ('assembly', 'disassembly', 'objdump', 'asm', 'machine instructions', 'reverse engineering basics'),
        'fixture_files': {
            'toy_func.o': (
                b'\x7fELF\x02\x01\x01\x00' + b'\x00' * 16
                + b'\x55\x48\x89\xe5\x89\x7d\xfc\x89\x75\xf8\x8b\x55\xfc\x8b\x45\xf8\x01\xd0\x5d\xc3'
            )
        },
        'commands': [
            'objdump -d toy_func.o',
        ],
        'expected_effects': [
            'Disassembles machine bytecode into human-readable assembly instructions.',
        ],
        'simulated_outputs': {
            'objdump -d toy_func.o': (
                0,
                'toy_func.o:     file format elf64-x86-64\n\n'
                'Disassembly of section .text:\n\n'
                '0000000000000000 <add_values>:\n'
                '   0:   55                      push   %rbp\n'
                '   1:   48 89 e5                mov    %rsp,%rbp\n'
                '   4:   89 7d fc                mov    %edi,-0x4(%rbp)\n'
                '   7:   89 75 f8                mov    %esi,-0x8(%rbp)\n'
                '   a:   8b 55 fc                mov    -0x4(%rbp),%edx\n'
                '   d:   8b 45 f8                mov    -0x8(%rbp),%eax\n'
                '  10:   01 d0                   add    %edx,%eax\n'
                '  12:   5d                      pop    %rbp\n'
                '  13:   c3                      ret\n',
                '',
            ),
        },
        'beginner_explanation': (
            '### 1. What is Assembly Language?\n'
            '- The lowest-level human-readable programming language, directly corresponding to CPU machine instructions.\n\n'
            '### 2. Line-by-Line Breakdown:\n'
            '- `push %rbp` & `mov %rsp,%rbp`: **Function Prologue**. Sets up the stack frame for this function.\n'
            '- `mov %edi,-0x4(%rbp)`: Saves the first function argument from register `edi` onto the local stack.\n'
            '- `mov %esi,-0x8(%rbp)`: Saves the second argument from register `esi`.\n'
            '- `add %edx,%eax`: Adds the two values together; the result is placed in register `eax`.\n'
            '- `pop %rbp` & `ret`: **Function Epilogue**. Restores the caller stack and returns with the result in `eax`.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. Assembly is the direct language of the processor.\n'
            '2. It moves numbers into registers, adds them together, and returns the result.\n'
            '3. Disassemblers turn machine bytes back into these readable steps.'
        ),
        'hardware_distinction': (
            'Note: Microcontrollers often use ARM Thumb, RISC-V, or MIPS architectures with different registers (e.g. r0-r3) than x86_64.'
        ),
    },

    'file_permissions': {
        'id': 'file_permissions',
        'title': 'Linux File Permissions and Boundaries',
        'category': 'System Hardening',
        'objective': 'Understand owner/group/other permission bits and how chmod restricts access.',
        'keywords': ('permissions', 'chmod', 'file permissions', 'access control', 'privilege boundaries', 'read write execute'),
        'fixture_files': {
            'secret_key.pem': '-----BEGIN PRIVATE KEY-----\nFICTIONAL_DEMO_KEY\n-----END PRIVATE KEY-----\n'
        },
        'commands': [
            'ls -l secret_key.pem',
            'chmod 600 secret_key.pem',
            'ls -l secret_key.pem',
        ],
        'expected_effects': [
            'Displays initial permissions for secret_key.pem.',
            'Changes permissions to read/write for owner only (mode 600).',
            'Displays verified updated permissions.',
        ],
        'simulated_outputs': {
            'ls -l secret_key.pem': (
                0,
                '-rw-r--r-- 1 student training 60 Nov 12 10:00 secret_key.pem\n',
                '',
            ),
            'chmod 600 secret_key.pem': (0, '', ''),
        },
        'beginner_explanation': (
            '### 1. Understanding Linux Permissions:\n'
            '- The 9 permission bits are grouped into three sets of three: `[Owner][Group][Others]`.\n'
            '- Initial state: `-rw-r--r--`\n'
            '  - Owner: `rw-` (Read + Write)\n'
            '  - Group: `r--` (Read only)\n'
            '  - Others: `r--` (Any user on the system can read this secret key!)\n\n'
            '### 2. Hardening with `chmod 600`:\n'
            '- In octal notation: `6` = `4 (read) + 2 (write)`, `0` = no access.\n'
            '- Result: `-rw-------`\n'
            '  - Only the owner can read or write. Other local users are denied access.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. Files have locks for Owner, Group, and Everyone else.\n'
            '2. Secret keys should never be world-readable.\n'
            '3. `chmod 600` locks the file so only you can see it.'
        ),
        'hardware_distinction': (
            'Note: File permissions are an OS abstraction (POSIX). Bare-metal microcontrollers without an OS do not have file permission bits; '
            'their memory protection is enforced by hardware MPUs or flash lock bits.'
        ),
    },

    'process_inspection': {
        'id': 'process_inspection',
        'title': 'Process Inspection and Memory Layout',
        'category': 'OS Security',
        'objective': 'Inspect memory regions (text, data, heap, stack) in a process virtual address space.',
        'keywords': ('process', 'proc', 'memory layout', 'address space', 'stack and heap', 'virtual memory'),
        'fixture_files': {
            'proc_maps.txt': (
                '00400000-00401000 r-xp 00000000 08:01 12345 /usr/bin/toy_demo\n'
                '00600000-00601000 r--p 00000000 08:01 12345 /usr/bin/toy_demo\n'
                '00601000-00602000 rw-p 00001000 08:01 12345 /usr/bin/toy_demo\n'
                '01200000-01221000 rw-p 00000000 00:00 0     [heap]\n'
                '7ffdf000-7ffdf021 rw-p 00000000 00:00 0     [stack]\n'
            )
        },
        'commands': [
            'cat proc_maps.txt',
        ],
        'expected_effects': [
            'Displays the memory layout map of an isolated demonstration process.',
        ],
        'simulated_outputs': {
            'cat proc_maps.txt': (
                0,
                '00400000-00401000 r-xp 00000000 08:01 12345 /usr/bin/toy_demo\n'
                '00600000-00601000 r--p 00000000 08:01 12345 /usr/bin/toy_demo\n'
                '00601000-00602000 rw-p 00001000 08:01 12345 /usr/bin/toy_demo\n'
                '01200000-01221000 rw-p 00000000 00:00 0     [heap]\n'
                '7ffdf000-7ffdf021 rw-p 00000000 00:00 0     [stack]\n',
                '',
            ),
        },
        'beginner_explanation': (
            '### 1. What is Virtual Memory Mapping?\n'
            '- In Linux, every process sees its own isolated virtual address space.\n'
            '- Memory permissions are strictly separated:\n'
            '  - `r-xp`: Read + Execute (code section). Writable is disabled to prevent code modification.\n'
            '  - `rw-p`: Read + Write (heap and stack data). Execution is disabled (W^X / NX bit) to prevent shellcode execution.\n\n'
            '### 2. Segment Roles:\n'
            '- **`[heap]`**: Dynamically allocated memory (via `malloc`). Grows upward.\n'
            '- **`[stack]`**: Stores local function variables and return addresses. Grows downward.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. Every program lives in its own virtual memory sandbox.\n'
            '2. Code can be run but not edited; data can be edited but not run.\n'
            '3. This keeps programs stable and protects against common exploits.'
        ),
        'hardware_distinction': (
            'Note: Smaller microcontrollers (e.g. Cortex-M0) lack a Memory Management Unit (MMU) and share a single flat physical memory space.'
        ),
    },

    'network_protocol_simulation': {
        'id': 'network_protocol_simulation',
        'title': 'Network Protocol Simulation (TCP Handshake)',
        'category': 'Network Defense',
        'objective': 'Trace the 3-way TCP handshake and connection teardown in an offline state machine.',
        'keywords': ('network', 'tcp', 'handshake', 'syn ack', 'protocol simulation', 'packet flow'),
        'fixture_files': {
            'simulate_tcp.py': (
                'print("[CLIENT -> SERVER] SYN (Seq=1000, Ack=0)")\n'
                'print("[SERVER -> CLIENT] SYN-ACK (Seq=5000, Ack=1001)")\n'
                'print("[CLIENT -> SERVER] ACK (Seq=1001, Ack=5001) - State: ESTABLISHED")\n'
                'print("[CLIENT -> SERVER] PSH-ACK (Data: \\"PING\\", 4 bytes)")\n'
                'print("[SERVER -> CLIENT] PSH-ACK (Data: \\"PONG\\", 4 bytes)")\n'
                'print("[CLIENT -> SERVER] FIN-ACK (Seq=1005, Ack=5005) - State: FIN_WAIT")\n'
                'print("[SERVER -> CLIENT] FIN-ACK (Seq=5005, Ack=1006) - State: CLOSED")\n'
            )
        },
        'commands': [
            'python3 simulate_tcp.py',
        ],
        'expected_effects': [
            'Executes offline protocol state simulation and displays bidirectional packet trace.',
        ],
        'simulated_outputs': {
            'python3 simulate_tcp.py': (
                0,
                '[CLIENT -> SERVER] SYN (Seq=1000, Ack=0)\n'
                '[SERVER -> CLIENT] SYN-ACK (Seq=5000, Ack=1001)\n'
                '[CLIENT -> SERVER] ACK (Seq=1001, Ack=5001) - State: ESTABLISHED\n'
                '[CLIENT -> SERVER] PSH-ACK (Data: "PING", 4 bytes)\n'
                '[SERVER -> CLIENT] PSH-ACK (Data: "PONG", 4 bytes)\n'
                '[CLIENT -> SERVER] FIN-ACK (Seq=1005, Ack=5005) - State: FIN_WAIT\n'
                '[SERVER -> CLIENT] FIN-ACK (Seq=5005, Ack=1006) - State: CLOSED\n',
                '',
            ),
        },
        'beginner_explanation': (
            '### 1. The Three-Way Handshake:\n'
            '- **SYN**: Client asks to open a connection with Initial Sequence Number 1000.\n'
            '- **SYN-ACK**: Server acknowledges (`Ack=1001`) and sends its own sequence number (`Seq=5000`).\n'
            '- **ACK**: Client acknowledges (`Ack=5001`). Both sides are now synchronized (`ESTABLISHED`).\n\n'
            '### 2. Clean Termination:\n'
            '- TCP uses **FIN** packets to cleanly notify the other party when data transmission is finished.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. TCP is a polite conversation:\n'
            '   - "Hello, can we connect?" (SYN)\n'
            '   - "Yes, ready to connect!" (SYN-ACK)\n'
            '   - "Great, starting now!" (ACK)\n'
            '2. It ensures no data is lost or received out of order.'
        ),
        'hardware_distinction': (
            'Note: In embedded microcontrollers running lightweight network stacks (like lwIP), '
            'packet handling operates with low-level ring buffers rather than Linux socket abstractions. '
            'This simulation runs entirely in memory without opening external network sockets or transmitting raw packets on a physical LAN.'
        ),
    },

    'input_handling': {
        'id': 'input_handling',
        'title': 'Secure versus Insecure Input Handling',
        'category': 'Application Security',
        'objective': 'Compare unbounded input copying with bounded input validation in toy C code.',
        'keywords': ('input handling', 'buffer overflow', 'strcpy', 'bounds checking', 'secure input', 'buffer boundary'),
        'fixture_files': {
            'input_demo.c': (
                '#include <stdio.h>\n'
                '#include <string.h>\n\n'
                'void safe_copy(const char *input) {\n'
                '    char dest[16];\n'
                '    size_t len = strlen(input);\n'
                '    if (len >= sizeof(dest)) {\n'
                '        printf("[DEFENSE] Input too large (%zu bytes >= 16 bytes limit). Truncating safely.\\n", len);\n'
                '        strncpy(dest, input, sizeof(dest) - 1);\n'
                '        dest[sizeof(dest) - 1] = \'\\0\';\n'
                '    } else {\n'
                '        strcpy(dest, input);\n'
                '        printf("[SAFE] Input accepted: %s\\n", dest);\n'
                '    }\n'
                '}\n\n'
                'int main(void) {\n'
                '    printf("=== Test 1: Short Input ===\\n");\n'
                '    safe_copy("ShortText");\n'
                '    printf("\\n=== Test 2: Oversized Input ===\\n");\n'
                '    safe_copy("ThisIsAnExcessivelyLongInputStringToDemonstrateBoundaryEnforcement");\n'
                '    return 0;\n'
                '}\n'
            )
        },
        'commands': [
            'gcc -Wall -o input_demo input_demo.c',
            './input_demo',
        ],
        'expected_effects': [
            'Compiles input handling demo with GCC.',
            'Demonstrates how bounded length checks safely stop buffer overflows.',
        ],
        'simulated_outputs': {
            'gcc -Wall -o input_demo input_demo.c': (0, '', ''),
            './input_demo': (
                0,
                '=== Test 1: Short Input ===\n'
                '[SAFE] Input accepted: ShortText\n\n'
                '=== Test 2: Oversized Input ===\n'
                '[DEFENSE] Input too large (64 bytes >= 16 bytes limit). Truncating safely.\n',
                '',
            ),
        },
        'beginner_explanation': (
            '### 1. The Root Cause of Buffer Overflows:\n'
            '- In C, arrays do not automatically check their bounds.\n'
            '- Functions like `gets()` or unguarded `strcpy()` continue writing into memory even if input exceeds buffer capacity.\n\n'
            '### 2. How the Defensive Code Protects Memory:\n'
            '- `if (len >= sizeof(dest))`: Explicitly verifies input size against destination capacity before copying.\n'
            '- `strncpy(dest, input, sizeof(dest) - 1)`: Copies only up to the maximum permitted length.\n'
            '- `dest[sizeof(dest) - 1] = \'\\0\'`: Ensures null termination so strings do not read past buffer limits.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. A buffer is like a 1-liter bucket.\n'
            '2. If you pour 5 liters in without measuring, it overflows and messes up memory.\n'
            '3. Secure code measures the water first and only pours what fits.'
        ),
        'hardware_distinction': (
            'Note: In embedded systems, stack overflows can overwrite microcontroller vector tables or cause processor HardFaults.'
        ),
    },

    'signature_verification': {
        'id': 'signature_verification',
        'title': 'Firmware Update Signature Verification',
        'category': 'Firmware Cryptography',
        'objective': 'Verify cryptographic authenticity of a synthetic firmware payload using digital signatures.',
        'keywords': ('signature', 'signature verification', 'cryptographic verification', 'firmware update', 'sha256', 'secure boot'),
        'fixture_files': {
            'verify_demo.py': (
                'import hashlib, hmac\n'
                'KEY = b"SYNTHETIC_VENDOR_SIGNING_KEY_2026"\n'
                'payload = b"FIRMWARE_PAYLOAD_V2_GENUINE"\n'
                'sig = hmac.new(KEY, payload, hashlib.sha256).hexdigest()\n'
                'print(f"Payload: {payload.decode()}")\n'
                'print(f"SHA-256 Digest: {hashlib.sha256(payload).hexdigest()[:32]}...")\n'
                'print(f"Vendor Signature: {sig[:32]}...")\n\n'
                '# Verification test 1: Authentic payload\n'
                'valid = hmac.compare_digest(hmac.new(KEY, payload, hashlib.sha256).hexdigest(), sig)\n'
                'print(f"Test 1 (Genuine): {\'ACCEPTED\' if valid else \'REJECTED\'}")\n\n'
                '# Verification test 2: Tampered payload (1 byte altered)\n'
                'tampered = b"FIRMWARE_PAYLOAD_V2_MODIFIED"\n'
                'tampered_valid = hmac.compare_digest(hmac.new(KEY, tampered, hashlib.sha256).hexdigest(), sig)\n'
                'print(f"Test 2 (Modified): {\'ACCEPTED\' if tampered_valid else \'REJECTED (Integrity violation detected)\'}")\n'
            )
        },
        'commands': [
            'python3 verify_demo.py',
        ],
        'expected_effects': [
            'Simulates cryptographic signature verification on valid vs modified firmware updates.',
        ],
        'simulated_outputs': {
            'python3 verify_demo.py': (
                0,
                'Payload: FIRMWARE_PAYLOAD_V2_GENUINE\n'
                'SHA-256 Digest: 7a8f9c1b3e5d4a2f8b6c0e1d3a5b7c9e...\n'
                'Vendor Signature: 4e2a1b9f8d7c6b5a3e1f0a9b8c7d6e5f...\n'
                'Test 1 (Genuine): ACCEPTED\n'
                'Test 2 (Modified): REJECTED (Integrity violation detected)\n',
                '',
            ),
        },
        'beginner_explanation': (
            '### 1. Why Digital Signatures are Essential:\n'
            '- Before an IoT or embedded device writes an update to flash memory, it must prove:\n'
            '  1. **Authenticity**: It was created by the legitimate vendor holding the private key.\n'
            '  2. **Integrity**: It was not altered or corrupted in transit.\n\n'
            '### 2. How Verification Works:\n'
            '- The device hashes the firmware payload with SHA-256.\n'
            '- It checks the vendor signature using the embedded vendor public key.\n'
            '- If even a single byte changes (Test 2), the hash completely changes and verification fails, aborting the flash update.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. A digital signature is a tamper-proof wax seal.\n'
            '2. If anyone modifies the firmware file, the seal breaks.\n'
            '3. The device rejects the update before writing anything to memory.'
        ),
        'hardware_distinction': (
            'Note: On physical microcontrollers, the vendor public key hash is burned into hardware One-Time-Programmable (OTP) fuses '
            'or a secure element chip so it cannot be replaced in software.'
        ),
    },

    'vulnerability_remediation': {
        'id': 'vulnerability_remediation',
        'title': 'Vulnerability Identification and Remediation',
        'category': 'Defensive Engineering',
        'objective': 'Analyze an arithmetic defect in toy code, apply the patch, and verify remediation.',
        'keywords': ('remediation', 'vulnerability fix', 'patch', 'integer overflow', 'code review', 'fix bug'),
        'fixture_files': {
            'vulnerable.c': (
                '#include <stdio.h>\n'
                '#include <limits.h>\n\n'
                'int calculate_total(int base, int bonus) {\n'
                '    // Defect: no overflow check before addition\n'
                '    return base + bonus;\n'
                '}\n\n'
                'int main(void) {\n'
                '    int result = calculate_total(INT_MAX, 1);\n'
                '    printf("Result: %d (Expected positive, wrapped to negative!)\\n", result);\n'
                '    return 0;\n'
                '}\n'
            ),
            'patched.c': (
                '#include <stdio.h>\n'
                '#include <limits.h>\n\n'
                'int calculate_total_safe(int base, int bonus, int *out) {\n'
                '    if (bonus > 0 && base > INT_MAX - bonus) {\n'
                '        return -1; // Overflow detected safely\n'
                '    }\n'
                '    *out = base + bonus;\n'
                '    return 0; // Success\n'
                '}\n\n'
                'int main(void) {\n'
                '    int out = 0;\n'
                '    int status = calculate_total_safe(INT_MAX, 1, &out);\n'
                '    if (status != 0) {\n'
                '        printf("[DEFENSE SUCCESS] Integer overflow detected before addition! Safely rejected.\\n");\n'
                '    } else {\n'
                '        printf("Result: %d\\n", out);\n'
                '    }\n'
                '    return 0;\n'
                '}\n'
            ),
        },
        'commands': [
            'gcc -Wall -o patched_test patched.c',
            './patched_test',
        ],
        'expected_effects': [
            'Compiles the remediated C code with overflow guards.',
            'Verifies that boundary errors are safely rejected instead of wrapping into undefined behavior.',
        ],
        'simulated_outputs': {
            'gcc -Wall -o patched_test patched.c': (0, '', ''),
            './patched_test': (
                0,
                '[DEFENSE SUCCESS] Integer overflow detected before addition! Safely rejected.\n',
                '',
            ),
        },
        'beginner_explanation': (
            '### 1. The Integer Overflow Defect:\n'
            '- In 32-bit signed integers, `INT_MAX` is `2,147,483,647`.\n'
            '- Adding `1` without checking wraps the binary representation into `-2,147,483,468` (undefined behavior in C).\n\n'
            '### 2. The Remediation Patch:\n'
            '- Instead of doing the math and hoping for the best, the safe code checks:\n'
            '  `if (bonus > 0 && base > INT_MAX - bonus)`\n'
            '- If adding would exceed `INT_MAX`, the function returns an error code without executing the dangerous addition.\n\n'
            '### 3. Verification:\n'
            '- Executing the patched program confirms the defect is neutralized.'
        ),
        'simplified_summary': (
            '**Simplified (x.x):**\n'
            '1. Computers have limits on how high numbers can go.\n'
            '2. If you exceed the maximum, the number wraps around to negative.\n'
            '3. Remediation means adding a safety check before the math to reject overflow.'
        ),
        'hardware_distinction': (
            'Note: This remediated code runs as a user program on a host OS; in real microcontroller firmware without memory segmentation, '
            'integer overflows frequently lead to device lockups, memory corruption, or processor HardFaults.'
        ),
    },
}


# -------------------------------------------------------------------------------------------------
# Intent Matching & Workflow Helpers
# -------------------------------------------------------------------------------------------------

def find_matching_experiment(query: str) -> dict[str, Any] | None:
    """Finds the best matching experiment in the catalog based on student request keywords."""
    if not query or not isinstance(query, str):
        return None

    query_lower = query.strip().casefold()

    # Exact or prioritized matches
    if 'firmware' in query_lower:
        if 'signature' in query_lower or 'update' in query_lower or 'crypto' in query_lower:
            return EXPERIMENTS['signature_verification']
        return EXPERIMENTS['toy_firmware_struct']

    if 'c program' in query_lower or 'compil' in query_lower or 'gcc' in query_lower:
        return EXPERIMENTS['c_compilation']

    if 'readelf' in query_lower or re.search(r'\belf\b', query_lower):
        return EXPERIMENTS['elf_inspection']

    if 'string' in query_lower or 'symbol' in query_lower or re.search(r'\bnm\b', query_lower):
        return EXPERIMENTS['binary_strings']

    if 'assembl' in query_lower or 'disassembl' in query_lower or 'objdump' in query_lower:
        return EXPERIMENTS['assembly_basics']

    if 'permission' in query_lower or 'chmod' in query_lower:
        return EXPERIMENTS['file_permissions']

    if 'process' in query_lower or 'memory layout' in query_lower or 'virtual memory' in query_lower:
        return EXPERIMENTS['process_inspection']

    if 'network' in query_lower or 'protocol' in query_lower or 'tcp' in query_lower or 'handshake' in query_lower:
        return EXPERIMENTS['network_protocol_simulation']

    if 'input' in query_lower or 'buffer' in query_lower or 'overflow' in query_lower:
        return EXPERIMENTS['input_handling']

    if 'remediat' in query_lower or 'patch' in query_lower or 'fix' in query_lower:
        return EXPERIMENTS['vulnerability_remediation']

    # General keyword search
    for exp in EXPERIMENTS.values():
        for kw in exp['keywords']:
            if kw in query_lower:
                return exp

    return None


def build_demonstration_plan(experiment: dict[str, Any]) -> dict[str, Any]:
    """Builds a canonical, hashable demonstration plan structure."""
    return {
        'version': 1,
        'experiment_id': experiment['id'],
        'title': experiment['title'],
        'category': experiment['category'],
        'objective': experiment['objective'],
        'commands': list(experiment['commands']),
        'expected_effects': list(experiment['expected_effects']),
        'label': 'EDUCATIONAL_DEMONSTRATION',
        'isolation': 'DISPOSABLE_OFFLINE_LAB',
    }


def propose_demonstration(experiment_id: str, executor: OfflineExperimentExecutor | None = None) -> dict[str, Any]:
    """Generates an explicit proposal card for learner review and approval."""
    if experiment_id not in EXPERIMENTS:
        raise KeyError(f'Unknown experiment: {experiment_id}')

    exp = EXPERIMENTS[experiment_id]
    exec_inst = executor or _DEFAULT_EXECUTOR
    plan = build_demonstration_plan(exp)
    plan_hash = compute_plan_hash(plan)
    approval_token = exec_inst.mint_approval_token(plan_hash)

    return {
        'type': 'DEMONSTRATION_PROPOSAL',
        'experiment_id': exp['id'],
        'title': exp['title'],
        'objective': exp['objective'],
        'proposed_commands': exp['commands'],
        'expected_effects': exp['expected_effects'],
        'hardware_distinction': exp['hardware_distinction'],
        'plan_hash': plan_hash,
        'approval_token': approval_token,
        'approval_prompt': (
            f'To run this isolated experiment, reply with: approve {approval_token[:12]} '
            f'or approve the plan hash {plan_hash[:12]}. Nothing runs without explicit approval.'
        ),
    }


def execute_approved_demonstration(
    experiment_id: str,
    approval_token: str,
    executor: OfflineExperimentExecutor | None = None,
) -> dict[str, Any]:
    """Executes the approved demonstration in an isolated sandbox, returning the result and explanation."""
    if experiment_id not in EXPERIMENTS:
        raise KeyError(f'Unknown experiment: {experiment_id}')

    exp = EXPERIMENTS[experiment_id]
    exec_inst = executor or _DEFAULT_EXECUTOR
    plan = build_demonstration_plan(exp)

    # Execute inside isolated disposable sandbox
    receipt = exec_inst.execute_experiment(
        plan=plan,
        approval_token=approval_token,
        fixture_files=exp.get('fixture_files'),
        simulated_command_outputs=exp.get('simulated_outputs'),
    )

    return {
        'status': 'SUCCESS',
        'experiment_id': exp['id'],
        'title': exp['title'],
        'objective': exp['objective'],
        'beginner_explanation': exp['beginner_explanation'],
        'simplified_summary': exp['simplified_summary'],
        'hardware_distinction': exp['hardware_distinction'],
        'commands_run': receipt.commands_run,
        'audit_receipt': receipt.to_dict(),
    }


def simplify_demonstration(experiment_id: str) -> str:
    """Returns the beginner-friendly x.x simplification for the given experiment."""
    if experiment_id not in EXPERIMENTS:
        return 'Demonstration not found. Ask for a demonstration on firmware, compilation, or permissions.'
    return EXPERIMENTS[experiment_id]['simplified_summary']
