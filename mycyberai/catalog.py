TOOLS = [
    dict(id='nmap', name='Nmap', category='Networking', description='Discover hosts and services in authorized lab networks.', docs='https://nmap.org/book/man.html', example='nmap --help'),
    dict(id='wireshark', name='Wireshark / TShark', category='Networking', description='Inspect packet captures and diagnose network protocols.', docs='https://www.wireshark.org/docs/', example='tshark -r lab.pcap -c 10'),
    dict(id='ghidra', name='Ghidra', category='Reverse engineering', description='Analyze disassembly and decompiled code from offline lab binaries.', docs='https://ghidra-sre.org/', example='Open an offline sample in a new Ghidra project; run Auto Analyze.'),
    dict(id='binwalk', name='Binwalk', category='Firmware', description='Identify embedded signatures in firmware images.', docs='https://github.com/ReFirmLabs/binwalk', example='binwalk firmware-lab.bin'),
    dict(id='volatility', name='Volatility 3', category='Forensics', description='Inspect memory snapshots for forensic artifacts.', docs='https://volatility3.readthedocs.io/', example='vol -f lab-memory.raw windows.info'),
    dict(id='yara', name='YARA', category='Malware analysis', description='Match static patterns against offline samples without executing them.', docs='https://yara.readthedocs.io/', example='yara lab-rules.yar sample.bin'),
    dict(id='strings', name='GNU strings', category='Static analysis', description='Extract printable strings from binary files.', docs='https://sourceware.org/binutils/docs/binutils/strings.html', example='strings -a sample.bin'),
]
