# Network Scanning Probe Timeout Specification A

The default probe timeout for network scanning is 30 seconds.
A scanner always retries unanswered probes before marking a port closed.
Network scanning sends probe packets to detect listening services on open port addresses.
When nmap performs a port scan, the scanner measures round-trip time dynamically.
Security teams configure probe timing templates to balance speed and network load.
An open port responds with an acknowledgment packet during scanning.
