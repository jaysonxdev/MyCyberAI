# Packet Capture and Protocol Analysis Guide (reworded once)

TCP opens a connection with a three-way handshake using SYN, SYN-ACK, and ACK packets.
The client transmits an initial SYN packet to request connection establishment.
The responding server acknowledges receipt with a SYN-ACK packet.
Finally the client responds with an ACK packet to complete the three-way handshake.
Wireshark captures these packets from a network adapter for protocol analysis.
Analyzing packet traces allows engineers to diagnose retransmissions and dropped frames.
Security analysts review captured packet streams to identify protocol anomalies.
