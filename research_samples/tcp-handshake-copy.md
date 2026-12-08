# TCP connection setup (synthetic study note, mirrored copy)

This is a synthetic sample written for MyCyberAI Phase 3 tests. It is not a real report and contains no real network data.

## The three-way handshake

TCP opens a connection with a three-way handshake. The client sends a SYN packet, the server answers with a SYN-ACK packet, and the client finishes with an ACK packet.
The handshake uses three packets before any application data is sent.

A port is a numbered service endpoint. A server that listens on port 22 usually offers a remote login service.

## Half-open connections

A scanner that sends only the first SYN and never completes the handshake is sometimes called a half-open scan. Defenders may notice many half-open connections from one source.
Some firewalls reportedly drop such traffic, but this note does not confirm that behavior for any product.

## Limits of this note

An open port is not a vulnerability by itself. The note cannot say whether any real host has port 22 open or closed.