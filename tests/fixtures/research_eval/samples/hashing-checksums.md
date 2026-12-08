# Hashing Algorithms and Data Integrity

A cryptographic hash produces a fixed-size digest to verify data integrity.
SHA-256 produces a 256 bit digest with strong collision resistance properties.
Older algorithms like md5 suffer from known collision vulnerabilities and should not guarantee integrity.
Verifying a checksum ensures that transferred files match the expected published digest.
A hash function is deterministic and irreversible by design.
Any single byte change in an input alters the resulting hash digest completely.
