# Hashes and file integrity (synthetic study note)

This synthetic sample explains hashing for training. It contains no secrets.

## What a hash is

A hash is a fixed-size fingerprint computed from content. SHA-256 produces a digest of 256 bits, which is 32 bytes. Changing one byte of the input changes the digest completely.

## Integrity checks

Comparing a computed digest with a published digest can show that a file changed. A matching digest shows the bytes are the same as the bytes that were hashed.
A digest by itself does not show who published the file. Hash collisions for older algorithms such as MD5 have been demonstrated, so new work should avoid MD5 for integrity.