# Threat Model

## Security claim

**Given the container alone, an adversary cannot distinguish a real encrypted
slot from a randomly-filled empty slot with better than negligible advantage
over guessing.**

This is the complete deniability claim. It does not imply that the container
format is invisible or that an unbounded number of secrets can be hidden.

## In scope

An adversary with the container file and/or a compelled passphrase disclosure,
trying to determine:

- which physical slots contain real encrypted plaintext rather than random
  decoy bytes;
- how many physical slots are real;
- the plaintext of any undisclosed slot.

Each real slot uses a random 16-byte salt, Argon2id, a random 12-byte nonce,
ChaCha20-Poly1305, and fixed-size encrypted padding. Empty slots use
`secrets.token_bytes()` and have exactly the same serialized length.

## Observable information

The number of physical slots is always observable. The eight-byte header
contains format/version magic and slot capacity. An observer derives physical
slot count from:

```text
(file_size - header_size) / slot_capacity
```

Deniability covers which physical slots are real and therefore how many real
secrets exist. It does not hide the physical upper bound. File existence, path,
size, access time, copies, and surrounding application behavior may also reveal
information outside this format.

## Explicitly out of scope

- live memory forensics on an unlocked process;
- an adversary who already has independent evidence of exact real-slot count;
- full compulsion of every passphrase;
- a compromised host OS, Python runtime, dependency, or random-number source;
- keylogging, screen capture, swap/hibernation capture, or application logging;
- weak or reused passphrases;
- denial of service, file deletion, corruption, or rollback;
- metadata created outside the container by applications, filesystems, backups,
  or transport layers.

## Opening and timing

`Container.open()` attempts Argon2id and authenticated decryption against every
physical slot and never returns early after a match. Wrong passphrase and no
matching slot both return `None`.

Python and the underlying operating system cannot provide cycle-level
constant-time execution. The implemented property is constant relative work
with respect to the matching slot's position. Authentication success necessarily
affects the returned result, and process-level noise remains possible.

## Review status

Version 0.1.0 has automated tests but has not received an independent
cryptographic audit. External review of this document and
`src/keyprism/crypto.py` is required before 1.0.
