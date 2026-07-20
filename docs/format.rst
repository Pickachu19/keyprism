Container format
================

Version 1 uses an eight-byte framing header followed by one or more fixed-size
slots. The header is the four-byte magic/version value ``KPR\\x01`` and a
four-byte big-endian slot capacity. Slot count is not stored; it is derived from
file length.

Each slot is exactly ``slot_capacity`` bytes:

.. code-block:: text

   16-byte Argon2id salt
   12-byte ChaCha20-Poly1305 nonce
   fixed-size ciphertext
   16-byte Poly1305 authentication tag

Before encryption, the payload is a four-byte big-endian plaintext length,
the plaintext, and CSPRNG-generated padding to the fixed payload boundary. The
maximum plaintext is therefore ``slot_capacity - 48`` bytes.

Cryptographic profile
---------------------

- Argon2id version 1.3
- 128 MiB memory, three iterations, one lane for format version 1
- a random 16-byte salt per real slot
- ChaCha20-Poly1305 with a random 12-byte nonce and full 16-byte tag
- associated data binding the slot to the keyprism version and capacity

KDF values are format-version parameters. They cannot be changed for an
existing version without making old containers unreadable.

Information bounds
------------------

The file size and slot capacity reveal the number of physical slots. The format
stores no flags for real slots, no timestamps, and no real-secret count. Empty
slots are full-length output from Python's ``secrets`` CSPRNG.
