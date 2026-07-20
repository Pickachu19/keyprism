# Changelog

All notable changes follow [Keep a Changelog](https://keepachangelog.com/) and
the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

- Independent review of the threat model and cryptographic implementation is
  required before 1.0.
- Replaced maintainer-oriented README sections with public package
  documentation.
- Added formal API, format, security, compatibility, and support information
  to the PyPI description.
- Corrected the documented format magic from the legacy value to `KPR\x01`.
- Added PyPI documentation and TestPyPI project links to package metadata.

## [0.1.0] - 2026-07-19

### Added

- API-first `keyprism.Container` create, write, finalize, save, load, and open
  operations.
- Argon2id key derivation and ChaCha20-Poly1305 fixed-size slot encryption.
- Random length-hiding padding and CSPRNG-filled decoy slots.
- PEP 561 typing marker and secret-safe typed exceptions.
- Correctness, misuse, statistical, timing, build, lint, and type-check gates.
- Security policy, precise threat model, migration notes, Sphinx documentation,
  and a secure-notes integration example.
