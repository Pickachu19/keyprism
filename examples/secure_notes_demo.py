"""Small third-party integration example using keyprism's public API only."""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

from keyprism import Container


def create_note_container(
    path: Path,
    passphrase: str,
    note: bytes,
    *,
    num_slots: int = 4,
    slot_capacity: int = 4096,
) -> None:
    """Create a new note container and persist one passphrase-gated note."""

    if path.exists():
        raise FileExistsError("refusing to overwrite an existing container")
    container = Container.create(num_slots=num_slots, slot_capacity=slot_capacity)
    container.write_slot(passphrase, note)
    container.save(path)


def read_note(path: Path, passphrase: str) -> bytes | None:
    """Return the matching note, or ``None`` for a non-matching passphrase."""

    return Container.load(path).open(passphrase)


def main() -> None:
    """Run a deliberately small interactive secure-notes demonstration."""

    if len(sys.argv) != 3 or sys.argv[1] not in {"create", "open"}:
        raise SystemExit("usage: secure_notes_demo.py {create|open} CONTAINER")

    action = sys.argv[1]
    path = Path(sys.argv[2])
    passphrase = getpass.getpass("Passphrase: ")

    if action == "create":
        print("Enter the note, then send EOF (Ctrl-D on Unix or Ctrl-Z on Windows):")
        create_note_container(path, passphrase, sys.stdin.buffer.read())
        print("Encrypted note container created.")
        return

    note = read_note(path, passphrase)
    if note is None:
        raise SystemExit("No matching note.")
    sys.stdout.buffer.write(note)
    if not note.endswith(b"\n"):
        sys.stdout.buffer.write(b"\n")


if __name__ == "__main__":
    main()
