"""Run a small fictional security demo.

Install cryptography with python -m pip install cryptography, then run
python demo_checks.py. The sample evidence lives in memory.
"""

from datetime import datetime
from hashlib import sha256, sha512
from io import BytesIO
from zipfile import ZipFile

from cryptography.fernet import Fernet, InvalidToken


def check_evidence():
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("file-audit.txt", "2026-12-01T09:04:13Z|File written")
        archive.writestr("app-audit.txt", "2026-12-01T09:04:26Z|File opened")

    original = buffer.getvalue()
    working_copy = BytesIO(original)
    if sha256(original).digest() != sha256(working_copy.getvalue()).digest():
        raise ValueError("Evidence copy failed integrity verification")

    with ZipFile(working_copy) as archive:
        events = [archive.read(name).decode().split("|") for name in archive.namelist()]

    print("SHA-256 evidence copy: verified")
    for timestamp, action in sorted(events, key=lambda event: datetime.fromisoformat(event[0])):
        print(f"{timestamp}  {action}  inventory-demo.csv")


def check_encryption():
    cipher = Fernet(Fernet.generate_key())
    note = b"Demo inventory: 12 units"
    token = cipher.encrypt(note)
    assert cipher.decrypt(token) == note

    midpoint = len(token) // 2
    replacement = b"A" if token[midpoint:midpoint + 1] != b"A" else b"B"
    modified = token[:midpoint] + replacement + token[midpoint + 1:]
    try:
        cipher.decrypt(modified)
    except InvalidToken:
        print("Fernet: original file recovered; modified token rejected")
    else:
        raise AssertionError("Modified token was accepted")

    assert sha512(note).digest() != sha512(b"Demo inventory: 13 units").digest()
    print("SHA-512: the one-character edit changed the digest")


if __name__ == "__main__":
    check_evidence()
    check_encryption()
