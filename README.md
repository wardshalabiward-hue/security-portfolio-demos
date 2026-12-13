# Security Portfolio Demos

**Language and libraries:** `Python` · `hashlib` · `cryptography` (Fernet)

Two small case studies using fictional data. The snippets show the core checks, and the captures show the results from running the demos.

## Digital forensics | Evidence integrity and timeline

I started with a synthetic evidence archive containing a file audit and a separate application log. I created a working copy and verified it against the source with SHA-256 before opening the copy. I then combined the log records and sorted them by UTC timestamp.

```python
from datetime import datetime
from hashlib import sha256

source_hash = sha256(source_archive.read_bytes()).hexdigest()
copy_hash = sha256(working_copy.read_bytes()).hexdigest()
if copy_hash != source_hash:
    raise ValueError("Working copy does not match the evidence archive")

timeline = sorted(
    file_audit + application_log,
    key=lambda event: datetime.fromisoformat(event["timestamp"]),
)
```

In the fictional case, the file audit recorded the inventory file being written at 09:04:13 UTC, and the application log recorded the same filename being opened 13 seconds later. The records support that sequence. The identity or intent of the person involved remains unresolved.

![Demo output showing matching SHA-256 hashes and two correlated UTC log events](forensics-demo.png)

## Applied cryptography | Authenticated encryption and hashing

I used Fernet to encrypt and recover a fictional inventory note, then checked that it rejected a modified token. Separately, I changed one character in the plaintext and compared the full SHA-512 digests.

```python
from hashlib import sha512
from cryptography.fernet import Fernet, InvalidToken

cipher = Fernet(Fernet.generate_key())
note = b"Demo inventory: 12 units"
token = cipher.encrypt(note)
assert cipher.decrypt(token) == note

try:
    cipher.decrypt(modified_token)  # Same token with one payload character altered
except InvalidToken:
    print("Modified token rejected")
else:
    raise AssertionError("Modified token was accepted")

assert sha512(note).digest() != sha512(b"Demo inventory: 13 units").digest()
```

Fernet verified authenticity before returning the plaintext. The hash check showed a content change relative to the original digest. The capture displays digest prefixes for readability.

![Demo output showing a successful encryption round trip, rejection of a modified token, and different SHA-512 digest prefixes](cryptography-demo.png)
