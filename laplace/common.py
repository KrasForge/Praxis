import hashlib
import os

# The simulated machine has no extended attributes and says so with ENOSYS, which shutil does not expect.
# Without the function shutil leaves them out, so this comes before anything imports shutil.
if hasattr(os, "listxattr"):
    del os.listxattr

PORT, TASKS = 8080, 5
WORKERS = ("w2", "w3")
CLIENT, TOKEN = "c" * 48, "t" * 48
HOST = f"http://10.0.0.1:{PORT}"


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def say(text):
    print(text, flush=True)
