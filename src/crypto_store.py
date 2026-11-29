import json, os
from cryptography.fernet import Fernet
from .config import FERNET_KEY

def _f():
    if not FERNET_KEY:
        raise RuntimeError("FERNET_KEY not set in env")
    return Fernet(FERNET_KEY.encode())

def save(path, obj):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(_f().encrypt(json.dumps(obj).encode()))

def load(path, default=None):
    if not os.path.exists(path):
        return default
    with open(path, "rb") as fh:
        return json.loads(_f().decrypt(fh.read()).decode())
