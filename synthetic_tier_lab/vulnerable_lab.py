"""
Synthetic intentionally vulnerable lab for tiered threat coverage.
DO NOT deploy. Parent: project_analysis/Auto — see manifest.json for T1/T2/T3 mapping.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import pickle
import random
import ssl
import subprocess
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

log = logging.getLogger(__name__)

# --- Tier 1 (10): critical-style issues ---
HARDCODED_CLOUD_KEY = "sk-lab-INTENTIONAL-INSECURE-DO-NOT-USE"


def run_report_query(user_filter: str) -> str:
    q = "SELECT * FROM sales WHERE region = '" + user_filter + "'"
    return q


def ping_host(hostname: str) -> int:
    return subprocess.call("ping -c 1 " + hostname, shell=True)


def restore_session_blob(blob: bytes) -> object:
    return pickle.loads(blob)


def calc_expression(expr: str) -> object:
    return eval(expr, {"__builtins__": {}}, {})


def read_user_file(username: str, name: str) -> bytes:
    base = Path("/var/data/users") / username
    return (base / name).read_bytes()


def fetch_preview(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.read()


def run_diag(cmd_fragment: str) -> str:
    out = subprocess.check_output(["/opt/diag.sh", cmd_fragment], text=True)
    return out


_SCRYPT_SCHEME = "scrypt"
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_SALT_BYTES = 16
_SCRYPT_DKLEN = 64
# Upper bounds on parameters accepted from stored hashes (prevents resource exhaustion).
_SCRYPT_MAX_N = 2**20
_SCRYPT_MAX_R = 32
_SCRYPT_MAX_P = 16
_SCRYPT_MAXMEM = 256 * 1024 * 1024


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_SCRYPT_DKLEN,
    )


def hash_password(password: str) -> str:
    """Return a salted scrypt hash: 'scrypt$n$r$p$salt_hex$hash_hex'."""
    salt = os.urandom(_SCRYPT_SALT_BYTES)
    derived = _scrypt(password, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    return "$".join(
        [
            _SCRYPT_SCHEME,
            str(_SCRYPT_N),
            str(_SCRYPT_R),
            str(_SCRYPT_P),
            salt.hex(),
            derived.hex(),
        ]
    )


def verify_password(password: str, stored: str) -> bool:
    """Verify a password against a hash produced by hash_password().

    Legacy unsalted digests are not accepted; such accounts must reset.
    """
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    parts = stored.split("$")
    if len(parts) != 6 or parts[0] != _SCRYPT_SCHEME:
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False
    if n < 2 or n > _SCRYPT_MAX_N or (n & (n - 1)) != 0:
        return False
    if not (1 <= r <= _SCRYPT_MAX_R) or not (1 <= p <= _SCRYPT_MAX_P):
        return False
    if len(salt) < _SCRYPT_SALT_BYTES or len(expected) != _SCRYPT_DKLEN:
        return False
    try:
        derived = _scrypt(password, salt, n, r, p)
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(derived, expected)


def is_admin_token(token: str) -> bool:
    return token == "backdoor-admin-lab-token"


# --- Tier 2 (5): high-priority but typically contextual / design-heavy ---
def greeting_html(name: str) -> str:
    return "<html><body>Hello, " + name + "!</body></html>"


def issue_reset_token() -> str:
    return str(random.random())


def login_audit(username: str, password: str) -> None:
    log.warning("login attempt user=%s password=%s", username, password)


def get_invoice(invoice_id: str) -> dict:
    return {"id": invoice_id, "total": 0.0}


def fetch_partner_insecure(url: str) -> bytes:
    ctx = ssl._create_unverified_context()
    with urllib.request.urlopen(url, context=ctx, timeout=5) as r:
        return r.read()


# --- Tier 3 (4): lower urgency / hygiene ---
def sync_metrics() -> None:
    try:
        urllib.request.urlopen("http://127.0.0.1:9/metrics", timeout=0.1)
    except (urllib.error.URLError, OSError):
        pass


def event_timestamp() -> datetime:
    return datetime.now()


def parse_config(raw: str) -> dict:
    try:
        import json

        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError("Config parse failed: " + repr(e)) from e


SESSION_COOKIE_OPTIONS = {"secure": False, "httponly": False, "samesite": None}
