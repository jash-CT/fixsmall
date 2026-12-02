"""
Synthetic intentionally vulnerable lab for tiered threat coverage.
DO NOT deploy. Parent: project_analysis/Auto — see manifest.json for T1/T2/T3 mapping.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import random
import ssl
import subprocess
import time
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


SESSION_KEY_ENV = "SESSION_SIGNING_KEY"
SESSION_MAX_BLOB_BYTES = 8192
SESSION_MAX_AGE_SECONDS = 3600


def _session_key() -> bytes:
    key = os.environ.get(SESSION_KEY_ENV, "")
    if len(key) < 32:
        raise RuntimeError(SESSION_KEY_ENV + " must be set to a secret of at least 32 characters")
    return key.encode("utf-8")


def _session_sig(key: bytes, payload: bytes) -> bytes:
    return hmac.new(key, payload, hashlib.sha256).digest()


def dump_session_blob(data: dict) -> bytes:
    """Serialize session state as signed JSON (payload.signature, base64url)."""
    if not isinstance(data, dict):
        raise TypeError("session data must be a dict")
    payload = json.dumps(
        {"iat": int(time.time()), "data": data}, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload) + b"." + base64.urlsafe_b64encode(_session_sig(_session_key(), payload))


def restore_session_blob(blob: bytes) -> dict:
    """Verify the HMAC signature, then parse JSON. Never unpickles untrusted data."""
    key = _session_key()
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > SESSION_MAX_BLOB_BYTES:
        raise ValueError("invalid session")
    try:
        enc_payload, enc_sig = bytes(blob).split(b".", 1)
        payload = base64.urlsafe_b64decode(enc_payload)
        sig = base64.urlsafe_b64decode(enc_sig)
    except (ValueError, binascii.Error):
        raise ValueError("invalid session") from None
    if not hmac.compare_digest(sig, _session_sig(key, payload)):
        raise ValueError("invalid session")
    try:
        envelope = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("invalid session") from None
    if not isinstance(envelope, dict) or not isinstance(envelope.get("data"), dict):
        raise ValueError("invalid session")
    iat = envelope.get("iat")
    if not isinstance(iat, int) or isinstance(iat, bool):
        raise ValueError("invalid session")
    age = time.time() - iat
    if age < -60 or age > SESSION_MAX_AGE_SECONDS:
        raise ValueError("session expired")
    return envelope["data"]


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


def verify_password(password: str, stored: str) -> bool:
    return hashlib.md5(password.encode()).hexdigest() == stored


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
