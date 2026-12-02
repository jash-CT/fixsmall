"""Regression tests for CWE-502: restore_session_blob must never unpickle input.

Only restore_session_blob (present before and after the fix) is used from the
module; the signing format and settings are reproduced here so the tests fail
on the vulnerable behaviour, not on missing names.
"""
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import pickle
import time
import unittest
from pathlib import Path
from unittest import mock

_MODULE_PATH = Path(__file__).resolve().parents[1] / "synthetic_tier_lab" / "vulnerable_lab.py"
_spec = importlib.util.spec_from_file_location("vulnerable_lab_under_test", _MODULE_PATH)
lab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lab)

KEY_ENV = "SESSION_SIGNING_KEY"
TEST_KEY = "unit-test-session-key-0123456789abcdef"
_EXECUTED = []


def _mark_executed(*args):
    _EXECUTED.append(args)
    return {"pwned": True}


class _Exploit:
    def __reduce__(self):
        return (_mark_executed, ("reduce-ran",))


def _sign(payload: bytes, key: str = TEST_KEY) -> bytes:
    sig = hmac.new(key.encode(), payload, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(payload) + b"." + base64.urlsafe_b64encode(sig)


def _session(data, iat=None) -> bytes:
    if iat is None:
        iat = int(time.time())
    return json.dumps({"iat": iat, "data": data}).encode()


class RestoreSessionBlobTests(unittest.TestCase):
    def setUp(self):
        _EXECUTED.clear()
        patcher = mock.patch.dict(os.environ, {KEY_ENV: TEST_KEY})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _assert_rejected(self, blob):
        try:
            result = lab.restore_session_blob(blob)
        except ValueError:
            result = None
        except Exception as exc:  # e.g. UnpicklingError from the vulnerable code
            self.fail("unexpected %s: %s" % (type(exc).__name__, exc))
        self.assertEqual(_EXECUTED, [], "payload code ran during restore")
        self.assertIsNone(result, "blob was accepted: %r" % (result,))

    def test_raw_pickle_payload_rejected_and_not_executed(self):
        self._assert_rejected(pickle.dumps(_Exploit()))

    def test_validly_signed_pickle_payload_rejected_and_not_executed(self):
        self._assert_rejected(_sign(pickle.dumps(_Exploit())))

    def test_plain_pickled_dict_rejected(self):
        self._assert_rejected(pickle.dumps({"user": "admin", "admin": True}))

    def test_signed_json_session_round_trip(self):
        data = {"user": "alice", "roles": ["reader"], "n": 3}
        self.assertEqual(lab.restore_session_blob(_sign(_session(data))), data)

    def test_tampered_payload_rejected(self):
        blob = _sign(_session({"user": "alice", "admin": False}))
        _, enc_sig = blob.split(b".", 1)
        forged = base64.urlsafe_b64encode(_session({"user": "alice", "admin": True}))
        self._assert_rejected(forged + b"." + enc_sig)

    def test_wrong_key_rejected(self):
        self._assert_rejected(_sign(_session({"user": "x"}), key="attacker-key-attacker-key-attacker"))

    def test_non_dict_data_rejected(self):
        self._assert_rejected(_sign(_session(["x"])))

    def test_expired_session_rejected(self):
        self._assert_rejected(_sign(_session({"user": "x"}, iat=int(time.time()) - 7200)))

    def test_oversized_blob_rejected(self):
        self._assert_rejected(_sign(_session({"pad": "A" * 20000})))

    def test_malformed_blob_rejected(self):
        for blob in (b"", b"no-separator", b"!!!.!!!", "text"):
            with self.subTest(blob=blob):
                self._assert_rejected(blob)

    def test_missing_key_fails_closed(self):
        blob = _sign(_session({"user": "x"}))
        with mock.patch.dict(os.environ, {KEY_ENV: ""}):
            with self.assertRaises(RuntimeError):
                lab.restore_session_blob(blob)


if __name__ == "__main__":
    unittest.main()
