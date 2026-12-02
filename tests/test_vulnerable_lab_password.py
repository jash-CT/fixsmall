import importlib.util
from pathlib import Path

import pytest

_MODULE_PATH = Path(__file__).resolve().parent.parent / "synthetic_tier_lab" / "vulnerable_lab.py"
_spec = importlib.util.spec_from_file_location("vulnerable_lab_under_test", _MODULE_PATH)
lab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lab)


def test_round_trip_accepts_correct_password():
    stored = lab.hash_password("correct horse battery staple")
    assert stored.startswith("scrypt$")
    assert lab.verify_password("correct horse battery staple", stored) is True


def test_wrong_password_rejected():
    stored = lab.hash_password("s3cret")
    assert lab.verify_password("s3cret ", stored) is False
    assert lab.verify_password("S3cret", stored) is False
    assert lab.verify_password("", stored) is False


def test_hashes_are_salted_and_unique():
    a = lab.hash_password("same-password")
    b = lab.hash_password("same-password")
    assert a != b
    assert lab.verify_password("same-password", a)
    assert lab.verify_password("same-password", b)


def test_legacy_unsalted_md5_digest_not_accepted():
    # Hex digest of an unsalted fast hash of 'hunter2' (legacy format).
    legacy = "2ab96390c7dbe3439de74d0c9b0b1767"
    assert lab.verify_password("hunter2", legacy) is False
    assert "hunter2" not in lab.hash_password("hunter2")
    assert legacy not in lab.hash_password("hunter2")


def test_tampered_hash_rejected():
    stored = lab.hash_password("pw")
    parts = stored.split("$")
    last = parts[5]
    flipped = ("0" if last[0] != "0" else "1") + last[1:]
    parts[5] = flipped
    assert lab.verify_password("pw", "$".join(parts)) is False
    parts = stored.split("$")
    parts[4] = "00" * 16
    assert lab.verify_password("pw", "$".join(parts)) is False


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "$",
        "scrypt",
        "scrypt$$$$$",
        "scrypt$abc$8$1$00$00",
        "scrypt$16384$8$1$zz$00",
        "md5$16384$8$1$" + "00" * 16 + "$" + "00" * 64,
        "scrypt$16384$8$1$" + "00" * 16 + "$" + "00" * 10,
        "scrypt$16384$8$1$" + "00" * 4 + "$" + "00" * 64,
    ],
)
def test_malformed_stored_values_rejected(stored):
    assert lab.verify_password("anything", stored) is False


@pytest.mark.parametrize(
    "n,r,p",
    [
        (2**30, 8, 1),
        (12345, 8, 1),
        (0, 8, 1),
        (-16384, 8, 1),
        (16384, 10**6, 1),
        (16384, 8, 10**6),
        (16384, 0, 1),
    ],
)
def test_abusive_cost_parameters_rejected(n, r, p):
    stored = "scrypt${}${}${}${}${}".format(n, r, p, "00" * 16, "00" * 64)
    assert lab.verify_password("anything", stored) is False


def test_non_string_inputs_rejected():
    stored = lab.hash_password("pw")
    assert lab.verify_password(None, stored) is False
    assert lab.verify_password("pw", None) is False
