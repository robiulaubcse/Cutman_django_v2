"""
Tests for Firebase Identity-Toolkit SCRYPT password-hash verification
(``accounts.hashers``) and the migrated-account login path.

Vector note: the ``scrypt$...`` hashes are generated in-test with the
parameters Google documents (N=16384, r=8, p=1) in both base64 flavors and
both key lengths. They exercise the hasher's plumbing and its fail-closed
behavior; verifying against a real Firebase export requires live credentials
and is covered by ``scripts/export-firestore.ts`` + the import command's
``--passwords firebase`` flow instead.
"""
from __future__ import annotations

import base64
import hashlib

from django.contrib.auth.hashers import (
    ScryptPasswordHasher,
    check_password,
    identify_hasher,
    make_password,
)
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APIClient

from accounts.hashers import FirebaseScryptPasswordHasher
from accounts.models import User


def firebase_hash(
    password: str,
    *,
    salt: bytes = b"0123456789abcdef",
    dklen: int = 64,
    urlsafe: bool = False,
    n: int = 16384,
    r: int = 8,
    p: int = 1,
) -> str:
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=dklen, maxmem=64 * 1024 * 1024
    )

    def enc(raw: bytes) -> str:
        if urlsafe:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        return base64.b64encode(raw).decode("ascii")

    return f"scrypt${n}${r}${p}${enc(salt)}${enc(derived)}"


class FirebaseScryptHasherTests(SimpleTestCase):
    def test_verifies_standard_base64_dklen64(self):
        encoded = firebase_hash("legacy-secret-1")
        self.assertTrue(check_password("legacy-secret-1", encoded))
        self.assertFalse(check_password("wrong-password", encoded))

    def test_verifies_urlsafe_base64_dklen32(self):
        # The two variants Firebase exports in the wild: url-safe, unpadded
        # base64 and a 32-byte derived key.
        encoded = firebase_hash("legacy-secret-1", dklen=32, urlsafe=True)
        self.assertTrue(check_password("legacy-secret-1", encoded))
        self.assertFalse(check_password("still-wrong", encoded))

    def test_identify_routes_scrypt_prefix_to_firebase_hasher(self):
        hasher = identify_hasher(firebase_hash("x"))
        self.assertIsInstance(hasher, FirebaseScryptPasswordHasher)
        # Both hashers claim the algorithm name; ours must win the lookup.
        self.assertEqual(hasher.algorithm, "scrypt")

    def test_new_passwords_still_use_pbkdf2(self):
        # PBKDF2 is first in PASSWORD_HASHERS: user-facing hashes never come
        # out of the Firebase hasher.
        self.assertTrue(make_password("fresh-password").startswith("pbkdf2_sha256$"))

    def test_malformed_scrypt_hashes_fail_closed(self):
        for bad in (
            "",
            "scrypt",
            "scrypt$not-a-number$8$1$c2FsdA$aGFzaA",
            "scrypt$16384$8$1$$",  # empty salt/hash
            "scrypt$16384$8$1$!!!!$!!!!",  # undecodable base64
            # Absurd parameters must be refused before any hashing runs
            # (a crafted hash can never turn login into a memory bomb).
            "scrypt$999999999$64$32$c2FsdA$aGFzaA",
            firebase_hash("x") + "tampered",
        ):
            with self.subTest(encoded=bad):
                self.assertFalse(check_password("whatever", bad))

    def test_pbkdf2_hashes_still_verify(self):
        encoded = make_password("normal-password")
        self.assertTrue(check_password("normal-password", encoded))
        self.assertFalse(check_password("nope", encoded))

    def test_django_native_scrypt_hash_still_verifies(self):
        # Our hasher claims the "scrypt" algorithm name, so it must delegate
        # Django-native encodings instead of rejecting them.
        encoded = ScryptPasswordHasher().encode("native-password", "n0ncesalt")
        self.assertTrue(check_password("native-password", encoded))
        self.assertFalse(check_password("wrong", encoded))

    def test_encode_delegates_to_djangos_scrypt_hasher(self):
        # New hashes never come from this class (PBKDF2 is first in
        # PASSWORD_HASHERS), but encode() must still produce a valid format.
        hasher = FirebaseScryptPasswordHasher()
        encoded = hasher.encode("some-password", "n0ncesalt")
        self.assertTrue(encoded.startswith("scrypt$"))
        self.assertTrue(hasher.verify("some-password", encoded))
        self.assertFalse(hasher.verify("wrong", encoded))

    def test_verify_rejects_non_string_inputs(self):
        hasher = FirebaseScryptPasswordHasher()
        self.assertFalse(hasher.verify(None, firebase_hash("x")))
        self.assertFalse(hasher.verify("pw", None))
        self.assertFalse(hasher.verify(12345, 67890))

    def test_non_power_of_two_n_fails_closed(self):
        # n=6 passes the range bounds above but OpenSSL refuses it; the
        # hasher must answer False instead of letting ValueError escape a
        # login attempt.
        salt_b64 = base64.b64encode(b"0123456789abcdef").decode("ascii")
        hash_b64 = base64.b64encode(b"\x00" * 64).decode("ascii")
        self.assertFalse(check_password("whatever", f"scrypt$6$8$1${salt_b64}${hash_b64}"))


class MigratedAccountLoginTests(TestCase):
    """End-to-end: a Firebase-hash account logs in through /api/auth/login."""

    def _migrated_user(self, password: str) -> User:
        user = User.objects.create_user(email="migrated@test.local", password=None)
        user.password = firebase_hash(password)
        user.save(update_fields=["password"])
        return user

    def test_login_with_carried_firebase_hash(self):
        self._migrated_user("legacy-secret-1")
        response = APIClient().post(
            "/api/auth/login",
            {"email": "migrated@test.local", "password": "legacy-secret-1"},
            format="json",
        )
        self.assertEqual(response.status_code, 200, response.content)
        payload = response.json()
        self.assertIn("access", payload)
        self.assertIn("refresh", payload)

    def test_wrong_password_is_rejected(self):
        self._migrated_user("legacy-secret-1")
        response = APIClient().post(
            "/api/auth/login",
            {"email": "migrated@test.local", "password": "wrong-password"},
            format="json",
        )
        self.assertEqual(response.status_code, 401)

    def test_pbkdf2_account_still_logs_in(self):
        # Existing (non-migrated) accounts keep working alongside.
        User.objects.create_user(email="native@test.local", password="native-secret")
        response = APIClient().post(
            "/api/auth/login",
            {"email": "native@test.local", "password": "native-secret"},
            format="json",
        )
        self.assertEqual(response.status_code, 200, response.content)
