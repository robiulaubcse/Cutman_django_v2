"""
Tests for the auth serializers' response shapes and defensive branches
(``accounts/serializers.py``).

The happy paths are covered where they are used (login in
``tests_hashers.py``/``tests_session.py``, registration in
``tests_session.py``); these pin the helpers and guards that only fire on
inputs the HTTP layer normally blocks first:

* ``user_profile_payload(None)`` for callers that pass a missing account,
* a blank e-mail reaching ``CutmanTokenObtainPairSerializer.validate``
  directly (DRF's field validation rejects blanks before it runs),
* the ``auth/user-disabled`` branch, which the default ModelBackend never
  reaches because it filters inactive users out of ``authenticate()`` —
  pinned here so a future backend that returns them keeps the legacy code.
"""
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase

from accounts.serializers import (
    AuthCodeError,
    CutmanTokenObtainPairSerializer,
    user_profile_payload,
)

User = get_user_model()


class UserProfilePayloadTests(SimpleTestCase):
    def test_missing_user_has_no_payload(self):
        self.assertIsNone(user_profile_payload(None))

    def test_unprofiled_account_has_no_payload(self):
        user = User(uid="u1", email="someone@example.com", profile_created=False, data={})
        self.assertIsNone(user_profile_payload(user))

    def test_profiled_account_returns_the_document(self):
        user = User(
            uid="u1",
            email="someone@example.com",
            profile_created=True,
            data={"roles": ["CUTTER"]},
        )
        self.assertEqual(user_profile_payload(user), {"roles": ["CUTTER"]})


class LoginSerializerGuardTests(SimpleTestCase):
    def test_blank_email_is_rejected_before_authentication(self):
        # DRF's CharField blocks "" at field level in real requests; the
        # validate() guard exists for direct/legacy callers.
        serializer = CutmanTokenObtainPairSerializer()
        with self.assertRaises(AuthCodeError) as ctx:
            serializer.validate({"email": "", "password": "whatever"})
        self.assertEqual(ctx.exception.code, "auth/invalid-email")

    @patch("accounts.serializers.authenticate")
    def test_disabled_account_gets_the_legacy_code(self, authenticate_mock):
        authenticate_mock.return_value = User(
            uid="u-disabled", email="disabled@example.com", is_active=False
        )
        serializer = CutmanTokenObtainPairSerializer()
        with self.assertRaises(AuthCodeError) as ctx:
            serializer.validate({"email": "disabled@example.com", "password": "whatever"})
        self.assertEqual(ctx.exception.code, "auth/user-disabled")
        self.assertEqual(ctx.exception.status_code, 401)
