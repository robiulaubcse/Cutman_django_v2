"""
Session lifecycle tests for the auth endpoints: register -> login -> refresh
-> logout, plus the sensitive password operations (change-password, reauth)
that must demand a *fresh* session.

These pin the legacy Firebase semantics the frontend shim relies on:

* ``auth/weak-password`` / ``auth/email-already-in-use`` / ``auth/invalid-email``
  on registration,
* ``auth/too-many-requests`` after repeated failed logins (the lockout the
  legacy UI shows verbatim),
* ``auth/requires-recent-login`` when a password change arrives without a
  recent sign-in and without the current password,
* logout blacklisting the refresh token so a stolen pair dies with the session.
"""
from datetime import timedelta

from django.contrib.auth import authenticate, get_user_model
from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import AccessToken

from accounts.views import RECENT_LOGIN_SECONDS

User = get_user_model()

REGISTER_URL = "/api/auth/register"
LOGIN_URL = "/api/auth/login"
REFRESH_URL = "/api/auth/refresh"
LOGOUT_URL = "/api/auth/logout"
ME_URL = "/api/auth/me"
CHANGE_PASSWORD_URL = "/api/auth/change-password"
REAUTH_URL = "/api/auth/reauth"


def bearer(client: APIClient, user) -> APIClient:
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {AccessToken.for_user(user)}")
    return client


def login(client: APIClient, email: str, password: str) -> dict:
    response = client.post(LOGIN_URL, {"email": email, "password": password}, format="json")
    assert response.status_code == 200, response.content
    return response.json()


class RegisterTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def test_register_issues_tokens_for_an_unprofiled_account(self):
        response = self.client.post(
            REGISTER_URL, {"email": "Newcomer@Example.com", "password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body["access"] and body["refresh"])
        self.assertEqual(body["email"], "newcomer@example.com")  # normalized
        self.assertIsNone(body["user"], "profile document is written later by the frontend")

        user = User.objects.get(uid=body["uid"])
        self.assertFalse(user.profile_created)
        self.assertIsNotNone(user.last_auth_at, "registration counts as a fresh sign-in")

    def test_register_rejects_a_duplicate_email(self):
        User.objects.create_user(email="taken@example.com", password="pw12345")
        response = self.client.post(
            REGISTER_URL, {"email": "TAKEN@example.com", "password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "auth/email-already-in-use")

    def test_register_enforces_the_six_character_minimum(self):
        response = self.client.post(
            REGISTER_URL, {"email": "short@example.com", "password": "123"}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/weak-password")

    def test_register_rejects_a_malformed_email(self):
        response = self.client.post(
            REGISTER_URL, {"email": "no-at-sign", "password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/invalid-email")


class LoginTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        # Failed-login counters live in the shared cache and outlive a test.
        cache.clear()
        self.user = User.objects.create_user(
            email="worker@example.com", password="current-pw1", data={"roles": ["CUTTER"]}
        )

    def tearDown(self):
        cache.clear()

    def test_login_returns_the_legacy_payload(self):
        body = login(self.client, "worker@example.com", "current-pw1")
        self.assertTrue(body["access"] and body["refresh"])
        self.assertEqual(body["uid"], self.user.uid)
        self.assertEqual(body["email"], "worker@example.com")
        self.assertEqual(body["user"]["roles"], ["CUTTER"])

    def test_unknown_email_and_wrong_password_share_one_code(self):
        # Firebase answers auth/invalid-credential for both; the legacy UI
        # branches on this exact code.
        for email in ("ghost@example.com", "worker@example.com"):
            with self.subTest(email=email):
                response = self.client.post(
                    LOGIN_URL, {"email": email, "password": "wrong-pw"}, format="json"
                )
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.json()["code"], "auth/invalid-credential")

    def test_email_without_a_dot_is_rejected_before_authentication(self):
        response = self.client.post(
            LOGIN_URL, {"email": "worker@nodot", "password": "current-pw1"}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/invalid-email")

    def test_repeated_failures_trip_the_legacy_lockout(self):
        # record_failed_login returns True on the MAXth failure.
        for attempt in range(1, 10):
            response = self.client.post(
                LOGIN_URL, {"email": "worker@example.com", "password": "wrong-pw"}, format="json"
            )
            self.assertEqual(response.status_code, 401, f"attempt {attempt}")
        locked = self.client.post(
            LOGIN_URL, {"email": "worker@example.com", "password": "wrong-pw"}, format="json"
        )
        self.assertEqual(locked.status_code, 429)
        self.assertEqual(locked.json()["code"], "auth/too-many-requests")

    def test_successful_login_clears_the_lockout_counter(self):
        for _ in range(3):
            self.client.post(
                LOGIN_URL, {"email": "worker@example.com", "password": "wrong-pw"}, format="json"
            )
        login(self.client, "worker@example.com", "current-pw1")
        # A fresh success resets the counter: the next typo is a plain 401 again.
        response = self.client.post(
            LOGIN_URL, {"email": "worker@example.com", "password": "wrong-pw"}, format="json"
        )
        self.assertEqual(response.status_code, 401)


class MeAndRefreshTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            email="worker@example.com", password="current-pw1", data={"displayName": "Worker"}
        )

    def test_me_returns_the_profile_document(self):
        bearer(self.client, self.user)
        response = self.client.get(ME_URL)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["uid"], self.user.uid)
        self.assertEqual(body["displayName"], "Worker")
        self.assertEqual(body["user"]["displayName"], "Worker")

    def test_refresh_rotates_the_token_pair(self):
        tokens = login(self.client, "worker@example.com", "current-pw1")
        response = self.client.post(REFRESH_URL, {"refresh": tokens["refresh"]}, format="json")
        self.assertEqual(response.status_code, 200)
        rotated = response.json()
        self.assertNotEqual(rotated["access"], tokens["access"])
        self.assertTrue(rotated["refresh"])

    def test_refresh_rejects_a_garbage_token(self):
        response = self.client.post(REFRESH_URL, {"refresh": "not-a-jwt"}, format="json")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/invalid-refresh-token")

    def test_refresh_rejects_an_expired_token(self):
        from rest_framework_simplejwt.tokens import RefreshToken

        expired = RefreshToken.for_user(self.user)
        expired.payload["exp"] = int((timezone.now() - timedelta(days=1)).timestamp())

        response = self.client.post(REFRESH_URL, {"refresh": str(expired)}, format="json")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/invalid-refresh-token")

    def test_refresh_rejects_a_token_whose_account_was_deleted(self):
        from rest_framework_simplejwt.tokens import RefreshToken

        orphaned = str(RefreshToken.for_user(self.user))
        self.user.delete()

        response = self.client.post(REFRESH_URL, {"refresh": orphaned}, format="json")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/invalid-refresh-token")

    def test_logout_blacklists_the_refresh_token(self):
        tokens = login(self.client, "worker@example.com", "current-pw1")
        bearer(self.client, self.user)  # logout requires an authenticated session

        out = self.client.post(LOGOUT_URL, {"refresh": tokens["refresh"]}, format="json")
        self.assertEqual(out.status_code, 200)
        self.assertTrue(out.json()["success"])

        replay = self.client.post(REFRESH_URL, {"refresh": tokens["refresh"]}, format="json")
        self.assertEqual(replay.status_code, 401, "a blacklisted refresh token must not rotate")
        self.assertEqual(replay.json()["code"], "auth/invalid-refresh-token")

    def test_logout_tolerates_an_already_dead_refresh_token(self):
        bearer(self.client, self.user)
        response = self.client.post(LOGOUT_URL, {"refresh": "garbage"}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])


class ChangePasswordTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            email="worker@example.com", password="current-pw1", data={"roles": ["CUTTER"]}
        )

    def stale(self, seconds: int = RECENT_LOGIN_SECONDS + 1):
        """Age the recent-login window so the next sensitive call demands re-auth."""
        self.user.last_auth_at = timezone.now() - timedelta(seconds=seconds)
        self.user.save(update_fields=["last_auth_at"])

    def change(self, payload: dict):
        bearer(self.client, self.user)
        return self.client.post(CHANGE_PASSWORD_URL, payload, format="json")

    def test_weak_new_password_is_rejected(self):
        self.stale()
        response = self.change({"newPassword": "123", "currentPassword": "current-pw1"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/weak-password")

    def test_wrong_current_password_is_rejected(self):
        self.stale()
        response = self.change({"newPassword": "brand-new-1", "currentPassword": "wrong-pw"})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/wrong-password")

    def test_stale_session_without_current_password_demands_reauth(self):
        self.stale()
        response = self.change({"newPassword": "brand-new-1"})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/requires-recent-login")

    def test_no_login_timestamp_also_demands_reauth(self):
        # Freshly created row: last_auth_at has never been set.
        self.assertIsNone(self.user.last_auth_at)
        response = self.change({"newPassword": "brand-new-1"})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/requires-recent-login")

    def test_fresh_login_allows_a_password_change_without_current_password(self):
        login(self.client, "worker@example.com", "current-pw1")  # stamps last_auth_at
        bearer(self.client, self.user)

        response = self.client.post(CHANGE_PASSWORD_URL, {"newPassword": "brand-new-1"}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])

        self.assertIsNone(
            authenticate(None, username="worker@example.com", password="current-pw1"),
            "the old password must stop working",
        )

    def test_current_password_stands_in_for_a_fresh_login(self):
        self.stale()
        response = self.change({"newPassword": "brand-new-1", "currentPassword": "current-pw1"})
        self.assertEqual(response.status_code, 200)

        self.user.refresh_from_db()
        self.assertLess(
            timezone.now() - self.user.last_auth_at,
            timedelta(seconds=RECENT_LOGIN_SECONDS),
            "supplying the current password refreshes the recent-login window",
        )

    def test_pending_forced_change_is_cleared_by_a_password_change(self):
        self.user.data = {"roles": ["CUTTER"], "mustChangePassword": True}
        self.user.save(update_fields=["data"])
        self.user.refresh_from_db()
        self.assertTrue(self.user.must_change_password)

        response = self.change({"newPassword": "brand-new-1", "currentPassword": "current-pw1"})
        self.assertEqual(response.status_code, 200)

        self.user.refresh_from_db()
        self.assertFalse(self.user.must_change_password)
        self.assertFalse(self.user.data["mustChangePassword"])


class ReauthTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            email="worker@example.com", password="current-pw1", data={"roles": ["CUTTER"]}
        )

    def test_wrong_password_does_not_refresh_the_window(self):
        bearer(self.client, self.user)
        response = self.client.post(REAUTH_URL, {"password": "wrong-pw"}, format="json")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/wrong-password")

        self.user.refresh_from_db()
        self.assertIsNone(self.user.last_auth_at)

    def test_correct_password_issues_a_fresh_pair_and_window(self):
        bearer(self.client, self.user)
        response = self.client.post(REAUTH_URL, {"password": "current-pw1"}, format="json")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertTrue(body["access"] and body["refresh"])
        self.assertEqual(body["uid"], self.user.uid)

        self.user.refresh_from_db()
        self.assertIsNotNone(self.user.last_auth_at)
