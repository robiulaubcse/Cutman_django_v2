"""
Tests for the admin user-management endpoints (``accounts/views_admin.py``).

These replace the legacy *secondary Firebase Auth instance* operations used by
the AdminModule (create account, verify a password, set a password, delete an
account, send a reset e-mail) plus the preserved
``POST /api/admin/reset-password`` contract (405/401/403/501).

Server-side enforcement is the point: the AdminModule UI gate no longer exists
in backend mode, so every route must independently prove the caller is an ADMIN
(``AdminAPIView.initial``) and apply the same legacy Firebase error codes the
frontend shim surfaces.
"""
from unittest.mock import patch

from django.contrib.auth import authenticate, get_user_model
from django.core import mail
from django.test import TestCase, override_settings
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import AccessToken

from accounts.rules import OWNER_EMAIL
from accounts.views_admin import verify_admin_authorization

User = get_user_model()

USERS_URL = "/api/admin/users"
RESET_URL = "/api/admin/reset-password"


def client_for(user) -> APIClient:
    """Authenticated API client carrying the caller's JWT bearer token."""
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {AccessToken.for_user(user)}")
    return client


def make_admin(**kwargs) -> User:
    """
    ADMIN account. ``data`` (not the ``roles=`` kwarg) is authoritative:
    ``User.save()`` re-derives every profile column from the document, so a
    bare ``roles=[...]`` would be wiped on write.
    """
    defaults = {
        "email": "boss@example.com",
        "password": "admin-pass-1",
        "data": {"roles": ["ADMIN"], "displayName": "Boss"},
    }
    defaults.update(kwargs)
    return User.objects.create_user(**defaults)


def make_role_holder(role: str, email: str, **kwargs) -> User:
    defaults = {"email": email, "password": "pw12345", "data": {"roles": [role]}}
    defaults.update(kwargs)
    return User.objects.create_user(**defaults)


class VerifyAdminAuthorizationTests(TestCase):
    def test_anonymous_caller_is_never_an_admin(self):
        self.assertFalse(verify_admin_authorization(None))

    def test_admin_uid_allowlist_grants_access(self):
        user = User.objects.create_user(email="svc@example.com", password="pw12345")
        with override_settings(ADMIN_UIDS=[user.uid]):
            self.assertTrue(verify_admin_authorization(user))
        with override_settings(ADMIN_UIDS=["someone-else"]):
            self.assertFalse(verify_admin_authorization(user))

    def test_admin_role_and_owner_email_grant_access(self):
        self.assertTrue(verify_admin_authorization(make_admin()))
        owner = User.objects.create_user(
            email=OWNER_EMAIL, password="pw12345", data={"roles": []}
        )
        self.assertTrue(verify_admin_authorization(owner))

    def test_ordinary_role_holder_is_rejected(self):
        cutter = make_role_holder("CUTTER", "cutter@example.com")
        self.assertFalse(verify_admin_authorization(cutter))


class AdminGateTests(TestCase):
    """Every AdminAPIView must independently enforce the admin gate."""

    def setUp(self):
        self.admin = make_admin()
        self.cutter = make_role_holder("CUTTER", "cutter@example.com")

    def test_non_admin_gets_legacy_403_shape(self):
        response = client_for(self.cutter).post(
            USERS_URL, {"email": "x@example.com", "password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "admin/forbidden")

    def test_anonymous_caller_gets_401_permission_denied(self):
        response = APIClient().post(
            USERS_URL, {"email": "x@example.com", "password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "permission-denied")

    def test_admin_passes_the_gate(self):
        response = client_for(self.admin).post(
            USERS_URL, {"email": "fresh@example.com", "password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 201)


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class AdminUserCreateTests(TestCase):
    def setUp(self):
        self.client = client_for(make_admin())

    def test_invalid_email_is_rejected(self):
        response = self.client.post(
            USERS_URL, {"email": "not-an-email", "password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/invalid-email")

    def test_short_password_is_rejected(self):
        response = self.client.post(
            USERS_URL, {"email": "new@example.com", "password": "123"}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/weak-password")

    def test_duplicate_email_is_rejected(self):
        User.objects.create_user(email="taken@example.com", password="pw12345")
        response = self.client.post(
            USERS_URL, {"email": "TAKEN@example.com", "password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "auth/email-already-in-use")

    def test_create_returns_a_working_unprofiled_account(self):
        response = self.client.post(
            USERS_URL, {"email": "Fresh@Example.com", "password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 201)
        body = response.json()
        self.assertEqual(body["email"], "fresh@example.com")  # normalized
        self.assertIsNone(body["user"], "profile document does not exist yet")

        # The credential really authenticates, and no profile rows appeared.
        self.assertIsNotNone(
            authenticate(None, username="fresh@example.com", password="secret123")
        )
        created = User.objects.get(uid=body["uid"])
        self.assertFalse(created.profile_created)


class AdminVerifyCredentialsTests(TestCase):
    def setUp(self):
        self.client = client_for(make_admin())
        self.target = User.objects.create_user(
            email="worker@example.com", password="current-pw1"
        )

    def test_unknown_email_is_rejected(self):
        response = self.client.post(
            f"{USERS_URL}/verify-credentials",
            {"email": "ghost@example.com", "password": "whatever"},
            format="json",
        )
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["code"], "auth/user-not-found")

    def test_wrong_password_is_rejected(self):
        response = self.client.post(
            f"{USERS_URL}/verify-credentials",
            {"email": "worker@example.com", "password": "wrong-pw"},
            format="json",
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/invalid-credential")

    def test_correct_password_recovers_the_uid(self):
        response = self.client.post(
            f"{USERS_URL}/verify-credentials",
            {"email": "  WORKER@example.com  ", "password": "current-pw1"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["uid"], self.target.uid)
        self.assertEqual(body["email"], "worker@example.com")


class AdminSetPasswordTests(TestCase):
    def setUp(self):
        self.client = client_for(make_admin())
        self.target = User.objects.create_user(
            email="worker@example.com", password="current-pw1", profile_created=True
        )

    def test_short_password_is_rejected(self):
        response = self.client.post(
            f"{USERS_URL}/{self.target.uid}/password", {"password": "123"}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/weak-password")

    def test_unknown_uid_is_rejected(self):
        response = self.client.post(
            f"{USERS_URL}/no-such-uid/password", {"password": "secret123"}, format="json"
        )
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["code"], "auth/user-not-found")

    def test_password_is_replaced(self):
        response = self.client.post(
            f"{USERS_URL}/{self.target.uid}/password", {"password": "brand-new-1"}, format="json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])

        self.assertIsNone(
            authenticate(None, username="worker@example.com", password="current-pw1")
        )
        self.assertIsNotNone(
            authenticate(None, username="worker@example.com", password="brand-new-1")
        )

    def test_must_change_password_flag_is_persisted(self):
        response = self.client.post(
            f"{USERS_URL}/{self.target.uid}/password",
            {"password": "brand-new-1", "mustChangePassword": True},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.target.refresh_from_db()
        self.assertTrue(self.target.data["mustChangePassword"])

        # Omitting the flag leaves the document untouched.
        self.client.post(
            f"{USERS_URL}/{self.target.uid}/password", {"password": "another-1"}, format="json"
        )
        self.target.refresh_from_db()
        self.assertTrue(self.target.data["mustChangePassword"])


class AdminDeleteUserTests(TestCase):
    def setUp(self):
        self.client = client_for(make_admin())
        self.target = User.objects.create_user(
            email="worker@example.com", password="current-pw1"
        )

    def test_unknown_uid_is_rejected(self):
        response = self.client.delete(f"{USERS_URL}/ghost-uid")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["code"], "auth/user-not-found")

    def test_wrong_supplied_password_aborts_the_delete(self):
        response = self.client.delete(
            f"{USERS_URL}/{self.target.uid}", {"password": "wrong-pw"}, format="json"
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/invalid-credential")
        self.assertTrue(User.objects.filter(uid=self.target.uid).exists())

    def test_delete_with_the_correct_password(self):
        response = self.client.delete(
            f"{USERS_URL}/{self.target.uid}", {"password": "current-pw1"}, format="json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])
        self.assertFalse(User.objects.filter(uid=self.target.uid).exists())

    def test_delete_without_a_password_uses_admin_privilege(self):
        response = self.client.delete(f"{USERS_URL}/{self.target.uid}")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(uid=self.target.uid).exists())


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class AdminSendResetEmailTests(TestCase):
    def setUp(self):
        self.client = client_for(make_admin())
        self.target = User.objects.create_user(
            email="worker@example.com", password="current-pw1", data={"displayName": "Worker"}
        )

    def test_unknown_uid_is_rejected(self):
        response = self.client.post(f"{USERS_URL}/ghost-uid/send-reset-email", {}, format="json")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["code"], "auth/user-not-found")

    def test_staff_login_ids_never_receive_mail(self):
        staff = User.objects.create_user(email="operator@local.app", password="pw12345")
        response = self.client.post(
            f"{USERS_URL}/{staff.uid}/send-reset-email", {}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/invalid-email")
        self.assertEqual(len(mail.outbox), 0)

    def test_disabled_account_is_rejected(self):
        self.target.is_active = False
        self.target.save(update_fields=["is_active"])
        response = self.client.post(
            f"{USERS_URL}/{self.target.uid}/send-reset-email", {}, format="json"
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/user-disabled")
        self.assertEqual(len(mail.outbox), 0)

    def test_transport_failure_surfaces_email_send_failed(self):
        with patch("django.core.mail.send_mail", side_effect=OSError("smtp down")):
            response = self.client.post(
                f"{USERS_URL}/{self.target.uid}/send-reset-email", {}, format="json"
            )
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json()["code"], "auth/email-send-failed")

    def test_happy_path_sends_a_link_under_the_expected_url(self):
        response = self.client.post(
            f"{USERS_URL}/{self.target.uid}/send-reset-email", {}, format="json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])
        self.assertEqual(len(mail.outbox), 1)

        # The body carries the signed token under PASSWORD_RESET_URL (full
        # mint -> redeem coverage lives in tests_reset.py).
        from django.conf import settings

        body = mail.outbox[0].body
        self.assertIn(settings.PASSWORD_RESET_URL, body)
        self.assertIn("?token=", body)
        self.assertIn("Worker", body, "greets the display name")


class AdminResetPasswordContractTests(TestCase):
    """
    The legacy ``POST /api/admin/reset-password`` contract, preserved verbatim:
    non-POST -> 405, no/invalid token -> 401, not admin -> 403, authorized -> 501.
    """

    def setUp(self):
        self.admin = make_admin()
        self.cutter = make_role_holder("CUTTER", "cutter@example.com")

    def test_get_and_put_are_method_not_allowed(self):
        for method in (APIClient().get, APIClient().put):
            with self.subTest(method=method.__name__):
                response = method(RESET_URL)
                self.assertEqual(response.status_code, 405)
                self.assertEqual(response.json()["error"], "Method Not Allowed")
                self.assertEqual(response["Allow"], "POST")

    def test_post_without_a_token_is_unauthorized(self):
        response = APIClient().post(RESET_URL, {}, format="json")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["error"], "Unauthorized")

    def test_post_with_a_garbage_token_is_unauthorized(self):
        response = APIClient().post(
            RESET_URL, {}, format="json", HTTP_AUTHORIZATION="Bearer not-a-jwt"
        )
        self.assertEqual(response.status_code, 401)

    def test_post_with_a_non_admin_is_forbidden(self):
        response = client_for(self.cutter).post(RESET_URL, {}, format="json")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"], "Forbidden")

    def test_authorized_admin_gets_the_starter_tier_501(self):
        response = client_for(self.admin).post(RESET_URL, {}, format="json")
        self.assertEqual(response.status_code, 501)
        self.assertEqual(response.json()["error"], "Not Supported on Starter Tier")

    # DRF runs the same authenticator during initial(), so the handler's own
    # re-auth pass only fails if the second parse disagrees with the first.
    # That cannot be reached over HTTP — pin it with a direct call instead.
    def test_post_maps_a_reauthentication_failure_to_401(self):
        from unittest.mock import MagicMock, patch

        from accounts.views_admin import AdminResetPasswordView

        with patch("accounts.views_admin.JWTAuthentication") as jwt:
            jwt.return_value.authenticate.side_effect = ValueError("token exploded")
            response = AdminResetPasswordView().post(MagicMock())

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data["error"], "Unauthorized")

    def test_post_reraises_auth_code_errors_untouched(self):
        from unittest.mock import MagicMock, patch

        from accounts.serializers import AuthCodeError
        from accounts.views_admin import AdminResetPasswordView

        with patch("accounts.views_admin.JWTAuthentication") as jwt:
            jwt.return_value.authenticate.side_effect = AuthCodeError(
                "auth/user-disabled", "nope", 401
            )
            with self.assertRaises(AuthCodeError):
                AdminResetPasswordView().post(MagicMock())
