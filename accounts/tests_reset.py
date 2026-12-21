"""
Tests for the password-reset flow (``/api/auth/send-reset-email`` ->
signed link -> ``/api/auth/reset-password``).

Covered:

* the e-mail carries a link minted by ``views._issue_reset_token`` (signed
  ``{uid, n}`` payload, expiring after ``PASSWORD_RESET_TIMEOUT``);
* the link is single-use and a re-request revokes the previous one;
* legacy Firebase error codes for the failure modes the frontend branches on
  (``auth/user-not-found``, ``auth/weak-password``,
  ``auth/invalid-action-code``, ``auth/email-send-failed``);
* the admin-initiated variant (``/api/admin/users/{uid}/send-reset-email``)
  mints the very same link.

Mail is captured with Django's locmem backend; no network is involved.
"""
import re
import time
import urllib.parse
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import mail, signing
from django.core.cache import cache
from django.test import TestCase, override_settings
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import AccessToken

from accounts import views
from accounts.throttle import RESET_MAX_PER_EMAIL, RESET_MAX_PER_IP

User = get_user_model()

SEND_URL = "/api/auth/send-reset-email"
CONFIRM_URL = "/api/auth/reset-password"

TOKEN_RE = re.compile(r"token=([^\s\"']+)")


def token_from_mail() -> str:
    """Extract (and percent-decode) the ``?token=`` payload of the last message."""
    match = TOKEN_RE.search(mail.outbox[-1].body)
    assert match, f"no token in reset e-mail body: {mail.outbox[-1].body!r}"
    # The link is built with urllib.parse.quote(), so the signed payload arrives
    # percent-encoded (URLSearchParams.get() decodes it the same way in a browser).
    return urllib.parse.unquote(match.group(1))


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class PasswordResetTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        # The reset budget lives in the shared cache and outlives a single test.
        cache.clear()
        self.user = User.objects.create_user(
            email="reset@example.com", password="old-pass-1"
        )
        self.user.apply_fs_document(
            {"displayName": "Reset Tester", "roles": ["CUTTER"]}
        )
        self.user.save()

    def request_link(self, email="reset@example.com"):
        return self.client.post(SEND_URL, {"email": email}, format="json")

    def confirm(self, token, password="brand-new-1"):
        return self.client.post(
            CONFIRM_URL, {"token": token, "newPassword": password}, format="json"
        )

    # -- sending ------------------------------------------------------------

    def test_send_reset_email_delivers_signed_link(self):
        response = self.request_link()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"success": True})

        self.assertEqual(len(mail.outbox), 1)
        message = mail.outbox[0]
        self.assertEqual(message.to, ["reset@example.com"])
        self.assertEqual(message.subject, "CUTMAN password reset")
        self.assertIn(settings.PASSWORD_RESET_URL, message.body)

        payload = signing.loads(
            token_from_mail(), salt=views.RESET_TOKEN_SALT
        )
        self.assertEqual(payload["uid"], self.user.uid)

        self.user.refresh_from_db()
        self.assertEqual(self.user.password_reset_nonce, payload["n"])

    def test_password_reset_url_setting_always_defined(self):
        # The view used to guard this with hasattr(); a missing setting used
        # to produce an e-mail with no link at all.
        self.assertTrue(getattr(settings, "PASSWORD_RESET_URL", None))
        self.assertTrue(settings.PASSWORD_RESET_TIMEOUT > 0)

    def test_unknown_email_reports_legacy_code(self):
        response = self.request_link("nobody@example.com")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["code"], "auth/user-not-found")
        self.assertEqual(len(mail.outbox), 0)

    def test_staff_login_ids_never_receive_reset_mail(self):
        User.objects.create_user(email="operator@local.app", password="pw12345")
        response = self.request_link("operator@local.app")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/invalid-email")
        self.assertEqual(len(mail.outbox), 0)

    def test_disabled_account_is_rejected(self):
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        response = self.request_link()
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/user-disabled")
        self.assertEqual(len(mail.outbox), 0)

    def test_mail_failure_surfaces_as_error_not_silence(self):
        with patch.object(views, "send_mail", side_effect=OSError("relay down")):
            response = self.request_link()
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json()["code"], "auth/email-send-failed")

    # -- redeeming ----------------------------------------------------------

    def test_valid_link_sets_new_password_and_signs_in(self):
        self.request_link()
        token = token_from_mail()

        response = self.confirm(token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"success": True, "uid": self.user.uid})

        login = self.client.post(
            "/api/auth/login",
            {"email": "reset@example.com", "password": "brand-new-1"},
            format="json",
        )
        self.assertEqual(login.status_code, 200)

        stale = self.client.post(
            "/api/auth/login",
            {"email": "reset@example.com", "password": "old-pass-1"},
            format="json",
        )
        self.assertEqual(stale.status_code, 401)
        self.assertEqual(stale.json()["code"], "auth/invalid-credential")

    def test_link_is_single_use(self):
        self.request_link()
        token = token_from_mail()
        self.assertEqual(self.confirm(token).status_code, 200)

        reused = self.confirm(token, "another-pass-1")
        self.assertEqual(reused.status_code, 400)
        self.assertEqual(reused.json()["code"], "auth/invalid-action-code")

    def test_new_request_revokes_previous_link(self):
        self.request_link()
        first = token_from_mail()

        self.request_link()
        second = token_from_mail()
        self.assertNotEqual(first, second)

        self.assertEqual(self.confirm(first, "first-attempt-1").status_code, 400)
        self.assertEqual(self.confirm(second, "second-attempt-1").status_code, 200)

    def test_weak_password_is_rejected(self):
        self.request_link()
        token = token_from_mail()

        response = self.confirm(token, "123")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/weak-password")

        # The old password still works: nothing was consumed.
        login = self.client.post(
            "/api/auth/login",
            {"email": "reset@example.com", "password": "old-pass-1"},
            format="json",
        )
        self.assertEqual(login.status_code, 200)

    def test_tampered_token_is_rejected(self):
        self.request_link()
        token = token_from_mail()
        flipped = token[:-1] + ("A" if token[-1] != "A" else "B")

        response = self.confirm(flipped)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/invalid-action-code")

    def test_expired_token_is_rejected(self):
        self.request_link()
        token = token_from_mail()

        with override_settings(PASSWORD_RESET_TIMEOUT=0):
            time.sleep(0.02)
            response = self.confirm(token)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/invalid-action-code")

    def test_missing_token_field_is_rejected(self):
        response = self.client.post(CONFIRM_URL, {"newPassword": "brand-new-1"}, format="json")
        self.assertEqual(response.status_code, 400)

    def test_token_for_a_deleted_account_is_rejected(self):
        self.request_link()
        token = token_from_mail()
        self.user.delete()  # signature still valid, but the account is gone

        response = self.confirm(token)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "auth/invalid-action-code")

    def test_disabled_account_cannot_redeem_a_valid_link(self):
        self.request_link()
        token = token_from_mail()
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])

        response = self.confirm(token)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "auth/user-disabled")

    def test_reset_clears_pending_forced_password_change(self):
        self.user.data = {"displayName": "Reset Tester", "mustChangePassword": True}
        self.user.save(update_fields=["data"])

        self.request_link()
        self.confirm(token_from_mail())

        self.user.refresh_from_db()
        self.assertFalse(self.user.must_change_password)

    def test_reset_does_not_touch_profile_document(self):
        self.request_link()
        self.confirm(token_from_mail())

        self.user.refresh_from_db()
        self.assertEqual(self.user.data.get("displayName"), "Reset Tester")
        self.assertNotIn("password_reset_nonce", self.user.data)

    # -- admin-initiated variant --------------------------------------------

    def test_admin_send_reset_email_mints_usable_link(self):
        admin = User.objects.create_user(
            email="admin@example.com", password="admin-pass-1"
        )
        with override_settings(ADMIN_UIDS=[admin.uid]):
            client = APIClient()
            client.credentials(
                HTTP_AUTHORIZATION=f"Bearer {AccessToken.for_user(admin)}"
            )
            response = client.post(
                f"/api/admin/users/{self.user.uid}/send-reset-email", {}, format="json"
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(
            self.confirm(token_from_mail(), "admin-reset-1").status_code, 200
        )


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class PasswordResetThrottleTests(TestCase):
    """
    ``/api/auth/send-reset-email`` is unauthenticated and sends real mail, so
    it is capped per target address and per client IP (see accounts/throttle).
    """

    def setUp(self):
        self.client = APIClient()
        cache.clear()
        User.objects.create_user(email="busy@example.com", password="pw12345")

    def send(self, email, **extra):
        return self.client.post(SEND_URL, {"email": email}, format="json", **extra)

    def test_budget_per_target_address(self):
        for attempt in range(1, RESET_MAX_PER_EMAIL + 1):
            response = self.send("busy@example.com")
            self.assertEqual(response.status_code, 200, f"attempt {attempt} within budget")
            self.assertEqual(len(mail.outbox), attempt)

        blocked = self.send("busy@example.com")
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(blocked.json()["code"], "auth/too-many-requests")
        self.assertEqual(
            len(mail.outbox), RESET_MAX_PER_EMAIL, "no mail leaves past the budget"
        )

    def test_budget_per_client_ip_counts_probing_too(self):
        # Unknown addresses are rejected with 404 but still spend the budget,
        # so enumeration cannot be used to keep triggering lookups.
        for i in range(RESET_MAX_PER_IP):
            response = self.send(f"probe-{i}@example.com")
            self.assertEqual(response.status_code, 404)

        blocked = self.send("probe-new@example.com")
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(blocked.json()["code"], "auth/too-many-requests")

    def test_a_different_forwarded_ip_gets_its_own_budget(self):
        for i in range(RESET_MAX_PER_IP):
            self.send(f"probe-{i}@example.com")

        behind_proxy = self.send(
            "fresh@example.com", HTTP_X_FORWARDED_FOR="203.0.113.7"
        )
        self.assertEqual(
            behind_proxy.status_code,
            404,
            "the proxy-forwarded client address has its own budget",
        )
