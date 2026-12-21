"""
Tests for the Google OAuth2 popup sign-in flow (``/api/auth/google/*``).

The flow (see ``accounts/views.py``):

* ``GET /api/auth/google/authorize`` validates the frontend origin, stores it
  in a signed state cookie and 302-redirects to Google;
* ``GET /api/auth/google/callback`` verifies the state, exchanges the code,
  upserts the user and answers the popup with a ``postMessage`` bridge page;
* ``GET /api/auth/google/status`` tells the login screen whether Google
  sign-in is configured.

Google's token endpoints are always mocked (``_exchange_code``,
``_verify_id_token`` / ``_read_google_json``) — no network access happens.
"""
import json
import urllib.error
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

from django.contrib.auth import get_user_model
from django.core import signing
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from rest_framework_simplejwt.tokens import AccessToken

from accounts import views

User = get_user_model()

ALLOWED_ORIGIN = "http://localhost:5173"

# Deterministic server-side configuration for the flow tests (the real values
# come from the environment; override_settings replaces them per test class).
CONFIG = {
    "GOOGLE_OAUTH_CLIENT_ID": "test-client-id",
    "GOOGLE_OAUTH_CLIENT_SECRET": "test-client-secret",
    "GOOGLE_OAUTH_REDIRECT_URI": "",
    "FRONTEND_ORIGINS": [ALLOWED_ORIGIN],
}


def _script_json(body: str, name: str):
    """Decode a ``var <name> = <json>;`` literal from the bridge page."""
    marker = f"var {name} = "
    index = body.index(marker) + len(marker)
    value, _ = json.JSONDecoder().raw_decode(body[index:])
    return value


@override_settings(**CONFIG)
class GoogleAuthorizeTests(TestCase):
    def test_not_configured_returns_503(self):
        with override_settings(GOOGLE_OAUTH_CLIENT_ID="", GOOGLE_OAUTH_CLIENT_SECRET=""):
            response = self.client.get(
                "/api/auth/google/authorize", {"origin": ALLOWED_ORIGIN}
            )
        self.assertEqual(response.status_code, 503)
        payload = json.loads(response.content)
        self.assertEqual(payload["code"], "auth/operation-not-allowed")
        self.assertIn("not configured", payload["message"])

    def test_unknown_origin_returns_400(self):
        response = self.client.get(
            "/api/auth/google/authorize", {"origin": "https://evil.example"}
        )
        self.assertEqual(response.status_code, 400)
        payload = json.loads(response.content)
        self.assertEqual(payload["code"], "auth/operation-not-allowed")

    def test_origin_with_path_returns_400(self):
        response = self.client.get(
            "/api/auth/google/authorize", {"origin": f"{ALLOWED_ORIGIN}/app"}
        )
        self.assertEqual(response.status_code, 400)
        payload = json.loads(response.content)
        self.assertEqual(payload["code"], "auth/operation-not-allowed")

    def test_missing_origin_returns_400(self):
        response = self.client.get("/api/auth/google/authorize")
        self.assertEqual(response.status_code, 400)
        payload = json.loads(response.content)
        self.assertEqual(payload["code"], "auth/operation-not-allowed")

    def test_redirects_to_google_with_signed_state_cookie(self):
        response = self.client.get(
            "/api/auth/google/authorize", {"origin": ALLOWED_ORIGIN}
        )
        self.assertEqual(response.status_code, 302)

        location = response["Location"]
        self.assertTrue(
            location.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
        )
        query = parse_qs(urlparse(location).query)
        self.assertEqual(query["client_id"], ["test-client-id"])
        self.assertEqual(query["response_type"], ["code"])
        self.assertEqual(query["scope"], ["openid email profile"])
        self.assertEqual(query["prompt"], ["select_account"])
        self.assertNotIn("access_type", query)
        self.assertTrue(
            query["redirect_uri"][0].endswith("/api/auth/google/callback")
        )

        morsel = response.cookies[views.GOOGLE_STATE_COOKIE]
        self.assertEqual(morsel.value, query["state"][0])
        self.assertEqual(morsel["path"], "/api/auth/google/")
        self.assertEqual(morsel["samesite"], "Lax")
        self.assertTrue(morsel["httponly"])
        self.assertFalse(morsel["secure"])
        self.assertEqual(str(morsel["max-age"]), "600")

        # The cookie carries the validated origin, signed and time-limited.
        state = signing.loads(
            morsel.value, salt=views.GOOGLE_STATE_SALT, max_age=views.GOOGLE_STATE_MAX_AGE
        )
        self.assertEqual(state, {"origin": ALLOWED_ORIGIN})

    def test_origin_trailing_slash_is_normalized(self):
        response = self.client.get(
            "/api/auth/google/authorize", {"origin": f"{ALLOWED_ORIGIN}/"}
        )
        self.assertEqual(response.status_code, 302)
        state = signing.loads(
            response.cookies[views.GOOGLE_STATE_COOKIE].value,
            salt=views.GOOGLE_STATE_SALT,
            max_age=views.GOOGLE_STATE_MAX_AGE,
        )
        self.assertEqual(state, {"origin": ALLOWED_ORIGIN})


@override_settings(**CONFIG)
class GoogleCallbackStateTests(TestCase):
    """Bad/missing state -> 400 HTML and NO postMessage (untrusted origin)."""

    def test_missing_state_cookie_returns_400_without_post_message(self):
        response = self.client.get("/api/auth/google/callback", {"code": "abc"})
        self.assertEqual(response.status_code, 400)
        self.assertTrue(response["Content-Type"].startswith("text/html"))
        body = response.content.decode()
        self.assertNotIn("postMessage", body)
        self.assertIn("close this window", body.lower())

    def test_tampered_state_cookie_returns_400_without_post_message(self):
        self.client.cookies[views.GOOGLE_STATE_COOKIE] = "not-a-valid-signature"
        response = self.client.get("/api/auth/google/callback", {"code": "abc"})
        self.assertEqual(response.status_code, 400)
        body = response.content.decode()
        self.assertNotIn("postMessage", body)
        self.assertIn("close this window", body.lower())


@override_settings(**CONFIG)
class GoogleCallbackFlowTests(TestCase):
    def _begin_flow(self, origin: str = ALLOWED_ORIGIN) -> None:
        response = self.client.get("/api/auth/google/authorize", {"origin": origin})
        self.assertEqual(response.status_code, 302)

    @patch("accounts.views._verify_id_token")
    @patch("accounts.views._exchange_code")
    def test_new_email_creates_user_and_posts_tokens(self, exchange, verify):
        exchange.return_value = {"id_token": "fake-jwt"}
        verify.return_value = {
            "aud": "test-client-id",
            "iss": "accounts.google.com",
            "email_verified": True,
            "email": "new.user@example.com",
            "name": "New User",
        }
        self._begin_flow()
        response = self.client.get(
            "/api/auth/google/callback", {"code": "auth-code-123"}
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response["Content-Type"].startswith("text/html"))
        body = response.content.decode()

        # The bridge page posts the result to the validated origin.
        self.assertIn("cutman:google-auth", body)
        target = _script_json(body, "TARGET_ORIGIN")
        self.assertEqual(target, ALLOWED_ORIGIN)

        message = _script_json(body, "MESSAGE")
        self.assertEqual(message["type"], "cutman:google-auth")
        self.assertEqual(message["email"], "new.user@example.com")
        self.assertEqual(message["displayName"], "New User")

        user = User.objects.get(email__iexact="new.user@example.com")
        self.assertEqual(message["uid"], user.uid)
        self.assertIsNotNone(user.last_auth_at)
        self.assertFalse(user.has_usable_password())
        self.assertFalse(user.profile_created)

        # The posted access token is a real JWT bound to this user.
        self.assertEqual(AccessToken(message["access"])["user_id"], user.uid)
        self.assertTrue(message["refresh"])

        exchange.assert_called_once()
        self.assertTrue(
            exchange.call_args[0][1].endswith("/api/auth/google/callback")
        )

    @patch("accounts.views._verify_id_token")
    @patch("accounts.views._exchange_code")
    def test_existing_email_reuses_account(self, exchange, verify):
        existing = User.objects.create_user(
            email="existing@example.com", password="secret123"
        )
        exchange.return_value = {"id_token": "fake-jwt"}
        verify.return_value = {
            "aud": "test-client-id",
            "iss": "https://accounts.google.com",
            "email_verified": True,
            "email": "existing@example.com",
            "name": "Existing User",
        }
        self._begin_flow()
        response = self.client.get("/api/auth/google/callback", {"code": "abc"})

        self.assertEqual(response.status_code, 200)
        message = _script_json(response.content.decode(), "MESSAGE")
        self.assertEqual(message["type"], "cutman:google-auth")
        self.assertEqual(message["uid"], existing.uid)

        # No second account is created and the password credential is intact.
        self.assertEqual(User.objects.count(), 1)
        self.assertEqual(
            User.objects.filter(email__iexact="existing@example.com").count(), 1
        )
        existing.refresh_from_db()
        self.assertIsNotNone(existing.last_auth_at)
        self.assertTrue(existing.has_usable_password())
        self.assertEqual(AccessToken(message["access"])["user_id"], existing.uid)

    @patch("accounts.views._verify_id_token")
    @patch("accounts.views._exchange_code")
    def test_verification_failure_posts_error_payload(self, exchange, verify):
        exchange.return_value = {"id_token": "fake-jwt"}
        verify.side_effect = views._GoogleAuthError(
            "auth/invalid-credential",
            "Google sign-in could not be verified. Please try again.",
        )
        self._begin_flow()
        response = self.client.get("/api/auth/google/callback", {"code": "abc"})

        self.assertEqual(response.status_code, 200)
        body = response.content.decode()
        self.assertIn("cutman:google-auth", body)
        message = _script_json(body, "MESSAGE")
        self.assertEqual(message["type"], "cutman:google-auth")
        self.assertEqual(message["error"]["code"], "auth/invalid-credential")
        self.assertNotIn("access", message)
        self.assertEqual(User.objects.count(), 0)

    @patch("accounts.views._read_google_json")
    @patch("accounts.views._exchange_code")
    def test_unverified_google_email_is_rejected(self, exchange, read_json):
        # The real ``_verify_id_token`` runs here — only the network call is
        # mocked — so the ``email_verified`` check itself is exercised.
        exchange.return_value = {"id_token": "fake-jwt"}
        read_json.return_value = {
            "aud": "test-client-id",
            "iss": "accounts.google.com",
            "email_verified": False,
            "email": "unverified@example.com",
        }
        self._begin_flow()
        response = self.client.get("/api/auth/google/callback", {"code": "abc"})

        self.assertEqual(response.status_code, 200)
        message = _script_json(response.content.decode(), "MESSAGE")
        self.assertEqual(message["error"]["code"], "auth/invalid-credential")
        self.assertEqual(User.objects.count(), 0)

    @patch("accounts.views._verify_id_token")
    @patch("accounts.views._exchange_code")
    def test_disabled_account_posts_user_disabled(self, exchange, verify):
        User.objects.create_user(
            email="disabled@example.com", password="secret123", is_active=False
        )
        exchange.return_value = {"id_token": "fake-jwt"}
        verify.return_value = {
            "aud": "test-client-id",
            "iss": "accounts.google.com",
            "email_verified": True,
            "email": "disabled@example.com",
        }
        self._begin_flow()
        response = self.client.get("/api/auth/google/callback", {"code": "abc"})

        self.assertEqual(response.status_code, 200)
        message = _script_json(response.content.decode(), "MESSAGE")
        self.assertEqual(message["error"]["code"], "auth/user-disabled")
        self.assertNotIn("access", message)

    @patch("accounts.views._verify_id_token")
    @patch("accounts.views._exchange_code")
    def test_denied_consent_posts_error_payload(self, exchange, verify):
        self._begin_flow()
        response = self.client.get(
            "/api/auth/google/callback", {"error": "access_denied"}
        )

        self.assertEqual(response.status_code, 200)
        message = _script_json(response.content.decode(), "MESSAGE")
        self.assertEqual(message["error"]["code"], "auth/invalid-credential")
        exchange.assert_not_called()


class GoogleStatusTests(TestCase):
    def test_status_not_configured(self):
        with override_settings(GOOGLE_OAUTH_CLIENT_ID="", GOOGLE_OAUTH_CLIENT_SECRET=""):
            response = self.client.get("/api/auth/google/status")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(response.content), {"configured": False})

    @override_settings(**CONFIG)
    def test_status_configured(self):
        response = self.client.get("/api/auth/google/status")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(json.loads(response.content), {"configured": True})


@override_settings(**CONFIG)
class GoogleIdTokenVerificationTests(SimpleTestCase):
    """Unit checks of ``_verify_id_token`` (network mocked at the JSON layer)."""

    @staticmethod
    def _claims(**overrides):
        claims = {
            "aud": "test-client-id",
            "iss": "accounts.google.com",
            "email_verified": True,
            "email": "a@b.co",
        }
        claims.update(overrides)
        return claims

    @patch("accounts.views._read_google_json")
    def test_valid_claims_are_accepted(self, read_json):
        claims = self._claims()
        read_json.return_value = claims
        self.assertEqual(views._verify_id_token("fake-jwt"), claims)

    @patch("accounts.views._read_google_json")
    def test_wrong_audience_is_rejected(self, read_json):
        read_json.return_value = self._claims(aud="someone-else")
        with self.assertRaises(views._GoogleAuthError) as ctx:
            views._verify_id_token("fake-jwt")
        self.assertEqual(ctx.exception.code, "auth/invalid-credential")

    @patch("accounts.views._read_google_json")
    def test_unverified_email_is_rejected(self, read_json):
        read_json.return_value = self._claims(email_verified=False)
        with self.assertRaises(views._GoogleAuthError) as ctx:
            views._verify_id_token("fake-jwt")
        self.assertEqual(ctx.exception.code, "auth/invalid-credential")

    @patch("accounts.views._read_google_json")
    def test_missing_email_is_rejected(self, read_json):
        read_json.return_value = self._claims(email="")
        with self.assertRaises(views._GoogleAuthError) as ctx:
            views._verify_id_token("fake-jwt")
        self.assertEqual(ctx.exception.code, "auth/invalid-credential")

    @patch("accounts.views._read_google_json")
    def test_wrong_issuer_is_rejected(self, read_json):
        read_json.return_value = self._claims(iss="https://accounts.google.com.evil.example")
        with self.assertRaises(views._GoogleAuthError) as ctx:
            views._verify_id_token("fake-jwt")
        self.assertEqual(ctx.exception.code, "auth/invalid-credential")


@override_settings(**CONFIG)
class GoogleTransportTests(SimpleTestCase):
    """``_read_google_json`` / ``_exchange_code`` — the raw Google round-trip."""

    @patch("urllib.request.urlopen")
    def test_valid_json_object_is_returned(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"id_token": "signed-jwt"}'
        urlopen.return_value = response

        self.assertEqual(
            views._read_google_json("https://example.test/x"), {"id_token": "signed-jwt"}
        )

    @patch("urllib.request.urlopen")
    def test_network_failure_maps_to_invalid_credential(self, urlopen):
        urlopen.side_effect = urllib.error.URLError("unreachable")
        with self.assertRaises(views._GoogleAuthError) as ctx:
            views._read_google_json("https://example.test/x")
        self.assertEqual(ctx.exception.code, "auth/invalid-credential")
        urlopen.assert_called_once()

    @patch("urllib.request.urlopen")
    def test_non_json_body_is_rejected(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b"<html>rate limited</html>"
        urlopen.return_value = response
        with self.assertRaises(views._GoogleAuthError) as ctx:
            views._read_google_json("https://example.test/x")
        self.assertEqual(ctx.exception.code, "auth/invalid-credential")

    @patch("urllib.request.urlopen")
    def test_json_that_is_not_an_object_is_rejected(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'["unexpected", "list"]'
        urlopen.return_value = response
        with self.assertRaises(views._GoogleAuthError) as ctx:
            views._read_google_json("https://example.test/x")
        self.assertEqual(ctx.exception.code, "auth/invalid-credential")

    @patch("accounts.views._read_google_json")
    def test_exchange_posts_the_legacy_token_request(self, read_json):
        read_json.return_value = {"id_token": "signed-jwt", "expires_in": 3600}
        payload = views._exchange_code("the-code", "http://localhost:5173/cb")
        self.assertEqual(payload["id_token"], "signed-jwt")

        request = read_json.call_args[0][0]
        self.assertEqual(request.full_url, views.GOOGLE_TOKEN_ENDPOINT)
        self.assertEqual(request.get_method(), "POST")
        form = parse_qs(request.data.decode("utf-8"))
        self.assertEqual(form["grant_type"], ["authorization_code"])
        self.assertEqual(form["code"], ["the-code"])
        self.assertEqual(form["redirect_uri"], ["http://localhost:5173/cb"])
        self.assertEqual(form["client_id"], ["test-client-id"])

    @patch("accounts.views._read_google_json")
    def test_exchange_without_an_id_token_is_rejected(self, read_json):
        read_json.return_value = {"access_token": "only-this"}
        with self.assertRaises(views._GoogleAuthError) as ctx:
            views._exchange_code("the-code", "http://localhost:5173/cb")
        self.assertEqual(ctx.exception.code, "auth/invalid-credential")


class NormalizeOriginTests(SimpleTestCase):
    """Origin reduction used by the authorize popup and the state cookie."""

    def test_plain_origins_survive_normalization(self):
        self.assertEqual(views._normalize_origin("http://localhost:5173"), "http://localhost:5173")
        self.assertEqual(views._normalize_origin("  https://Example.COM  "), "https://example.com")
        # Default ports are collapsed, a trailing slash is tolerated.
        self.assertEqual(views._normalize_origin("https://example.com:443"), "https://example.com")
        self.assertEqual(views._normalize_origin("https://example.com/"), "https://example.com")
        self.assertEqual(views._normalize_origin("http://example.com:8080"), "http://example.com:8080")

    def test_malformed_port_is_rejected(self):
        self.assertIsNone(views._normalize_origin("http://localhost:not-a-port"))

    def test_credentials_query_and_fragment_are_rejected(self):
        for value in (
            "https://user:pass@example.com",
            "https://example.com?debug=1",
            "https://example.com#frag",
        ):
            with self.subTest(value=value):
                self.assertIsNone(views._normalize_origin(value))

    def test_paths_are_rejected(self):
        self.assertIsNone(views._normalize_origin("https://example.com/app"))

    def test_non_http_schemes_and_empty_values_are_rejected(self):
        self.assertIsNone(views._normalize_origin("ftp://example.com"))
        self.assertIsNone(views._normalize_origin(""))
        self.assertIsNone(views._normalize_origin(None))


@override_settings(**CONFIG)
class ValidatedStateOriginTests(SimpleTestCase):
    """The signed state cookie must name an origin we would have issued to."""

    @staticmethod
    def request_with_cookie(value: str):
        request = RequestFactory().get("/api/auth/google/callback")
        request.COOKIES[views.GOOGLE_STATE_COOKIE] = value
        return request

    def test_valid_origin_round_trips(self):
        cookie = signing.dumps({"origin": ALLOWED_ORIGIN}, salt=views.GOOGLE_STATE_SALT)
        self.assertEqual(
            views._validated_state_origin(self.request_with_cookie(cookie)), ALLOWED_ORIGIN
        )

    def test_non_dict_payload_is_rejected(self):
        cookie = signing.dumps([ALLOWED_ORIGIN], salt=views.GOOGLE_STATE_SALT)
        self.assertIsNone(views._validated_state_origin(self.request_with_cookie(cookie)))

    def test_origin_outside_the_allowlist_is_rejected(self):
        cookie = signing.dumps({"origin": "https://evil.example"}, salt=views.GOOGLE_STATE_SALT)
        self.assertIsNone(views._validated_state_origin(self.request_with_cookie(cookie)))

    def test_missing_cookie_is_rejected(self):
        self.assertIsNone(
            views._validated_state_origin(RequestFactory().get("/api/auth/google/callback"))
        )
