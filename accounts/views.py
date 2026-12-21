"""
Authentication endpoints.

These reproduce the legacy firebase/auth workflows used by the frontend:

* login (e-mail or ``<slug>@local.app`` staff identifiers)
* registration (creates the auth account only; the ``users`` profile document
  is written afterwards by the frontend, exactly like the legacy flow)
* session restoration (``/api/auth/me`` for the onAuthStateChanged shim)
* logout (JWT blacklist)
* password change with the legacy ``auth/requires-recent-login`` behavior
* re-authentication (issues a fresh session, like Firebase reauth)
* password-reset e-mails (never sent to ``@local.app`` addresses) and the
  ``/api/auth/reset-password`` endpoint that redeems the signed link
"""
from __future__ import annotations

import json
import logging
import secrets
import urllib.error
import urllib.parse
import urllib.request

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import signing
from django.core.mail import send_mail
from django.http import HttpResponse, HttpResponseRedirect
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

from .serializers import (
    AuthCodeError,
    ChangePasswordSerializer,
    CutmanTokenObtainPairSerializer,
    ReauthSerializer,
    RegisterSerializer,
    ResetPasswordSerializer,
    SendResetEmailSerializer,
    user_profile_payload,
)
from .throttle import client_ip, is_locked_out, record_reset_request

User = get_user_model()

logger = logging.getLogger(__name__)

# Mirrors Firebase's "recent login" window for sensitive operations.
RECENT_LOGIN_SECONDS = 300

# Salt of the signed password-reset payload ({uid, n}); separate from Django's
# default signing salt so a token minted elsewhere can never redeem here.
RESET_TOKEN_SALT = "accounts.password-reset"


def _issue_reset_token(user) -> str:
    """
    Rotate *user*'s reset nonce and return the signed, expiring link token.

    Every new request invalidates the previous link (the nonce no longer
    matches), and consuming the link clears the nonce, so a token works once.
    """
    nonce = secrets.token_urlsafe(24)
    user.password_reset_nonce = nonce
    user.save(update_fields=["password_reset_nonce"])
    return signing.dumps({"uid": user.uid, "n": nonce}, salt=RESET_TOKEN_SALT)


def _issue_tokens(user) -> tuple[str, str]:
    refresh = RefreshToken.for_user(user)
    return str(refresh.access_token), str(refresh)


def _auth_payload(user, access: str, refresh: str) -> dict:
    return {
        "access": access,
        "refresh": refresh,
        "uid": user.uid,
        "email": user.email,
        "user": user_profile_payload(user),
    }


class LoginView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        serializer = CutmanTokenObtainPairSerializer(
            data=request.data, context={"request": request}
        )
        serializer.is_valid(raise_exception=True)
        return Response(serializer.validated_data)


class RegisterView(APIView):
    """
    Creates the auth account only (legacy: createUserWithEmailAndPassword).
    The ``users`` profile document is created by the frontend afterwards via
    the document API (roles == ['PENDING'] anti-self-promotion rule applies).
    """

    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        access, refresh = _issue_tokens(user)
        user.last_auth_at = timezone.now()
        user.save(update_fields=["last_auth_at"])
        return Response(_auth_payload(user, access, refresh))


class MeView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user = request.user
        return Response(
            {
                "uid": user.uid,
                "email": user.email,
                "displayName": user.display_name or None,
                "user": user_profile_payload(user),
            }
        )


class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        refresh = request.data.get("refresh")
        if refresh:
            try:
                RefreshToken(refresh).blacklist()
            except TokenError:
                # Already blacklisted / invalid — logout still succeeds.
                pass
        return Response({"success": True})


class RefreshView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        from rest_framework_simplejwt.exceptions import TokenError
        from rest_framework_simplejwt.serializers import TokenRefreshSerializer

        serializer = TokenRefreshSerializer(data=request.data)
        try:
            serializer.is_valid(raise_exception=True)
        except (TokenError, User.DoesNotExist) as exc:
            # simplejwt's own TokenRefreshView performs exactly this catch;
            # without it an expired/rotated/blacklisted refresh token — or one
            # whose account was deleted meanwhile — escaped as an unhandled
            # HTTP 500 on the frontend's transparent token-renewal path.
            raise AuthCodeError(
                "auth/invalid-refresh-token",
                "The session has expired. Please sign in again.",
                401,
            ) from exc
        return Response(serializer.validated_data)


def _is_recent_auth(user) -> bool:
    if not user.last_auth_at:
        return False
    delta = timezone.now() - user.last_auth_at
    return delta.total_seconds() <= RECENT_LOGIN_SECONDS


class ChangePasswordView(APIView):
    """
    Legacy updatePassword() semantics:

    * requires a *fresh* session (recent login / re-auth) unless the current
      password is supplied  -> otherwise ``auth/requires-recent-login``
    * verifies the current password when supplied -> ``auth/wrong-password``
    * enforces the 6-character minimum -> ``auth/weak-password``
    """

    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = ChangePasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        new_password = serializer.validated_data["newPassword"]
        current_password = serializer.validated_data.get("currentPassword") or ""

        if len(new_password) < 6:
            raise AuthCodeError("auth/weak-password", "New password is too weak. Please enter at least 6 characters.", 400)

        user = request.user
        if current_password:
            from django.contrib.auth import authenticate

            check = authenticate(request, username=user.email, password=current_password)
            if check is None:
                raise AuthCodeError("auth/wrong-password", "The current password you entered is incorrect.", 401)
            user.last_auth_at = timezone.now()
            user.save(update_fields=["last_auth_at"])
        elif not _is_recent_auth(user):
            raise AuthCodeError(
                "auth/requires-recent-login",
                "This operation is sensitive and requires recent authentication. Please log in again before trying again.",
                401,
            )

        user.set_password(new_password)
        # Password change also fulfills any pending forced change
        # (legacy: updatePassword() followed by the forced-change flow).
        if user.must_change_password:
            data = dict(user.data or {})
            data["mustChangePassword"] = False
            user.data = data
            user.save(update_fields=["password", "data", "updated_at"])
        else:
            user.save(update_fields=["password", "updated_at"])
        return Response({"success": True, "user": user_profile_payload(user)})


class ReauthView(APIView):
    """
    Legacy reauthenticateWithCredential(): verifies the supplied password and
    refreshes the session so subsequent sensitive operations are allowed.
    """

    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = ReauthSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        from django.contrib.auth import authenticate

        user = authenticate(
            request, username=request.user.email, password=serializer.validated_data["password"]
        )
        if user is None or user.uid != request.user.uid:
            raise AuthCodeError("auth/wrong-password", "The password you entered is incorrect.", 401)
        user.last_auth_at = timezone.now()
        user.save(update_fields=["last_auth_at"])
        access, refresh = _issue_tokens(user)
        return Response(_auth_payload(user, access, refresh))


class SendResetEmailView(APIView):
    """
    Legacy ``sendPasswordResetEmail()``: mints a signed, single-use link and
    e-mails it to the account. The link opens the frontend with
    ``?token=...``, where the login screen offers the "set a new password"
    form that posts it back to ``/api/auth/reset-password``.
    """

    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        serializer = SendResetEmailSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"].strip()

        # Counted before any lookup so probing unknown addresses spends the
        # same budget as sending real mail (no free enumeration, no mail bombing).
        if not record_reset_request(email, client_ip(request)):
            raise AuthCodeError(
                "auth/too-many-requests",
                "Too many password reset requests. Please wait a few minutes before trying again.",
                429,
            )

        # Legacy behavior: reset e-mails are never sent to staff identifiers.
        if email.lower().endswith("@local.app"):
            raise AuthCodeError("auth/invalid-email", "Password reset is not available for staff usernames.", 400)

        try:
            user = User.objects.get(email__iexact=email)
        except User.DoesNotExist:
            raise AuthCodeError("auth/user-not-found", "There is no user record corresponding to this email address.", 404)

        if not user.is_active:
            raise AuthCodeError("auth/user-disabled", "This account has been disabled.", 401)

        token = _issue_reset_token(user)
        reset_url = f"{settings.PASSWORD_RESET_URL}?token={urllib.parse.quote(token)}"
        try:
            send_mail(
                "CUTMAN password reset",
                (
                    f"Hello {user.display_name or user.email},\n\n"
                    "A password reset was requested for your CUTMAN account.\n"
                    "Open the link below to choose a new password (it expires in "
                    f"{settings.PASSWORD_RESET_TIMEOUT // 60} minutes and can be used once):\n\n"
                    f"{reset_url}\n\n"
                    "If you did not request this, you can safely ignore this message."
                ),
                None,
                [user.email],
                fail_silently=False,
            )
        except Exception:  # noqa: BLE001 - transport/backend failures only
            logger.exception("Password reset e-mail could not be sent to %s", user.email)
            raise AuthCodeError(
                "auth/email-send-failed",
                "The password reset email could not be sent. Please try again later or contact an administrator.",
                500,
            )
        return Response({"success": True})


class ResetPasswordView(APIView):
    """
    Redeems the link from ``/api/auth/send-reset-email``.

    The token is a signed ``{uid, n}`` payload (Django ``signing``), so it
    carries its own expiry (``PASSWORD_RESET_TIMEOUT``) and can never be
    forged; ``n`` must match the nonce currently stored on the account, which
    makes every link single-use and lets a re-request or a password change
    revoke the previous one.
    """

    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        serializer = ResetPasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        token = serializer.validated_data["token"].strip()
        new_password = serializer.validated_data["newPassword"]

        if len(new_password) < 6:
            raise AuthCodeError("auth/weak-password", "Password should be at least 6 characters.", 400)

        try:
            payload = signing.loads(token, salt=RESET_TOKEN_SALT, max_age=settings.PASSWORD_RESET_TIMEOUT)
        except signing.BadSignature:
            # SignatureExpired derives from BadSignature: expired, tampered with
            # or already superseded — all equally unusable for the caller.
            raise AuthCodeError(
                "auth/invalid-action-code",
                "This password reset link is invalid or has expired. Please request a new one.",
                400,
            )

        uid = payload.get("uid") if isinstance(payload, dict) else None
        nonce = payload.get("n") if isinstance(payload, dict) else None
        try:
            user = User.objects.get(uid=uid)
        except (User.DoesNotExist, ValueError, TypeError):
            raise AuthCodeError(
                "auth/invalid-action-code",
                "This password reset link is invalid or has expired. Please request a new one.",
                400,
            )

        current = user.password_reset_nonce or ""
        if not nonce or not current or not secrets.compare_digest(str(nonce), current):
            raise AuthCodeError(
                "auth/invalid-action-code",
                "This password reset link is invalid or has expired. Please request a new one.",
                400,
            )
        if not user.is_active:
            raise AuthCodeError("auth/user-disabled", "This account has been disabled.", 401)

        user.set_password(new_password)
        user.password_reset_nonce = None
        # A reset also satisfies a pending forced change (same as updatePassword).
        if user.must_change_password:
            data = dict(user.data or {})
            data["mustChangePassword"] = False
            user.data = data
        user.save(update_fields=["password", "password_reset_nonce", "data", "updated_at"])
        logger.info("Password reset completed for %s", user.email)
        return Response({"success": True, "uid": user.uid})


# ------------------------------------------------------------------------------
# Google OAuth2 popup sign-in (backend mode)
# ------------------------------------------------------------------------------
# The login screen opens a popup on GET /api/auth/google/authorize, which 302
# redirects to Google; Google redirects back to /api/auth/google/callback with
# an authorization code. The callback exchanges the code, verifies the ID
# token, upserts the user, issues the JWT pair and answers the popup with a
# postMessage targeted at the origin captured in the signed state cookie (the
# frontend side lives in src/lib/backend/auth.ts, signInWithPopup).

GOOGLE_STATE_COOKIE = "cutman_google_state"
GOOGLE_STATE_SALT = "cutman-google-oauth"
GOOGLE_STATE_MAX_AGE = 600  # seconds
GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_TOKENINFO_ENDPOINT = "https://oauth2.googleapis.com/tokeninfo"
GOOGLE_HTTP_TIMEOUT = 10  # seconds


class _GoogleAuthError(Exception):
    """Private failure inside the Google OAuth flow (legacy error code + text)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _normalize_origin(value: str) -> str | None:
    """
    Reduce *value* to a plain ``scheme://host[:port]`` origin, or None when it
    is not an http(s) origin without path/userinfo/query/fragment.
    """
    try:
        parts = urllib.parse.urlsplit((value or "").strip())
        port = parts.port  # ValueError on a malformed port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password or parts.query or parts.fragment:
        return None
    if parts.path not in ("", "/"):
        return None
    default_port = 443 if parts.scheme == "https" else 80
    host = parts.hostname.lower()
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    return f"{parts.scheme}://{netloc}"


def _allowed_origins() -> set[str]:
    return {
        origin
        for origin in (_normalize_origin(o) for o in settings.FRONTEND_ORIGINS)
        if origin
    }


def _json_script(value) -> str:
    # ``</script>`` must never terminate the inline script tag.
    return json.dumps(value).replace("</", "<\\/")


def _bridge_page(origin: str, payload: dict, http_status: int = 200) -> HttpResponse:
    """
    The single HTML page the popup lands on: posts the result to the opener
    (targeting the validated origin from the state cookie) and closes itself.
    """
    message = {"type": "cutman:google-auth", **payload}
    script = (
        "(function () {"
        "var TARGET_ORIGIN = " + _json_script(origin) + ";"
        "var MESSAGE = " + _json_script(message) + ";"
        "try {"
        "if (window.opener && !window.opener.closed) window.opener.postMessage(MESSAGE, TARGET_ORIGIN);"
        "} catch (e) {}"
        "window.close();"
        "})();"
    )
    html = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        "<title>Google sign-in</title></head>"
        '<body style="font-family:system-ui,sans-serif;text-align:center;padding:3rem;">'
        "<p>Google sign-in finished. You can close this window.</p>"
        "<noscript><p>JavaScript is required to finish Google sign-in. "
        "You can close this window.</p></noscript>"
        "<script>" + script + "</script>"
        "</body></html>"
    )
    return HttpResponse(html, content_type="text/html; charset=utf-8", status=http_status)


def _read_google_json(target) -> dict:
    """Fetch *target* (stdlib urllib, 10 s timeout) and decode a JSON object."""
    try:
        with urllib.request.urlopen(target, timeout=GOOGLE_HTTP_TIMEOUT) as response:
            raw = response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        # Never log tokens/codes — only the failure class.
        logger.warning("Google OAuth network call failed (%s)", type(exc).__name__)
        raise _GoogleAuthError(
            "auth/invalid-credential",
            "Could not reach Google to complete sign-in. Please try again.",
        ) from exc
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        logger.warning("Google OAuth returned a non-JSON response")
        raise _GoogleAuthError(
            "auth/invalid-credential",
            "Google returned an unexpected response. Please try again.",
        ) from exc
    if not isinstance(payload, dict):
        raise _GoogleAuthError(
            "auth/invalid-credential",
            "Google returned an unexpected response. Please try again.",
        )
    return payload


def _exchange_code(code: str, redirect_uri: str) -> dict:
    """Authorization code -> token payload (``{id_token, ...}``)."""
    body = urllib.parse.urlencode(
        {
            "client_id": settings.GOOGLE_OAUTH_CLIENT_ID,
            "client_secret": settings.GOOGLE_OAUTH_CLIENT_SECRET,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
            "code": code,
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        GOOGLE_TOKEN_ENDPOINT,
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    payload = _read_google_json(request)
    if not isinstance(payload.get("id_token"), str) or not payload["id_token"]:
        logger.warning("Google OAuth token exchange returned no id_token")
        raise _GoogleAuthError(
            "auth/invalid-credential",
            "Google did not return a credential for this sign-in. Please try again.",
        )
    return payload


def _verify_id_token(id_token: str) -> dict:
    """Validate the ID token against Google's tokeninfo endpoint."""
    url = GOOGLE_TOKENINFO_ENDPOINT + "?" + urllib.parse.urlencode({"id_token": id_token})
    claims = _read_google_json(url)
    if claims.get("aud") != settings.GOOGLE_OAUTH_CLIENT_ID:
        raise _GoogleAuthError(
            "auth/invalid-credential",
            "This Google credential was not issued for CUTMAN.",
        )
    if claims.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
        raise _GoogleAuthError(
            "auth/invalid-credential",
            "Google sign-in could not be verified. Please try again.",
        )
    if claims.get("email_verified") not in (True, "true"):
        raise _GoogleAuthError(
            "auth/invalid-credential",
            "The e-mail address on your Google account is not verified.",
        )
    if not str(claims.get("email") or "").strip():
        raise _GoogleAuthError(
            "auth/invalid-credential",
            "Your Google account has no e-mail address.",
        )
    return claims


def _upsert_google_user(claims: dict):
    """Reuse the account matching the verified e-mail or create a new one."""
    email = str(claims.get("email") or "").strip()
    user = User.objects.filter(email__iexact=email).first()
    if user is None:
        # Mirrors RegisterSerializer.create: the profile document does not
        # exist yet (the frontend writes it after sign-in) and the password is
        # unusable — Google is the only credential.
        user = User.objects.create_user(email=email, password=None, profile_created=False)
    elif not user.is_active:
        raise _GoogleAuthError("auth/user-disabled", "This account has been disabled.")
    return user


def _validated_state_origin(request) -> str | None:
    """Verify the signed state cookie and return its validated origin."""
    raw = request.COOKIES.get(GOOGLE_STATE_COOKIE)
    if not raw:
        return None
    try:
        payload = signing.loads(raw, salt=GOOGLE_STATE_SALT, max_age=GOOGLE_STATE_MAX_AGE)
    except (signing.BadSignature, ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    origin = _normalize_origin(str(payload.get("origin") or ""))
    if origin is None or origin not in _allowed_origins():
        return None
    return origin


class GoogleStatusView(APIView):
    """Lets the login screen show the Google button only when configured."""

    permission_classes = [AllowAny]
    authentication_classes = []

    def get(self, request):
        configured = bool(
            settings.GOOGLE_OAUTH_CLIENT_ID and settings.GOOGLE_OAUTH_CLIENT_SECRET
        )
        return Response({"configured": configured})


class GoogleAuthorizeView(APIView):
    """
    Starts the Google OAuth2 popup flow: validates the calling frontend
    origin, stores it in a signed HttpOnly state cookie and 302-redirects to
    Google's consent screen.
    """

    permission_classes = [AllowAny]
    authentication_classes = []

    def get(self, request):
        if not settings.GOOGLE_OAUTH_CLIENT_ID or not settings.GOOGLE_OAUTH_CLIENT_SECRET:
            return Response(
                {
                    "code": "auth/operation-not-allowed",
                    "message": "Google sign-in is not configured on this server.",
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        origin = _normalize_origin(request.query_params.get("origin", ""))
        if origin is None or origin not in _allowed_origins():
            return Response(
                {
                    "code": "auth/operation-not-allowed",
                    "message": "This frontend origin is not allowed to use Google sign-in.",
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        state = signing.dumps({"origin": origin}, salt=GOOGLE_STATE_SALT)
        redirect_uri = settings.GOOGLE_OAUTH_REDIRECT_URI or request.build_absolute_uri(
            reverse("auth-google-callback")
        )
        query = urllib.parse.urlencode(
            {
                "client_id": settings.GOOGLE_OAUTH_CLIENT_ID,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": "openid email profile",
                "state": state,
                "prompt": "select_account",
            }
        )
        response = HttpResponseRedirect(f"{GOOGLE_AUTH_ENDPOINT}?{query}")
        response.set_cookie(
            GOOGLE_STATE_COOKIE,
            state,
            max_age=GOOGLE_STATE_MAX_AGE,
            secure=request.is_secure(),
            httponly=True,
            samesite="Lax",
            path="/api/auth/google/",
        )
        return response


class GoogleCallbackView(APIView):
    """
    OAuth2 redirect target: verifies the state cookie, exchanges the code,
    upserts the user, issues the JWT pair and answers the popup through the
    postMessage bridge page.
    """

    permission_classes = [AllowAny]
    authentication_classes = []

    def get(self, request):
        origin = _validated_state_origin(request)
        if origin is None:
            # Without a valid state cookie the origin is untrusted, so no
            # postMessage is attempted — the user closes the window and retries.
            return HttpResponse(
                '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
                "<title>Google sign-in</title></head>"
                '<body style="font-family:system-ui,sans-serif;text-align:center;padding:3rem;">'
                "<p>Google sign-in could not be verified. "
                "Please close this window and try again.</p>"
                "</body></html>",
                content_type="text/html; charset=utf-8",
                status=status.HTTP_400_BAD_REQUEST,
            )

        denied = request.query_params.get("error")
        code = request.query_params.get("code", "")
        if denied or not code:
            logger.warning(
                "Google OAuth callback rejected (%s)", denied or "missing authorization code"
            )
            return _bridge_page(
                origin,
                {
                    "error": {
                        "code": "auth/invalid-credential",
                        "message": "Google sign-in was not completed. Please try again.",
                    }
                },
            )

        redirect_uri = settings.GOOGLE_OAUTH_REDIRECT_URI or request.build_absolute_uri(
            reverse("auth-google-callback")
        )
        try:
            token_payload = _exchange_code(code, redirect_uri)
            claims = _verify_id_token(str(token_payload.get("id_token") or ""))
            user = _upsert_google_user(claims)
        except _GoogleAuthError as exc:
            logger.warning("Google OAuth callback failed (%s)", exc.code)
            return _bridge_page(
                origin,
                {"error": {"code": exc.code, "message": exc.message}},
            )

        user.last_auth_at = timezone.now()
        user.save(update_fields=["last_auth_at"])
        access, refresh = _issue_tokens(user)
        payload = _auth_payload(user, access, refresh)
        return _bridge_page(
            origin,
            {
                "access": payload["access"],
                "refresh": payload["refresh"],
                "uid": payload["uid"],
                "email": payload["email"],
                "displayName": user.display_name or str(claims.get("name") or "") or None,
            },
        )
