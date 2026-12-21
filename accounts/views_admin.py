"""
Admin user-management endpoints.

These replace the legacy *secondary Firebase Auth instance* operations used by
the AdminModule (create account, verify a user's password, set a password,
delete an account, send a reset e-mail). All of them require an authenticated
ADMIN caller (server-side enforcement that previously came from the
AdminModule UI gate + Firestore rules).

The legacy ``POST /api/admin/reset-password`` contract (405/401/403/501) is
preserved in ``AdminResetPasswordView`` below.
"""
from __future__ import annotations

import logging
import urllib.parse

from django.conf import settings
from django.contrib.auth import authenticate, get_user_model
from django.utils import timezone
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.authentication import JWTAuthentication

from .rules import is_admin
from .serializers import AuthCodeError, user_profile_payload

User = get_user_model()
logger = logging.getLogger(__name__)


def verify_admin_authorization(user) -> bool:
    """
    Port of ``verifyAdminAuthorization()`` from api/lib/firebase-admin.ts:

      1. admin role (legacy custom claims -> Django roles column)
      2. uid listed in the ADMIN_UIDS environment variable
      3. owner e-mail (the ``OWNER_EMAIL`` environment variable)
      4. users/{uid} document roles contain ADMIN (covered by is_admin)
    """
    if user is None:
        return False
    if user.uid in getattr(settings, "ADMIN_UIDS", []):
        return True
    return is_admin(user)


class AdminAPIView(APIView):
    """Base view: authenticated + admin-only, with legacy error shapes."""

    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not verify_admin_authorization(request.user):
            raise AuthCodeError(
                "admin/forbidden",
                "Caller does not possess ADMIN role, custom claim, or authorized UID.",
                403,
            )


class AdminUserCreateView(AdminAPIView):
    """
    POST /api/admin/users/  {email, password}
    Legacy: createUserWithEmailAndPassword(secondaryAuth, ...).
    """

    def post(self, request):
        email = (request.data.get("email") or "").strip()
        password = request.data.get("password") or ""
        if not email or "@" not in email:
            raise AuthCodeError("auth/invalid-email", "Please enter a valid email address.", 400)
        if len(password) < 6:
            raise AuthCodeError("auth/weak-password", "Password should be at least 6 characters.", 400)
        email = email.lower()
        if User.objects.filter(email__iexact=email).exists():
            raise AuthCodeError(
                "auth/email-already-in-use",
                "The email address is already in use by another account.",
                409,
            )
        user = User.objects.create_user(email=email, password=password, profile_created=False)
        return Response(
            {
                "uid": user.uid,
                "email": user.email,
                "user": user_profile_payload(user),
            },
            status=status.HTTP_201_CREATED,
        )


class AdminVerifyCredentialsView(AdminAPIView):
    """
    POST /api/admin/users/verify-credentials  {email, password}
    Legacy: trial signInWithEmailAndPassword(secondaryAuth, ...) used to check
    a target user's current password and recover their uid.
    """

    def post(self, request):
        email = (request.data.get("email") or "").strip().lower()
        password = request.data.get("password") or ""
        try:
            user = User.objects.get(email__iexact=email)
        except User.DoesNotExist:
            raise AuthCodeError("auth/user-not-found", "User not found.", 404)
        check = authenticate(request, username=user.email, password=password)
        if check is None:
            raise AuthCodeError("auth/invalid-credential", "Incorrect email or password.", 401)
        return Response({"uid": user.uid, "email": user.email, "user": user_profile_payload(user)})


class AdminSetPasswordView(AdminAPIView):
    """
    POST /api/admin/users/{uid}/password  {password, mustChangePassword?}
    Legacy: updatePassword(cred.user, ...) on the secondary instance, plus the
    users/{uid} ``mustChangePassword`` bookkeeping the frontend performs.
    """

    def post(self, request, uid):
        password = request.data.get("password") or ""
        if len(password) < 6:
            raise AuthCodeError("auth/weak-password", "Password should be at least 6 characters.", 400)
        try:
            user = User.objects.get(uid=uid)
        except User.DoesNotExist:
            raise AuthCodeError("auth/user-not-found", "User not found.", 404)
        user.set_password(password)
        fields = ["password", "updated_at"]
        if "mustChangePassword" in request.data:
            data = dict(user.data or {})
            data["mustChangePassword"] = bool(request.data.get("mustChangePassword"))
            user.data = data
            fields.append("data")
        user.save(update_fields=fields)
        return Response({"success": True, "uid": user.uid, "user": user_profile_payload(user)})


class AdminDeleteUserView(AdminAPIView):
    """
    DELETE /api/admin/users/{uid}  {password?}
    Legacy: deleteUser(cred.user) after signing in as the target on the
    secondary instance. When a password is supplied it is verified first;
    otherwise the ADMIN privilege of the caller authorizes the deletion.
    """

    def delete(self, request, uid):
        try:
            user = User.objects.get(uid=uid)
        except User.DoesNotExist:
            raise AuthCodeError("auth/user-not-found", "User not found.", 404)

        password = request.data.get("password") if isinstance(request.data, dict) else None
        if password:
            check = authenticate(request, username=user.email, password=password)
            if check is None:
                raise AuthCodeError("auth/invalid-credential", "Incorrect email or password.", 401)

        # Legacy deleteUser() removes the auth account only; the profile
        # document is removed separately by the frontend via deleteDoc.
        user.delete()
        return Response({"success": True, "uid": uid})


class AdminSendResetEmailView(AdminAPIView):
    """POST /api/admin/users/{uid}/send-reset-email — legacy sendPasswordResetEmail."""

    def post(self, request, uid):
        try:
            user = User.objects.get(uid=uid)
        except User.DoesNotExist:
            raise AuthCodeError("auth/user-not-found", "User not found.", 404)
        if user.email.lower().endswith("@local.app"):
            raise AuthCodeError(
                "auth/invalid-email",
                "Password reset emails cannot be sent to staff usernames.",
                400,
            )
        if not user.is_active:
            raise AuthCodeError("auth/user-disabled", "This account has been disabled.", 401)

        from .views import _issue_reset_token

        token = _issue_reset_token(user)
        reset_url = f"{settings.PASSWORD_RESET_URL}?token={urllib.parse.quote(token)}"
        from django.core.mail import send_mail

        try:
            send_mail(
                "CUTMAN password reset",
                (
                    f"Hello {user.display_name or user.email},\n\n"
                    "A password reset was requested for your CUTMAN account.\n"
                    "Open the link below to choose a new password:\n\n"
                    f"{reset_url}\n\n"
                    "If you did not request this, you can safely ignore this message."
                ),
                None,
                [user.email],
                fail_silently=False,
            )
        except Exception:  # noqa: BLE001 - transport/backend failures only
            logger.exception("Admin-initiated reset e-mail could not be sent to %s", user.email)
            raise AuthCodeError(
                "auth/email-send-failed",
                "The password reset email could not be sent. Please try again later.",
                500,
            )
        return Response({"success": True})


class AdminResetPasswordView(APIView):
    """
    Legacy ``POST /api/admin/reset-password`` contract preserved verbatim:

      * non-POST         -> 405 {error: 'Method Not Allowed', ...}
      * no/invalid token -> 401 {error: 'Unauthorized', ...}
      * not admin        -> 403 {error: 'Forbidden', ...}
      * authorized       -> 501 (direct server-side resets were disabled on the
                            legacy Starter Tier; the frontend never calls this
                            endpoint — password changes go through the
                            AdminModule flows above)
    """

    authentication_classes = [JWTAuthentication]
    permission_classes = []

    @property
    def default_response_headers(self):
        """
        DRF stamps ``default_response_headers`` onto every response *after*
        the handler runs (``finalize_response``), which would overwrite the
        ``Allow: POST`` set by ``_method_not_allowed()`` with the full handler
        list — including GET/PUT, which this view itself answers with 405.
        Advertise the only method that can succeed; keep everything else
        (e.g. ``Vary: Accept``) from the base implementation.
        """
        headers = dict(super().default_response_headers)
        headers["Allow"] = "POST"
        return headers

    def get(self, request):
        return self._method_not_allowed()

    def put(self, request):
        return self._method_not_allowed()

    def _method_not_allowed(self):
        return Response(
            {
                "error": "Method Not Allowed",
                "message": "Only POST requests are supported.",
            },
            status=status.HTTP_405_METHOD_NOT_ALLOWED,
            headers={"Allow": "POST"},
        )

    def post(self, request):
        try:
            JWTAuthentication().authenticate(request)
        except AuthCodeError:
            raise
        except Exception:
            return Response(
                {
                    "error": "Unauthorized",
                    "message": "Invalid or missing Firebase ID token.",
                },
                status=status.HTTP_401_UNAUTHORIZED,
            )
        user = getattr(request, "user", None)
        if user is None or not user.is_authenticated:
            return Response(
                {
                    "error": "Unauthorized",
                    "message": "Invalid or missing Firebase ID token.",
                },
                status=status.HTTP_401_UNAUTHORIZED,
            )
        if not verify_admin_authorization(user):
            return Response(
                {
                    "error": "Forbidden",
                    "message": "Caller does not possess ADMIN role, custom claim, or authorized UID.",
                },
                status=status.HTTP_403_FORBIDDEN,
            )
        return Response(
            {
                "error": "Not Supported on Starter Tier",
                "message": (
                    "Direct server-side password resets are disabled on this Starter Tier project. "
                    "Use client-side password reset emails via Firebase Auth instead."
                ),
            },
            status=status.HTTP_501_NOT_IMPLEMENTED,
        )
