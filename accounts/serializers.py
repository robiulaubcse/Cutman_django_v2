"""
Serializers for CUTMAN authentication endpoints.

Response shapes are consumed by the frontend Firebase-auth shim
(src/lib/auth.ts), which reproduces the legacy firebase/auth API surface.
"""
from django.contrib.auth import authenticate, get_user_model
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import APIException
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer

from .rules import OWNER_EMAIL

User = get_user_model()


class AuthCodeError(APIException):
    """
    Error carrying a legacy Firebase Auth error code (e.g. ``auth/invalid-credential``)
    so the frontend shim can surface identical error handling.
    """

    default_code = "error"
    default_detail = "Request failed."

    def __init__(self, code: str, message: str, status: int = 401):
        super().__init__(detail=message, code=status)
        self.code = code
        self.message = message
        self.status_code = status


def user_profile_payload(user) -> dict | None:
    """Firestore users/{uid} document or None when the profile is absent."""
    if user is None:
        return None
    return user.to_fs_dict() if user.profile_created else None


class CutmanTokenObtainPairSerializer(TokenObtainPairSerializer):
    """JWT pair + legacy user profile document."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # The legacy frontend posts {email, password}.
        self.fields["email"] = serializers.CharField(required=True)
        self.fields.pop("username", None)

    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)
        token["email"] = user.email
        return token

    def validate(self, attrs):
        email = (attrs.get("email") or "").strip()
        password = attrs.get("password") or ""

        if not email:
            raise AuthCodeError("auth/invalid-email", "Please enter a valid username or email address.", 400)
        if "@" in email and not _looks_like_email(email):
            raise AuthCodeError("auth/invalid-email", "Please enter a valid username or email address.", 400)

        user = authenticate(self.context.get("request"), username=email, password=password)
        if user is None:
            # Firebase returns auth/invalid-credential for unknown e-mail OR wrong
            # password (legacy code checks this exact code for its fallbacks).
            from .throttle import record_failed_login

            if record_failed_login(email):
                raise AuthCodeError(
                    "auth/too-many-requests",
                    "This account has been temporarily locked due to too many failed login attempts. Please try again later.",
                    429,
                )
            raise AuthCodeError(
                "auth/invalid-credential",
                "Incorrect email or password.",
                401,
            )
        if not user.is_active:
            raise AuthCodeError("auth/user-disabled", "This account has been disabled.", 401)

        from .throttle import clear_failed_logins

        clear_failed_logins(email)
        # Fresh authentication timestamp (drives auth/requires-recent-login).
        user.last_auth_at = timezone.now()
        user.save(update_fields=["last_auth_at"])

        # Authentication already happened above (with the legacy Firebase error
        # codes), so build the token pair directly instead of calling
        # super().validate(), which expects a {username_field, password} attrs
        # dict and would re-authenticate.
        refresh = self.get_token(user)
        data = {"refresh": str(refresh), "access": str(refresh.access_token)}
        data["user"] = user_profile_payload(user)
        data["uid"] = user.uid
        data["email"] = user.email
        return data


def _looks_like_email(value: str) -> bool:
    return "@" in value and "." in value.split("@")[-1] and " " not in value


class RegisterSerializer(serializers.Serializer):
    email = serializers.CharField(required=True)
    password = serializers.CharField(required=True, write_only=True)

    def validate_email(self, value: str) -> str:
        email = value.strip()
        if "@" not in email or " " in email:
            raise AuthCodeError("auth/invalid-email", "Please enter a valid email address.", 400)
        return email.lower() if _looks_like_email(email) else email

    def validate_password(self, value: str) -> str:
        # RegistrationForm submits the raw password; Firebase enforces >= 6.
        if len(value) < 6:
            raise AuthCodeError(
                "auth/weak-password",
                "Password should be at least 6 characters.",
                400,
            )
        return value

    def create(self, validated_data):
        email = validated_data["email"]
        if User.objects.filter(email__iexact=email).exists():
            raise AuthCodeError("auth/email-already-in-use", "The email address is already in use.", 409)
        user = User.objects.create_user(
            email=email,
            password=validated_data["password"],
            profile_created=False,
        )
        return user


class ChangePasswordSerializer(serializers.Serializer):
    newPassword = serializers.CharField(required=True)
    currentPassword = serializers.CharField(required=False, allow_blank=True, default="")


class ReauthSerializer(serializers.Serializer):
    password = serializers.CharField(required=True)


class SendResetEmailSerializer(serializers.Serializer):
    email = serializers.CharField(required=True)


class ResetPasswordSerializer(serializers.Serializer):
    """Consumes the signed link minted by ``SendResetEmailView``."""

    token = serializers.CharField(required=True)
    newPassword = serializers.CharField(required=True)
