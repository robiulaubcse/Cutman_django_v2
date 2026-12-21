"""
Accounts app: authentication credentials + the legacy Firestore ``users``
document profile, kept in a single model.

The legacy system stored Firebase Auth credentials and the ``users/{uid}``
Firestore profile document separately. This model reproduces both:

* credential columns (email + password hash)  -> Firebase Auth account
* ``data`` JSON document                    -> Firestore ``users`` doc

The ``data`` document is the source of truth for the profile (exactly like
Firestore); the role columns are *derived* from it so that authorization
checks and database indexes stay fast. A freshly registered account has
``data == {}`` (no profile document) until the frontend writes it —
exactly like the legacy flow.
"""
import secrets

from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin
from django.db import models


class UserManager(BaseUserManager):
    use_in_migrations = True

    def _create_user(self, email, password, **extra_fields):
        if not email:
            raise ValueError("Users must have an email address")
        email = self.normalize_email(email)
        # Legacy Firebase Auth generated a 28-char URL-safe uid for every
        # account; the frontend references it everywhere (orders.createdBy,
        # notifications.recipientUid, users/{uid}, ...). Callers may still
        # supply an explicit uid (legacy imports / migrations).
        extra_fields.setdefault("uid", secrets.token_urlsafe(21))
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_user(self, email, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", False)
        extra_fields.setdefault("is_superuser", False)
        return self._create_user(email, password, **extra_fields)

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        return self._create_user(email, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin):
    """
    Auth account + ``users`` collection document.

    Primary key is the legacy document id (Firebase UID string) so that every
    existing reference (orders.createdBy, notifications.recipientUid, ...)
    keeps working unchanged.
    """

    uid = models.CharField(max_length=128, primary_key=True)

    # --- credentials (Firebase Auth account) --------------------------------
    email = models.EmailField(unique=True, max_length=255)
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    last_login = models.DateTimeField(null=True, blank=True)

    # --- profile (Firestore users/{uid} document) ---------------------------
    # Full raw document; {} means "no profile document exists".
    data = models.JSONField(default=dict, blank=True)
    # Mirrors document existence (recomputed on every save).
    profile_created = models.BooleanField(default=False)

    # Derived profile columns (extracted from ``data`` on save; never
    # authoritative — rules read ``data`` exactly like Firestore rules do).
    display_name = models.CharField(max_length=255, blank=True, default="")
    roles = models.JSONField(null=True, blank=True)            # list[str] | None
    view_only_roles = models.JSONField(null=True, blank=True)  # list[str] | None
    role_preset = models.CharField(max_length=32, null=True, blank=True)
    must_change_password = models.BooleanField(default=False)
    login_slug = models.CharField(max_length=100, null=True, blank=True)

    # audit
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    # Timestamp of the most recent successful authentication (login/re-auth).
    # Drives the legacy ``auth/requires-recent-login`` behavior for sensitive
    # operations such as password changes.
    last_auth_at = models.DateTimeField(null=True, blank=True)
    # Single-use nonce of the outstanding password-reset link
    # (``/api/auth/send-reset-email`` mints it, ``/api/auth/reset-password``
    # consumes it). Stateless next to the signed token so a link can be
    # revoked by re-requesting one or by changing the password. Deliberately
    # NOT stored in ``data``: that document is the public Firestore profile.
    password_reset_nonce = models.CharField(max_length=64, null=True, blank=True)

    objects = UserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS: list[str] = []

    class Meta:
        db_table = "users"
        indexes = [
            models.Index(fields=["login_slug"], name="users_login_slug_idx"),
            models.Index(fields=["display_name"], name="users_display_name_idx"),
        ]

    def __str__(self) -> str:  # pragma: no cover - debugging helper
        return f"{self.email} ({self.uid})"

    # ------------------------------------------------------------------
    # Profile document
    # ------------------------------------------------------------------
    @property
    def has_profile(self) -> bool:
        """``userDocExists()`` from firestore.rules."""
        return bool(self.data)

    def to_fs_dict(self) -> dict:
        """The raw legacy Firestore ``users/{uid}`` document ({} when absent)."""
        return dict(self.data or {})

    def apply_fs_document(self, doc: dict, *, partial: bool = False) -> None:
        """
        Apply a Firestore document/patch to the profile.

        ``partial=False`` -> full replace (setDoc without merge)
        ``partial=True``  -> merge (setDoc merge / updateDoc); values equal to
                             the API's DELETE_FIELD sentinel remove the key.
        """
        if partial:
            from dataapi.documents import DELETE_FIELD

            merged = dict(self.data or {})
            for key, value in doc.items():
                if value is DELETE_FIELD:
                    merged.pop(key, None)
                else:
                    merged[key] = value
            self.data = merged
        else:
            self.data = dict(doc)
        self._extract_profile()

    def _extract_profile(self) -> None:
        """Derive the profile columns from ``data`` (single write path)."""
        data = self.data or {}
        self.profile_created = bool(data)
        self.display_name = str(data.get("displayName") or "")
        self.roles = list(data["roles"]) if data.get("roles") is not None else None
        self.view_only_roles = (
            list(data["viewOnlyRoles"]) if data.get("viewOnlyRoles") is not None else None
        )
        self.role_preset = data.get("rolePreset") or None
        self.must_change_password = bool(data.get("mustChangePassword"))
        self.login_slug = data.get("loginSlug") or None

    def save(self, *args, **kwargs):
        # ``data`` is the single source of truth: always re-derive columns and
        # document existence so rules, queries and serialization agree.
        if self.data is None:
            self.data = {}
        self._extract_profile()
        if "update_fields" in kwargs and kwargs["update_fields"] is not None:
            kwargs["update_fields"] = list(
                set(kwargs["update_fields"])
                | {
                    "data",
                    "profile_created",
                    "display_name",
                    "roles",
                    "view_only_roles",
                    "role_preset",
                    "must_change_password",
                    "login_slug",
                    "updated_at",
                }
            )
        return super().save(*args, **kwargs)
