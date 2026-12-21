"""
Server-side authorization rules — a faithful port of ``firestore.rules``.

Every helper here mirrors one helper/rule from the legacy Firestore security
rules file. The data API layer calls these before every read/write so that
authorization is enforced server-side (previously enforced by Firestore).

Rule file reference: E:/working/Cutman_project/Cutman_source/firestore.rules
"""
from __future__ import annotations

import os
from typing import Iterable, Optional

# The nine department roles (mirrors ALL_DEPARTMENT_ROLES in src/types.ts).
DEPARTMENT_ROLES = (
    "MERCHANDISER",
    "STORE",
    "TRIM_ACCES",
    "FABRIC_ISSUE",
    "PLANNER",
    "CUTTER",
    "SEWING",
    "WASH",
    "FINISHING",
)

# Roles whose holders may read everything (isApprovedUser membership list).
APPROVED_ROLES = DEPARTMENT_ROLES

# Owner e-mail granted migration-transition admin access (mirrors the legacy
# ``firestore.rules`` / ``verifyAdminAuthorization`` behavior). Override with
# the ``OWNER_EMAIL`` environment variable; the committed default is a
# placeholder so no real address ships in the repository.
OWNER_EMAIL = os.environ.get("OWNER_EMAIL", "owner@example.com").lower()


def _roles(user) -> list:
    return list(getattr(user, "roles", None) or [])


def _view_only_roles(user) -> list:
    return list(getattr(user, "view_only_roles", None) or [])


def is_signed_in(user) -> bool:
    """isSignedIn() — any authenticated caller."""
    return user is not None


def is_admin(user) -> bool:
    """
    isAdmin() —
      hasAdminClaim() (no custom claims exist in Django; ADMIN_UIDS env is the
      server-side analog used by verifyAdminAuthorization) OR
      users/{uid}.roles contains 'ADMIN' OR
      email == OWNER_EMAIL (migration transition owner access).
    """
    if user is None:
        return False
    email = (getattr(user, "email", "") or "").lower()
    if email == OWNER_EMAIL:
        return True
    return "ADMIN" in _roles(user)


def has_role(user, role: str) -> bool:
    """hasRole(role) — admin bypass or the role present in the user doc."""
    if user is None:
        return False
    if is_admin(user):
        return True
    if not getattr(user, "profile_created", False):
        return False
    return role in _roles(user)


def has_any_role(user, roles: Iterable[str]) -> bool:
    """hasAnyRole(roles) — admin bypass or any listed role present."""
    if user is None:
        return False
    if is_admin(user):
        return True
    if not getattr(user, "profile_created", False):
        return False
    role_set = set(_roles(user))
    return any(r in role_set for r in roles)


def is_pattern_master(user) -> bool:
    """
    isPatternMaster() — signed in, NOT admin, user doc exists and
    rolePreset == 'P_MASTER'.
    """
    if user is None or is_admin(user):
        return False
    if not getattr(user, "profile_created", False):
        return False
    return getattr(user, "role_preset", None) == "P_MASTER"


def is_ie_user(user) -> bool:
    """
    isIEUser() — admin OR (rolePreset == 'IE') OR (no rolePreset and the
    roles list contains ALL nine department roles).
    """
    if user is None:
        return False
    if is_admin(user):
        return True
    if not getattr(user, "profile_created", False):
        return False
    if getattr(user, "role_preset", None) == "IE":
        return True
    if getattr(user, "role_preset", None):
        return False
    role_set = set(_roles(user))
    return all(r in role_set for r in DEPARTMENT_ROLES)


def is_approved_user(user) -> bool:
    """
    isApprovedUser() — admin OR (user doc exists, ``roles`` is present and
    does NOT contain 'PENDING', and either roles or viewOnlyRoles contain at
    least one department role).

    Mirrors the rules file exactly, including the unguarded
    ``getUserData().roles.hasAny(['PENDING'])`` access: a profile document
    without a ``roles`` key fails the check (rules evaluation error -> deny).
    """
    if user is None:
        return False
    if is_admin(user):
        return True
    if not getattr(user, "profile_created", False):
        return False
    data = getattr(user, "data", None) or {}
    if "roles" not in data:
        return False  # rules: missing key -> evaluation error -> false
    roles = list(data.get("roles") or [])
    if "PENDING" in roles:
        return False
    if any(r in roles for r in APPROVED_ROLES):
        return True
    if "viewOnlyRoles" in data:
        view_roles = list(data.get("viewOnlyRoles") or [])
        if any(r in view_roles for r in APPROVED_ROLES):
            return True
    return False


def has_admin_claim(user) -> bool:
    """hasAdminClaim() — claim-less Django equivalent (roles/owner only)."""
    return is_admin(user)


def user_doc_exists(user) -> bool:
    return bool(user is not None and getattr(user, "profile_created", False))


# ------------------------------------------------------------------------------
# Diff helpers (mirror request.resource.data.diff(resource.data).affectedKeys())
# ------------------------------------------------------------------------------
class _Missing:
    """Sentinel distinguishing "key absent" from "key present with null"."""

    def __repr__(self) -> str:  # pragma: no cover
        return "<MISSING>"


MISSING = _Missing()


def affected_keys(old: dict, new: dict) -> set:
    """
    Keys added, removed or changed between two full document representations.

    An explicit ``null`` value differs from an absent key (Firestore data
    model), while two absent keys or two equal values are unaffected.
    """
    keys = set(old) | set(new)
    changed = set()
    for k in keys:
        a = old.get(k, MISSING)
        b = new.get(k, MISSING)
        if a is b:
            continue
        if a == b:
            continue
        changed.add(k)
    return changed


def diff_affected_keys(old: Optional[dict], new: Optional[dict]) -> set:
    """diff() against a non-existent document (create) → every key."""
    if old is None:
        return set(new or {})
    return affected_keys(old, new)


def has_only(keys: set, allowed: Iterable[str]) -> bool:
    return keys <= set(allowed)


def has_any(keys: set, banned: Iterable[str]) -> bool:
    return bool(keys & set(banned))
