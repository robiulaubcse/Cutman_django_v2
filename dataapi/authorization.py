"""
Server-side authorization for the document API — a faithful port of
``firestore.rules`` (rule file: E:/working/Cutman_project/Cutman_source/
firestore.rules).

Every read/write the frontend performs through the document API is checked
here, mirroring the legacy Firestore security-rule semantics one to one,
including:

* per-collection role gates (approved-user reads, role-scoped writes)
* field-diff update limits (e.g. PLANNER/CUTTER/SEWING whitelists on
  cutPlans, smv/manpower restricted to ADMIN/IE on orders)
* the users anti-self-promotion rule (create only with roles == ['PENDING'])
* mustChangePassword true -> false only, by the user themselves
* per-document recipient matching for notifications and attachments
* ``isValidId`` / ``isValidPatternMaster`` validation on the roster

Rules evaluate against the **raw document dicts** (``data`` JSON), exactly
like Firestore evaluates ``resource.data`` / ``request.resource.data``.
"""
from __future__ import annotations

from accounts import rules as R
from accounts.rules import MISSING, affected_keys

# ---------------------------------------------------------------------------
# Helpers mirroring rules-language semantics (errors evaluate to false in the
# boolean contexts used below; OR-chains of comparisons are equivalent when
# each errored branch yields false).
# ---------------------------------------------------------------------------
def _eq(a, b) -> bool:
    """Rules equality: a missing key (error) never equals anything."""
    if a is MISSING or b is MISSING:
        return False
    return a == b


def _lower_eq(a, b) -> bool:
    """Case-insensitive equality, guarded by non-null checks in the rules."""
    if a is MISSING or b is MISSING or a is None or b is None:
        return False
    return str(a).lower() == str(b).lower()


def _is_null_or_missing(v) -> bool:
    return v is MISSING or v is None


def _uid_list_contains(data: dict, key: str, uid: str) -> bool:
    value = data.get(key, MISSING)
    if not isinstance(value, list):
        return False
    return uid in value


def _profile(user) -> dict:
    """getUserData() — the raw users document ({} when absent)."""
    if user is None:
        return {}
    return dict(getattr(user, "data", None) or {})


def _display_name(user) -> str:
    return str((getattr(user, "data", None) or {}).get("displayName") or "")


# ---------------------------------------------------------------------------
# Roster validation (isValidId / isValidPatternMaster)
# ---------------------------------------------------------------------------
import re

_ID_RE = re.compile(r"^[a-zA-Z0-9_\-]+$")


def is_valid_id(doc_id: str) -> bool:
    """isValidId(id): string, 1..128 chars, [a-zA-Z0-9_-]."""
    return (
        isinstance(doc_id, str)
        and 0 < len(doc_id) <= 128
        and bool(_ID_RE.match(doc_id))
    )


def is_valid_pattern_master(data: dict) -> bool:
    """isValidPatternMaster(data): exact key set + value shape checks."""
    if not isinstance(data, dict):
        return False
    keys = set(data)
    if not {"name", "loginId", "active"} <= keys:
        return False
    if not keys <= {"name", "loginId", "uid", "aliases", "active", "createdAt", "updatedAt"}:
        return False

    name = data.get("name", MISSING)
    login_id = data.get("loginId", MISSING)
    active = data.get("active", MISSING)
    if not isinstance(name, str) or not (1 <= len(name) <= 100):
        return False
    if not isinstance(login_id, str) or not (1 <= len(login_id) <= 100):
        return False
    if not isinstance(active, bool):
        return False

    uid = data.get("uid", MISSING)
    if uid is not MISSING and uid is not None:
        if not isinstance(uid, str) or len(uid) > 128:
            return False

    aliases = data.get("aliases", MISSING)
    if aliases is not MISSING:
        if not isinstance(aliases, list) or len(aliases) > 10:
            return False
        if aliases and not isinstance(aliases[0], str):
            return False

    created = data.get("createdAt", MISSING)
    if created is not MISSING and (not isinstance(created, str) or len(created) > 64):
        return False
    updated = data.get("updatedAt", MISSING)
    if updated is not MISSING and (not isinstance(updated, str) or len(updated) > 64):
        return False
    return True


# ---------------------------------------------------------------------------
# Field-diff whitelists (port of the rules' hasOnly([...]) lists)
# ---------------------------------------------------------------------------
ORDER_SCOPED_UPDATE_FIELDS = frozenset(
    {
        "allocatedMaster",
        "allocatedMasterUid",
        "sewingStartDate",
        "sewingEndDate",
        "sizeConsumption",
        "consumptionYdsPerDzn",
        "consumptionTotalYards",
        "consumptionSubmitted",
        "consumptionSubmittedAt",
        "consumptionRemarks",
        "masterWorkStatus",
        "masterWorkStartedAt",
        "masterWorkStartedBy",
        "masterWorkStartedByUid",
        "masterWorkCompletedAt",
        "updatedAt",
        "updatedBy",
    }
)

CUTPLAN_PLANNER_FIELDS = frozenset(
    {
        "markerRatio",
        "layCount",
        "totalPlannedPcs",
        "markerLength",
        "consumption",
        "rollAdjustments",
        "rollEntries",
        "totalPlies",
        "status",
        "mrnNo",
        "rollIds",
        "updatedAt",
        "updatedBy",
    }
)

CUTPLAN_CUTTER_FIELDS = frozenset(
    {
        "status",
        "completedAt",
        "rollAdjustments",
        "rollConsumptions",
        "rollEntries",
        "totalPlies",
        "totalPlannedPcs",
        "markerLength",
        "consumption",
        "updatedAt",
        "updatedBy",
    }
)

CUTPLAN_SEWING_FIELDS = frozenset(
    {
        "sewingStatus",
        "sewingStartedAt",
        "sewingCompletedAt",
        "sewingStartedBy",
        "sewingCompletedBy",
        "sewingPausedAt",
        "sewingPausedBy",
        "sewingTotalPausedMs",
        "sewingPauseHistory",
        "updatedAt",
        "updatedBy",
    }
)

CUTPLAN_WASH_FIELDS = frozenset(
    {
        "washStatus",
        "washStartedAt",
        "washCompletedAt",
        "washStartedBy",
        "washCompletedBy",
        "updatedAt",
        "updatedBy",
    }
)

CUTPLAN_FINISHING_FIELDS = frozenset(
    {
        "finishingStatus",
        "finishingStartedAt",
        "finishingCompletedAt",
        "finishingStartedBy",
        "finishingCompletedBy",
        "updatedAt",
        "updatedBy",
    }
)

NOTIFICATION_WRITER_FIELDS = frozenset(
    {"read", "readAt", "workStatus", "workStartedAt", "workStartedBy", "updatedAt"}
)

USER_SELF_UPDATE_BANNED_FIELDS = frozenset({"roles", "viewOnlyRoles", "rolePreset"})


# ---------------------------------------------------------------------------
# Composite rule helpers
# ---------------------------------------------------------------------------
def _notif_recipient_match(user, data: dict) -> bool:
    """
    The notifications recipient predicate (read + update branches):
    recipientUid == uid, or recipientMaster equals displayName / loginSlug
    (exact match first, then guarded case-insensitive match).
    """
    if user is None or data is None:
        return False
    if _eq(data.get("recipientUid", MISSING), user.uid):
        return True
    profile = _profile(user)
    if not profile:
        return False  # userDocExists() guard
    display = profile.get("displayName", MISSING)
    slug = profile.get("loginSlug", MISSING)
    recipient_master = data.get("recipientMaster", MISSING)
    if _eq(recipient_master, display):
        return True
    if recipient_master is not MISSING and recipient_master is not None:
        if _lower_eq(recipient_master, display if display is not MISSING else None):
            return True
        if slug is not MISSING and slug is not None:
            if _lower_eq(recipient_master, slug):
                return True
    return False


def _attachment_merchandiser_access(user, data: dict, parent: dict | None) -> bool:
    """MERCHANDISER branch of the attachments read/create/delete rules."""
    if user is None or not R.has_role(user, "MERCHANDISER"):
        return False
    if _eq(data.get("associatedOrderCreatedBy", MISSING), user.uid):
        return True
    if _uid_list_contains(data, "authorizedMerchandiserIds", user.uid):
        return True
    if parent is not None and _eq(parent.get("createdBy", MISSING), user.uid):
        return True
    return False


def _attachment_master_access(user, data: dict, parent: dict | None) -> bool:
    """SEWING / P_MASTER branch of the attachments read rule."""
    if user is None:
        return False
    if not (R.has_role(user, "SEWING") or R.is_pattern_master(user)):
        return False
    if _eq(data.get("associatedMasterUid", MISSING), user.uid):
        return True
    profile = _profile(user)
    if not profile:
        return False  # userDocExists() guard
    display = profile.get("displayName", MISSING)
    master_name = data.get("associatedMasterName", MISSING)
    if _eq(master_name, display):
        return True
    if master_name is not MISSING and master_name is not None:
        if _lower_eq(master_name, display if display is not MISSING else None):
            return True
    if parent is not None:
        # exists(order) && order.allocatedMaster == displayName (exact)
        if _eq(parent.get("allocatedMaster", MISSING), display):
            return True
    return False


# ---------------------------------------------------------------------------
# Per-collection rule evaluation
# ---------------------------------------------------------------------------
def can_read(user, key: str, doc_id: str, data: dict | None, parent: dict | None = None) -> bool:
    """``allow read`` for one document (data=None when it does not exist)."""
    if user is None:
        return False

    if key == "users":
        # Signed-in user may read their own document; ADMIN reads all.
        return user.uid == doc_id or R.is_admin(user)

    if key == "test":
        return True  # isSignedIn()

    if data is None:
        # Reading a non-existent document: Firestore allows the read attempt
        # when the rule for the *collection* passes; queries never return
        # missing docs, and getDoc on a missing doc is denied only by rules
        # that reference resource.data. Collections with plain role gates
        # below are evaluated against an empty dict.
        data = {}

    if key == "patternMasters":
        return R.is_approved_user(user)
    if key in ("orders", "rolls", "trims", "cutPlans", "styleFeedbacks"):
        return R.is_approved_user(user)
    if key == "attachments":
        return (
            R.is_admin(user)
            or R.is_ie_user(user)
            or _attachment_merchandiser_access(user, data, parent)
            or _attachment_master_access(user, data, parent)
        )
    if key == "notifications":
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        if not R.is_pattern_master(user) and R.has_any_role(user, ["MERCHANDISER", "PLANNER"]):
            return True
        if R.has_role(user, "SEWING") or R.is_pattern_master(user):
            return _notif_recipient_match(user, data)
        return False

    return False  # default deny (match /{document=**} allow read, write: if false)


def can_create(
    user, key: str, doc_id: str, new: dict, parent_id: str | None = None, parent: dict | None = None
) -> bool:
    """``allow create`` for one document (``parent_id`` = path segment)."""
    if user is None:
        return False

    if key == "users":
        # Anti-self-promotion: a user may create ONLY their own document and
        # ONLY with roles == ['PENDING']; ADMIN may create any.
        if R.is_admin(user):
            return True
        return user.uid == doc_id and new.get("roles", MISSING) == ["PENDING"]

    if key == "patternMasters":
        return (
            (R.is_admin(user) or R.is_ie_user(user))
            and is_valid_id(doc_id)
            and is_valid_pattern_master(new)
        )
    if key == "orders":
        if not (R.has_any_role(user, ["MERCHANDISER", "ADMIN"]) or R.is_ie_user(user)):
            return False
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        # Non-admin/non-IE creators may not set smv/manpower on create.
        return _is_null_or_missing(new.get("smv", MISSING)) and _is_null_or_missing(
            new.get("manpower", MISSING)
        )
    if key == "attachments":
        # ``doc_id`` is the attachment id; ``parent_id`` is the path segment
        # (the parent order id), ``parent`` the parent document when it exists.
        if not _eq(new.get("associatedRequisitionId", MISSING), parent_id):
            return False
        if not _eq(new.get("uploadedByUid", MISSING), user.uid):
            return False
        size = new.get("fileSize", MISSING)
        if not isinstance(size, (int, float)) or isinstance(size, bool):
            return False
        if not (0 < size <= 26214400):
            return False
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        if R.has_role(user, "MERCHANDISER") and parent is not None:
            if _eq(parent.get("createdBy", MISSING), user.uid):
                return True
            if _uid_list_contains(parent, "authorizedMerchandiserIds", user.uid):
                return True
        return False
    if key == "rolls":
        return R.has_any_role(
            user, ["STORE", "FABRIC_ISSUE", "PLANNER", "CUTTER", "ADMIN"]
        ) or R.is_ie_user(user)
    if key == "trims":
        return R.has_any_role(user, ["TRIM_ACCES", "ADMIN"]) or R.is_ie_user(user)
    if key == "cutPlans":
        return R.has_any_role(user, ["PLANNER", "ADMIN"]) or R.is_ie_user(user)
    if key == "styleFeedbacks":
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        if R.has_role(user, "MERCHANDISER"):
            profile_exists = R.user_doc_exists(user)
            return not profile_exists or getattr(user, "role_preset", None) != "P_MASTER"
        return False
    if key == "notifications":
        if not R.is_pattern_master(user):
            return R.has_any_role(user, ["MERCHANDISER", "PLANNER", "ADMIN"]) or R.is_ie_user(
                user
            )
        return False

    return False  # default deny


def can_update(
    user, key: str, doc_id: str, old: dict, new: dict, parent: dict | None = None
) -> bool:
    """``allow update`` (setDoc-replace / setDoc-merge / updateDoc)."""
    if user is None:
        return False

    if key == "users":
        if R.is_admin(user):
            return True
        if user.uid != doc_id:
            return False  # only ADMIN touches other users' documents
        affected = affected_keys(old, new)
        if affected & USER_SELF_UPDATE_BANNED_FIELDS:
            return False
        if "mustChangePassword" in affected:
            # true -> false only (explicit false required; a missing key in
            # the resulting document fails the rules comparison).
            if old.get("mustChangePassword", MISSING) is not True:
                return False
            if new.get("mustChangePassword", MISSING) is not False:
                return False
        return True

    if key == "patternMasters":
        return (
            (R.is_admin(user) or R.is_ie_user(user))
            and is_valid_id(doc_id)
            and is_valid_pattern_master(new)
        )
    if key == "orders":
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        affected = affected_keys(old, new)
        if R.has_role(user, "MERCHANDISER") and not (affected & {"smv", "manpower"}):
            return True
        if R.has_any_role(user, ["PLANNER", "SEWING"]) and affected <= ORDER_SCOPED_UPDATE_FIELDS:
            return True
        return False
    if key == "attachments":
        return R.is_admin(user) or R.is_ie_user(user) or R.has_any_role(
            user, ["MERCHANDISER", "PLANNER"]
        )
    if key == "rolls":
        return R.has_any_role(
            user, ["STORE", "FABRIC_ISSUE", "PLANNER", "CUTTER", "ADMIN"]
        ) or R.is_ie_user(user)
    if key == "trims":
        return R.has_any_role(user, ["TRIM_ACCES", "ADMIN"]) or R.is_ie_user(user)
    if key == "cutPlans":
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        affected = affected_keys(old, new)
        if R.has_role(user, "PLANNER"):
            new_status = new.get("status", MISSING)
            if affected <= CUTPLAN_PLANNER_FIELDS and new_status in ("PLANNED", "CANCELLED"):
                return True
        if R.has_role(user, "CUTTER") and affected <= CUTPLAN_CUTTER_FIELDS:
            return True
        if R.has_role(user, "SEWING") and affected <= CUTPLAN_SEWING_FIELDS:
            return True
        if R.has_role(user, "WASH") and affected <= CUTPLAN_WASH_FIELDS:
            return True
        if R.has_role(user, "FINISHING") and affected <= CUTPLAN_FINISHING_FIELDS:
            return True
        return False
    if key == "styleFeedbacks":
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        if R.has_role(user, "MERCHANDISER"):
            profile_exists = R.user_doc_exists(user)
            return not profile_exists or getattr(user, "role_preset", None) != "P_MASTER"
        return False
    if key == "notifications":
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        if not R.is_pattern_master(user) and R.has_any_role(user, ["MERCHANDISER", "PLANNER"]):
            return True
        if R.has_role(user, "SEWING") or R.is_pattern_master(user):
            affected = affected_keys(old, new)
            return _notif_recipient_match(user, old) and affected <= NOTIFICATION_WRITER_FIELDS
        return False

    return False  # default deny


def can_delete(user, key: str, doc_id: str, data: dict | None, parent: dict | None = None) -> bool:
    """``allow delete``."""
    if user is None:
        return False

    if key == "users":
        return R.is_admin(user)
    if key == "test":
        return False  # no write rule -> default deny
    if data is None:
        data = {}

    if key == "patternMasters":
        return (R.is_admin(user) or R.is_ie_user(user)) and is_valid_id(doc_id)
    if key == "orders":
        return R.is_admin(user) or R.is_ie_user(user) or R.has_role(user, "MERCHANDISER")
    if key == "attachments":
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        return _attachment_merchandiser_access(user, data, None) and R.has_role(
            user, "MERCHANDISER"
        )
    if key == "rolls":
        return R.has_any_role(
            user, ["STORE", "FABRIC_ISSUE", "PLANNER", "CUTTER", "MERCHANDISER", "ADMIN"]
        ) or R.is_ie_user(user)
    if key == "trims":
        return R.has_any_role(user, ["TRIM_ACCES", "ADMIN"]) or R.is_ie_user(user)
    if key == "cutPlans":
        return R.is_admin(user) or R.is_ie_user(user) or R.has_any_role(
            user, ["PLANNER", "MERCHANDISER"]
        )
    if key == "styleFeedbacks":
        if R.is_admin(user) or R.is_ie_user(user):
            return True
        if R.has_role(user, "MERCHANDISER"):
            profile_exists = R.user_doc_exists(user)
            return not profile_exists or getattr(user, "role_preset", None) != "P_MASTER"
        return False
    if key == "notifications":
        if not R.is_pattern_master(user):
            return R.has_any_role(user, ["MERCHANDISER", "PLANNER", "ADMIN"]) or R.is_ie_user(
                user
            )
        return False

    return False  # default deny
