"""
Local-directory tech-pack attachment storage (Google Drive replacement).

Implements the exact HTTP contract of the legacy Express endpoints
(``api/drive/upload-session.ts`` and ``api/drive/file.ts``) against a local
filesystem directory (``settings.ATTACHMENT_STORAGE_DIR``), so the frontend's
``techPackService`` code path is identical in both modes:

* ``GET  /api/drive/upload-session`` -> ``{configured, missingVars}``
* ``POST /api/drive/upload-session`` -> ``{attachmentId, uploadUrl, folderId,
  driveFileName, normalizedType, extension}``
* ``PUT  /api/drive/file?upload=<token>`` -> direct browser upload; the XHR
  sends no Authorization header, so the one-time session token embedded in
  ``uploadUrl`` authenticates it (Google's resumable URLs worked the same way)
* ``POST /api/drive/file`` -> server-side proxy upload (<= 4 MB, ``x-*`` headers)
* ``GET  /api/drive/file`` -> preview/download bytes
* ``DELETE /api/drive/file`` -> remove stored bytes

Storage layout: ``{ATTACHMENT_STORAGE_DIR}/{orderId}/{fileId}`` where
``fileId = "{attachmentId}_{sanitized name}"`` — persisted as ``driveFileId``
in the ``orders/{orderId}/attachments/{attachmentId}`` document.

Authorization mirrors ``api/drive/*`` exactly: the order is read through the
document API (firestore.rules port) and then checked with the same
admin / owner-merchandiser / assigned-master predicates.
"""
from __future__ import annotations

import re
import secrets
import time
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from django.conf import settings
from rest_framework.response import Response

from accounts import rules as R
from dataapi import service
from dataapi.stores import StoreError

# Limits / validation rules mirrored from api/drive/*.ts and
# src/lib/techPackHelpers.ts.
MAX_ATTACHMENT_SIZE_BYTES = 25 * 1024 * 1024
MAX_PROXY_UPLOAD_BYTES = 4 * 1024 * 1024
UPLOAD_SESSION_TTL_SECONDS = 15 * 60

ALLOWED_ATTACHMENT_EXTENSIONS = frozenset(
    {
        "pdf",
        "xlsx",
        "xls",
        "doc",
        "docx",
        "jpg",
        "jpeg",
        "png",
        "webp",
        "csv",
        "txt",
        "dxf",
    }
)

ALLOWED_MIME_BY_EXTENSION: dict[str, list[str]] = {
    "pdf": ["application/pdf"],
    "xlsx": [
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.ms-excel",
        "application/octet-stream",
    ],
    "xls": ["application/vnd.ms-excel", "application/octet-stream"],
    "doc": ["application/msword", "application/octet-stream"],
    "docx": [
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/octet-stream",
    ],
    "jpg": ["image/jpeg", "image/jpg"],
    "jpeg": ["image/jpeg", "image/jpg"],
    "png": ["image/png"],
    "webp": ["image/webp"],
    "csv": ["text/csv", "application/vnd.ms-excel", "text/plain"],
    "txt": ["text/plain"],
    "dxf": ["image/vnd.dxf", "application/dxf", "application/octet-stream", "text/plain"],
}

BLOCKED_MIME_SUBSTRINGS = (
    "javascript",
    "ecmascript",
    "x-msdownload",
    "x-executable",
    "x-sh",
    "x-bat",
    "html",
    "svg+xml",
)

# Path segments that may reach the filesystem (order ids, attachment ids and
# sanitized file names). No separators, no leading dot -> no traversal.
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


# ---------------------------------------------------------------------------
# Validation / naming (ports of the TypeScript helpers)
# ---------------------------------------------------------------------------
def sanitize_file_name(file_name: str) -> str:
    base = re.sub(r"[/\\]+", "_", file_name or "document")
    base = re.sub(r"\.{2,}", ".", base)
    base = re.sub(r"[^a-zA-Z0-9._-]+", "_", base)
    base = re.sub(r"_+", "_", base)
    base = base.strip("._")
    return base or "document"


def validate_attachment_file(
    name: str, size: float, mime: Optional[str]
) -> dict:
    """Port of ``validateAttachmentFile`` (techPackHelpers / api/drive)."""
    clean = (name or "").strip().split("?")[0].split("#")[0]
    last_dot = clean.rfind(".")
    ext = clean[last_dot + 1 :].lower() if last_dot > 0 and last_dot < len(clean) - 1 else ""

    if ext not in ALLOWED_ATTACHMENT_EXTENSIONS:
        return {
            "valid": False,
            "extension": ext,
            "normalizedType": mime or "application/octet-stream",
            "error": (
                f'Unsupported file type ".{ext or "unknown"}". Allowed: PDF, Excel '
                "(.xlsx/.xls), Word (.doc/.docx), Images (.jpg/.jpeg/.png/.webp), "
                "CSV, TXT, DXF."
            ),
        }

    raw_type = (mime or "").strip().lower()
    if raw_type and any(bad in raw_type for bad in BLOCKED_MIME_SUBSTRINGS):
        return {
            "valid": False,
            "extension": ext,
            "normalizedType": raw_type,
            "error": f'Blocked MIME type "{raw_type}" for security reasons.',
        }
    if not isinstance(size, (int, float)) or isinstance(size, bool) or size <= 0:
        return {
            "valid": False,
            "extension": ext,
            "normalizedType": raw_type or "application/octet-stream",
            "error": f'File "{name}" is empty.',
        }
    if size > MAX_ATTACHMENT_SIZE_BYTES:
        return {
            "valid": False,
            "extension": ext,
            "normalizedType": raw_type or "application/octet-stream",
            "error": f'File "{name}" exceeds the 25 MB limit.',
        }

    fallback = ALLOWED_MIME_BY_EXTENSION.get(ext, ["application/octet-stream"])[0]
    return {"valid": True, "extension": ext, "normalizedType": raw_type or fallback}


def build_content_disposition(mode: str, file_name: str) -> str:
    """``inline``/``attachment`` disposition with ASCII + RFC 5987 names."""
    name = file_name or "document"
    safe_ascii = re.sub(r"[^\x20-\x7E]", "_", name).replace('"', "_").replace("\\", "_")
    encoded = quote(name, safe="-_.!~*'()")
    disposition = "attachment" if mode == "download" else "inline"
    return f"{disposition}; filename=\"{safe_ascii}\"; filename*=UTF-8''{encoded}"


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------
def storage_root() -> Path:
    return Path(settings.ATTACHMENT_STORAGE_DIR)


def file_path(order_id: str, file_id: str) -> Path:
    """Resolve a stored file, rejecting anything outside the storage root."""
    if not _SAFE_SEGMENT_RE.match(order_id) or not _SAFE_SEGMENT_RE.match(file_id):
        raise ValueError(f"Unsafe storage path segment: {order_id!r}/{file_id!r}")
    return storage_root() / order_id / file_id


def store_file(order_id: str, file_id: str, data: bytes) -> Path:
    """Atomically write ``data`` (a ``.part`` file is renamed into place)."""
    target = file_path(order_id, file_id)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f"{target.name}.part"
    try:
        tmp.write_bytes(data)
        tmp.replace(target)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
    return target


# ---------------------------------------------------------------------------
# Upload sessions (stateless browser PUT via one-time token)
# ---------------------------------------------------------------------------
_UPLOAD_SESSIONS: dict[str, dict] = {}


def create_upload_session(record: dict) -> str:
    now = time.monotonic()
    for token in [t for t, r in _UPLOAD_SESSIONS.items() if r["expires"] <= now]:
        del _UPLOAD_SESSIONS[token]
    token = secrets.token_urlsafe(32)
    record = dict(record)
    record["expires"] = now + UPLOAD_SESSION_TTL_SECONDS
    _UPLOAD_SESSIONS[token] = record
    return token


def pop_upload_session(token: str) -> Optional[dict]:
    """Consume a session (single use); None when missing or expired."""
    if not token:
        return None
    record = _UPLOAD_SESSIONS.pop(token, None)
    if record is None or record["expires"] <= time.monotonic():
        return None
    return record


# ---------------------------------------------------------------------------
# Authorization (ports of canUserModify/AccessOrderAttachments)
# ---------------------------------------------------------------------------
def _error(status: int, error: str, message: str) -> Response:
    return Response({"error": error, "message": message}, status=status)


def _profile(user) -> dict:
    return dict(getattr(user, "data", None) or {})


def can_modify_order_attachments(user, order: dict) -> bool:
    if R.is_admin(user):
        return True
    if not R.has_role(user, "MERCHANDISER"):
        return False
    if order.get("createdBy") and order["createdBy"] == user.uid:
        return True
    authorized = order.get("authorizedMerchandiserIds")
    if isinstance(authorized, list) and user.uid in authorized:
        return True
    return False


def _is_order_assigned_to_master(user, order: dict, profile: dict) -> bool:
    if order.get("allocatedMasterUid") and order["allocatedMasterUid"] == user.uid:
        return True
    master = str(order.get("allocatedMaster") or "").strip().lower()
    if not master:
        return False
    display = str(profile.get("displayName") or "").strip().lower()
    slug = str(
        profile.get("loginSlug") or str(profile.get("email") or "").split("@")[0]
    ).strip().lower()
    if display and master == display:
        return True
    if slug and re.sub(r"[\s.]+", "", master) == re.sub(r"[\s.]+", "", slug):
        return True
    return False


def can_access_order_attachments(user, order: dict) -> bool:
    profile = _profile(user)
    roles = list(getattr(user, "roles", None) or profile.get("roles") or [])
    view_only = list(profile.get("viewOnlyRoles") or [])
    if "PENDING" in roles:
        return False
    if R.is_admin(user):
        return True
    if _is_order_assigned_to_master(user, order, profile):
        return True
    if "MERCHANDISER" in roles or "MERCHANDISER" in view_only:
        if order.get("createdBy") and order["createdBy"] == user.uid:
            return True
        authorized = order.get("authorizedMerchandiserIds")
        if isinstance(authorized, list) and user.uid in authorized:
            return True
    return False


def authorize_order(user, order_id: str, mode: str):
    """
    Read ``orders/{order_id}`` through the document API rules and apply the
    legacy endpoint's modify/read predicates.

    Returns ``(order, None)`` on success or ``(None, error_response)``.
    """
    try:
        doc = service.read_doc(user, f"orders/{order_id}")
    except StoreError as exc:
        if exc.code == "permission-denied":
            return None, _error(
                403,
                "Forbidden",
                "You do not have Firestore read permission for this requisition.",
            )
        if exc.code == "not-found":
            return None, _error(404, "Not Found", f'Requisition "{order_id}" was not found.')
        return None, _error(exc.status_code or 400, "Error", str(exc.message or exc))

    if not doc["exists"]:
        return None, _error(404, "Not Found", f'Requisition "{order_id}" was not found.')

    order = dict(doc["data"] or {})
    order["id"] = doc["id"]
    allowed = (
        can_modify_order_attachments(user, order)
        if mode == "modify"
        else can_access_order_attachments(user, order)
    )
    if not allowed:
        message = (
            "Only Admins or the requisition owner Merchandiser can upload or remove documents."
            if mode == "modify"
            else "You do not have permission to access confidential documents for this requisition."
        )
        return None, _error(403, "Forbidden", message)
    return order, None


def read_attachment_doc(user, order_id: str, attachment_id: str):
    """``(doc, error_response)`` — both None is impossible; see returns below."""
    try:
        doc = service.read_doc(user, f"orders/{order_id}/attachments/{attachment_id}")
    except StoreError as exc:
        if exc.code == "permission-denied":
            return None, _error(
                403,
                "Forbidden",
                "You do not have permission to access this Tech Pack attachment.",
            )
        return None, _error(exc.status_code or 400, "Error", str(exc.message or exc))
    return doc, None
