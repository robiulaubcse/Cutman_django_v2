"""
Legacy serverless API surface (health / planner suggest / drive).

These reproduce the endpoints the old Express + Vercel functions served
(``api/health.ts``, ``api/planner/suggest.ts``, ``api/drive/*``) so the
frontend can point at the Django backend without contract changes.
"""
from __future__ import annotations

import logging
import secrets
from datetime import datetime, timezone
from urllib.parse import unquote

from django.conf import settings
from django.http import FileResponse, JsonResponse
from django.urls import reverse
from rest_framework import status
from rest_framework.exceptions import MethodNotAllowed
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from dataapi import service
from dataapi.stores import StoreError

from . import attachments, planner
from .ratelimit import check_user_rate_limit

logger = logging.getLogger(__name__)


def _iso_timestamp() -> str:
    """``new Date().toISOString()`` equivalent (millisecond precision, ``Z`` suffix)."""
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


# ------------------------------------------------------------------------------
# GET /api/health  (parity with api/health.ts)
# ------------------------------------------------------------------------------
def health(request):
    if request.method not in ("GET", "HEAD"):
        response = JsonResponse(
            {"error": "Method Not Allowed", "message": "Only GET requests are supported."},
            status=status.HTTP_405_METHOD_NOT_ALLOWED,
        )
        response["Allow"] = "GET, HEAD"
        return response

    return JsonResponse(
        {
            "status": "ok",
            "service": "CUTMAN API",
            "firebase": {
                "projectId": settings.FIREBASE_PROJECT_ID,
                "databaseId": settings.FIRESTORE_DATABASE_ID,
                "matchesConfig": True,
            },
            "timestamp": _iso_timestamp(),
        }
    )


# ------------------------------------------------------------------------------
# POST /api/planner/suggest  (parity with api/planner/suggest.ts)
# ------------------------------------------------------------------------------
class PlannerSuggestView(APIView):
    """
    Authenticated cut-plan suggestion.

    Order of checks mirrors the legacy handler: authentication (DRF runs it
    before dispatch → 401), then per-user rate limiting (429), then payload
    validation (400), then Gemini-with-math-fallback generation.
    """

    permission_classes = [IsAuthenticated]

    def check_permissions(self, request):
        # The legacy handler rejected wrong HTTP methods BEFORE authenticating
        # (api/planner/suggest.ts checks req.method first). DRF runs permission
        # checks before dispatching to the method handler, so replicate the
        # legacy order here to keep the 405 contract for unauthenticated GETs.
        if request.method not in ("POST", "OPTIONS"):
            raise MethodNotAllowed(request.method)
        super().check_permissions(request)

    def post(self, request):
        uid = getattr(request.user, "uid", None) or str(request.user.pk)
        allowed, retry_after = check_user_rate_limit(uid)
        if not allowed:
            return Response(
                {
                    "error": "Too Many Requests",
                    "message": (
                        "Rate limit exceeded. Maximum 10 requests per minute allowed "
                        f"per user. Please retry in {retry_after} seconds."
                    ),
                    "retryAfterSeconds": retry_after,
                },
                status=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={"Retry-After": str(retry_after)},
            )

        body = request.data or {}
        order = body.get("order")
        available_rolls = body.get("availableRolls")
        if not order or not isinstance(available_rolls, list):
            return Response(
                {
                    "error": "Bad Request",
                    "message": "Missing required order or availableRolls array data.",
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            suggestion = planner.generate_planner_suggestion(body)
            return Response(suggestion)
        except Exception as err:  # noqa: BLE001 - legacy handler answered 500 as JSON
            logger.exception("[API planner suggest] Error")
            return Response(
                {"error": "Internal Server Error", "message": str(err)},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )


# ------------------------------------------------------------------------------
# GET/POST /api/drive/upload-session, GET/POST/PUT/DELETE /api/drive/file
#
# Tech-pack attachments stored in a local directory instead of Google Drive
# (see integrations/attachments.py). The request/response contract is
# byte-for-byte the legacy one, so src/lib/techPackService.ts works
# unchanged in backend mode.
# ------------------------------------------------------------------------------
class DriveUploadSessionView(APIView):
    """GET: storage status. POST: create a one-file upload session."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        # Local storage needs no OAuth credentials, unlike Google Drive.
        return Response({"configured": True, "missingVars": []})

    def post(self, request):
        body = request.data or {}
        order_id = body.get("orderId")
        file_name = body.get("fileName")
        file_size = body.get("fileSize")
        if (
            not order_id
            or not file_name
            or not isinstance(file_size, (int, float))
            or isinstance(file_size, bool)
        ):
            return Response(
                {
                    "error": "Bad Request",
                    "message": "orderId, fileName, and numeric fileSize are required.",
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        validation = attachments.validate_attachment_file(
            str(file_name),
            float(file_size),
            str(body.get("fileType") or "") or None,
        )
        if not validation["valid"]:
            return Response(
                {"error": "Invalid File", "message": validation["error"]},
                status=status.HTTP_400_BAD_REQUEST,
            )

        order, err = attachments.authorize_order(request.user, str(order_id), "modify")
        if err is not None:
            return err

        attachment_id = secrets.token_hex(10)
        style = str(body.get("styleCode") or order.get("styleCode") or "STYLE")
        ref_prefix = attachments.sanitize_file_name(
            str(order.get("referenceNumber") or order.get("poNumber") or style)
        )
        safe_name = attachments.sanitize_file_name(str(file_name))
        drive_file_name = f"{ref_prefix}_{attachment_id[:6]}_{safe_name}"
        file_id = f"{attachment_id}_{safe_name}"

        token = attachments.create_upload_session(
            {
                "orderId": str(order_id),
                "fileId": file_id,
                "fileName": str(file_name),
                "fileType": validation["normalizedType"],
                "folderId": str(order_id),
                "driveFileName": drive_file_name,
            }
        )
        return Response(
            {
                "attachmentId": attachment_id,
                # Absolute: the browser PUTs straight to the backend (the XHR
                # sends no Authorization header — the token in the URL is the
                # credential, exactly like Drive's resumable upload URLs).
                "uploadUrl": request.build_absolute_uri(
                    f"{reverse('api-drive-file')}?upload={token}"
                ),
                "folderId": str(order_id),
                "driveFileName": drive_file_name,
                "normalizedType": validation["normalizedType"],
                "extension": validation["extension"],
            }
        )


class DriveFileView(APIView):
    """
    PUT (direct upload, token-authenticated), POST (<= 4 MB proxy),
    GET (preview/download) and DELETE (remove stored bytes).
    """

    permission_classes = [IsAuthenticated]

    def check_permissions(self, request):
        # The direct-upload PUT authenticates with the one-time session token
        # in the query string; the browser XHR sends no Authorization header.
        if request.method == "PUT" and request.query_params.get("upload"):
            return
        super().check_permissions(request)

    def put(self, request):
        session = attachments.pop_upload_session(
            str(request.query_params.get("upload") or "")
        )
        if session is None:
            return Response(
                {"error": "Not Found", "message": "Upload session not found or expired."},
                status=status.HTTP_404_NOT_FOUND,
            )

        body = request.body
        validation = attachments.validate_attachment_file(
            session["fileName"], len(body), session.get("fileType")
        )
        if not validation["valid"]:
            return Response(
                {"error": "Invalid File", "message": validation["error"]},
                status=status.HTTP_400_BAD_REQUEST,
            )

        attachments.store_file(session["orderId"], session["fileId"], body)
        return Response(
            {
                "id": session["fileId"],
                "name": session["driveFileName"],
                "mimeType": validation["normalizedType"],
                "size": len(body),
                "folderId": session["folderId"],
            }
        )

    def post(self, request):
        order_id = str(request.headers.get("x-order-id") or "").strip()
        attachment_id = str(request.headers.get("x-attachment-id") or "").strip()
        raw_file_name = unquote(str(request.headers.get("x-file-name") or ""))
        raw_file_type = str(
            request.headers.get("x-file-type")
            or request.content_type
            or "application/octet-stream"
        )

        if not order_id or not attachment_id or not raw_file_name:
            return Response(
                {
                    "error": "Bad Request",
                    "message": "x-order-id, x-attachment-id, and x-file-name headers are required.",
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        order, err = attachments.authorize_order(request.user, order_id, "modify")
        if err is not None:
            return err

        body = request.body
        if len(body) > attachments.MAX_PROXY_UPLOAD_BYTES:
            return Response(
                {
                    "error": "Bad Request",
                    "message": (
                        "Payload exceeds the "
                        f"{attachments.MAX_PROXY_UPLOAD_BYTES} byte proxy limit."
                    ),
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        validation = attachments.validate_attachment_file(
            raw_file_name,
            len(body),
            None if raw_file_type == "application/octet-stream" else raw_file_type,
        )
        if not validation["valid"]:
            return Response(
                {"error": "Invalid File", "message": validation["error"]},
                status=status.HTTP_400_BAD_REQUEST,
            )

        ref_prefix = attachments.sanitize_file_name(
            str(
                order.get("referenceNumber")
                or order.get("poNumber")
                or order.get("styleCode")
                or "STYLE"
            )
        )
        safe_name = attachments.sanitize_file_name(raw_file_name)
        file_id = f"{attachment_id}_{safe_name}"
        attachments.store_file(order_id, file_id, body)
        return Response(
            {
                "id": file_id,
                "name": f"{ref_prefix}_{attachment_id[:6]}_{safe_name}",
                "mimeType": validation["normalizedType"],
                "size": len(body),
                "folderId": order_id,
            }
        )

    def get(self, request):
        order_id = str(request.query_params.get("orderId") or "").strip()
        attachment_id = str(request.query_params.get("attachmentId") or "").strip()
        if not order_id or not attachment_id:
            return Response(
                {
                    "error": "Bad Request",
                    "message": "orderId and attachmentId query parameters are required.",
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        _, err = attachments.authorize_order(request.user, order_id, "read")
        if err is not None:
            return err

        doc, err = attachments.read_attachment_doc(request.user, order_id, attachment_id)
        if err is not None:
            return err
        if not doc["exists"]:
            return Response(
                {
                    "error": "Not Found",
                    "message": "Attachment record not found for this requisition.",
                },
                status=status.HTTP_404_NOT_FOUND,
            )

        att = doc["data"] or {}
        file_id = str(att.get("driveFileId") or "")
        if not file_id:
            return Response(
                {
                    "error": "Missing Stored File Reference",
                    "message": "This attachment record does not reference a stored file ID.",
                },
                status=status.HTTP_404_NOT_FOUND,
            )
        try:
            path = attachments.file_path(order_id, file_id)
        except ValueError:
            path = None
        if path is None or not path.is_file():
            return Response(
                {
                    "error": "Stored File Not Found",
                    "message": "The stored file for this attachment is missing.",
                },
                status=status.HTTP_404_NOT_FOUND,
            )

        mode = str(request.query_params.get("mode") or "preview")
        content_type = str(att.get("fileType") or "application/octet-stream")
        file_name = str(att.get("fileName") or "tech-pack-document")
        response = FileResponse(path.open("rb"), content_type=content_type)
        response["Content-Disposition"] = attachments.build_content_disposition(
            mode, file_name
        )
        response["Cache-Control"] = "private, max-age=300"
        response["X-Content-Type-Options"] = "nosniff"
        response["Content-Length"] = str(path.stat().st_size)
        return response

    def delete(self, request):
        order_id = str(request.query_params.get("orderId") or "").strip()
        attachment_id = str(request.query_params.get("attachmentId") or "").strip()
        explicit_file_id = str(request.query_params.get("driveFileId") or "").strip()

        if not order_id or (not attachment_id and not explicit_file_id):
            return Response(
                {
                    "error": "Bad Request",
                    "message": "orderId and attachmentId query parameters are required.",
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        _, err = attachments.authorize_order(request.user, order_id, "modify")
        if err is not None:
            return err

        target = explicit_file_id
        if attachment_id:
            try:
                doc = service.read_doc(
                    request.user, f"orders/{order_id}/attachments/{attachment_id}"
                )
                if doc["exists"]:
                    target = str((doc["data"] or {}).get("driveFileId") or target or "")
            except StoreError:
                pass  # legacy behaviour: fall back to the explicit id

        if target:
            try:
                path = attachments.file_path(order_id, target)
            except ValueError:
                path = None
            if path is not None and path.is_file():
                path.unlink()

        return Response({"success": True, "deletedDriveFileId": target or None})
