"""
Unified API error responses.

Legacy serverless endpoints answered with ``{"error": ..., "message": ...}``;
Firebase Auth failures carried a ``code`` (e.g. ``auth/invalid-credential``).
The frontend shim reads these shapes, so both are produced here.
"""
from __future__ import annotations

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.http import Http404
from rest_framework import status
from rest_framework.exceptions import AuthenticationFailed, NotAuthenticated
from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_exception_handler


def _code_for(exc) -> str:
    explicit = getattr(exc, "code", None)
    if isinstance(explicit, str):
        return explicit
    if isinstance(exc, (NotAuthenticated, AuthenticationFailed)):
        # Firestore reports unauthenticated reads/writes as permission-denied
        # (the pre-sign-in connectivity probe relies on this exact code).
        return "permission-denied"
    if isinstance(exc, Http404):
        return "not-found"
    if isinstance(exc, DjangoPermissionDenied):
        return "permission-denied"
    default_code = getattr(exc, "default_code", None)
    return default_code or "error"


def api_exception_handler(exc, context):
    """
    DRF exception handler producing:
      * ``{code, message}`` for AuthCodeError-style failures (Firebase codes)
      * ``{code, error, message}`` for everything else (legacy shape)
    """
    if isinstance(exc, Http404):
        exc = _wrap(exc, "not-found", "Not Found", status.HTTP_404_NOT_FOUND)
    elif isinstance(exc, DjangoPermissionDenied):
        exc = _wrap(exc, "permission-denied", "Forbidden", status.HTTP_403_FORBIDDEN)

    response = drf_exception_handler(exc, context)
    if response is None:
        # Non-DRF exception: let Django's 500 handling take over.
        raise exc

    detail = response.data
    message = None
    if isinstance(detail, dict) and "detail" in detail:
        message = str(detail["detail"])
    elif isinstance(detail, list) and detail:
        message = str(detail[0])
    elif isinstance(detail, str):
        message = detail

    code = _code_for(exc)
    # AuthCodeError-style exceptions already expose a legacy Firebase code.
    payload = {"code": code, "message": message or "Request failed."}
    if not code.startswith("auth/"):
        payload["error"] = _title_for(response.status_code, code)
    response.data = payload
    return response


def _wrap(exc, code, message, status_code):
    from rest_framework.exceptions import APIException

    wrapped = APIException(detail=message, code=code)
    wrapped.code = code
    wrapped.status_code = status_code
    return wrapped


def _title_for(status_code: int, code: str) -> str:
    return {
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        409: "Conflict",
        429: "Too Many Requests",
        500: "Internal Server Error",
        501: "Not Supported on Starter Tier",
        503: "Service Unavailable",
    }.get(status_code, "Error")
