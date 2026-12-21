"""
Firestore-compatible document API endpoints.

These reproduce the exact API surface the frontend's Firestore shim calls:

* ``POST /api/fs/query``         — getDocs / query(collection, where, orderBy)
* ``GET  /api/fs/doc``           — getDoc / getDocFromServer
* ``PUT  /api/fs/doc``           — setDoc (``merge`` supported)
* ``PATCH /api/fs/doc``          — updateDoc (``deleteKeys`` = deleteField())
* ``DELETE /api/fs/doc``         — deleteDoc (idempotent)
* ``POST /api/fs/batch``         — writeBatch().commit()
* ``POST /api/fs/transaction``   — runTransaction() with optimistic retry
* ``POST /api/fs/count``         — getCountFromServer()
* ``GET  /api/fs/stream``        — multiplexed realtime change stream (SSE)
"""
from __future__ import annotations

from django.http import StreamingHttpResponse
from rest_framework import renderers
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from . import service
from .stream import stream_events


def _body(request) -> dict:
    """
    The JSON request body as an object.

    A truthy non-object body (string, array, number) is a Firestore-style
    ``invalid-argument`` 400 instead of an ``AttributeError`` 500 from
    ``body.get(...)``; falsy bodies (missing, ``null``, ``[]``) stay empty,
    matching the legacy ``request.data or {}`` contract.
    """
    body = request.data or {}
    if not isinstance(body, dict):
        raise service.invalid("Request body must be a JSON object.")
    return body


class EventStreamRenderer(renderers.BaseRenderer):
    """Lets real SSE clients (``Accept: text/event-stream``) pass DRF's
    content negotiation — the stream itself is written by the view as a
    ``StreamingHttpResponse`` and is never rendered through this class."""

    media_type = "text/event-stream"
    format = "eventstream"
    charset = "utf-8"

    def render(self, data, renderer_context=None):  # pragma: no cover - unused
        return b""


class QueryView(APIView):
    """POST {collection, where?, orderBy?, limit?} -> {docs: [...], cursor}"""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        body = _body(request)
        docs, cursor = service.query_docs_page(
            request.user,
            body.get("collection") or "",
            body.get("where"),
            body.get("orderBy"),
            body.get("limit"),
        )
        return Response({"docs": docs, "cursor": cursor})


class CountView(APIView):
    """POST {collection, where?} -> {count: n}"""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        body = _body(request)
        count = service.count_docs(request.user, body.get("collection") or "", body.get("where"))
        return Response({"count": count})


class DocView(APIView):
    """Single-document reads and writes (getDoc / setDoc / updateDoc / deleteDoc)."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        path = request.query_params.get("path") or ""
        return Response(service.read_doc(request.user, path))

    def put(self, request):
        body = _body(request)
        result = service.set_doc(
            request.user,
            body.get("path") or "",
            body.get("data"),
            bool(body.get("merge")),
            body.get("deleteKeys"),
        )
        return Response(result)

    def patch(self, request):
        body = _body(request)
        result = service.update_doc(
            request.user, body.get("path") or "", body.get("data"), body.get("deleteKeys")
        )
        return Response(result)

    def delete(self, request):
        path = request.query_params.get("path") or ""
        return Response(service.delete_doc(request.user, path))


class BatchView(APIView):
    """POST {ops: [{op, path, data?, merge?, deleteKeys?}]} -> {writes: n}"""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        body = _body(request)
        return Response(service.commit_batch(request.user, body.get("ops") or []))


class TransactionView(APIView):
    """
    POST {reads: [{path, version}], ops: [...]} -> {writes: n}

    409 {code: 'aborted'} when any read document changed since the client
    observed it — the shim re-runs the transaction function, mirroring
    Firestore's retry loop.
    """

    permission_classes = [IsAuthenticated]

    def post(self, request):
        body = _body(request)
        return Response(
            service.commit_transaction(request.user, body.get("reads") or [], body.get("ops") or [])
        )


class StreamView(APIView):
    """GET ?cursor=N — SSE stream of document changes visible to the caller."""

    permission_classes = [IsAuthenticated]
    # Standard EventSource clients send `Accept: text/event-stream`; without
    # a matching renderer DRF answers 406 before the view runs.
    renderer_classes = [renderers.JSONRenderer, EventStreamRenderer]

    def get(self, request):
        raw_cursor = request.query_params.get("cursor") or ""
        try:
            cursor = int(raw_cursor) if raw_cursor else None
        except ValueError:
            cursor = None

        response = StreamingHttpResponse(
            stream_events(request.user, cursor),
            content_type="text/event-stream",
        )
        response["Cache-Control"] = "no-cache"
        response["X-Accel-Buffering"] = "no"
        return response
