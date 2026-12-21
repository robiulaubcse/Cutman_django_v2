"""
Document API service layer.

One code path for every mutation and read: single-doc CRUD, batched writes
and transactions all flow through here so that authorization (a faithful
port of firestore.rules), relationship resolution, version bumping and
change logging are always applied together — inside one database
transaction per request.
"""
from __future__ import annotations

from typing import Optional

from django.db import transaction

from accounts import rules as R

from . import authorization as A
from .models import ChangeLog
from .registry import (
    COLLECTIONS,
    CollectionSpec,
    PathError,
    collection_path_of,
    doc_path_of,
    parse_collection_path,
    parse_doc_path,
)
from .stores import StoreError, get_store

# Firestore-style error helpers -------------------------------------------------
def denied() -> StoreError:
    return StoreError("permission-denied", "Missing or insufficient permissions.", 403)


def not_found(path: str) -> StoreError:
    return StoreError("not-found", f"No document to update: {path}", 404)


def invalid(message: str) -> StoreError:
    return StoreError("invalid-argument", message, 400)


# Change log -------------------------------------------------------------------
def log_change(spec: CollectionSpec, doc_id: str, parent_id: Optional[str], op: str) -> None:
    ChangeLog.objects.create(
        collection=spec.key,
        path=doc_path_of(spec, doc_id, parent_id),
        doc_id=doc_id,
        parent_id=parent_id or "",
        op=op,
    )


# Parents ----------------------------------------------------------------------
def load_parent(spec: CollectionSpec, parent_id: Optional[str]) -> Optional[dict]:
    """Parent document data for subcollection rules (None when absent)."""
    if not spec.is_subcollection or not parent_id:
        return None
    parent_spec = COLLECTIONS[spec.parent_key]
    store = get_store(parent_spec)
    instance = store.fetch(parent_id, None)
    return store.get_data(instance)


def _version_token(instance) -> Optional[str]:
    if instance is None:
        return None
    if hasattr(instance, "version"):
        return str(instance.version)
    updated = getattr(instance, "updated_at", None)
    return updated.isoformat() if updated is not None else None


def _bump_version(instance) -> None:
    if instance is not None and hasattr(instance, "version"):
        instance.version = (instance.version or 0) + 1


# Document merge ---------------------------------------------------------------
def merge_doc(old: Optional[dict], patch: Optional[dict], delete_keys: Optional[list]) -> dict:
    """apply() semantics: overlay patch keys, remove deleteField() keys."""
    new = dict(old or {})
    for key, value in (patch or {}).items():
        new[key] = value
    for key in delete_keys or []:
        new.pop(key, None)
    return new


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------
def current_cursor() -> int:
    """
    Change-log high-water mark used as the *floor* for realtime streams.

    It is captured **before** a read executes, so the read is guaranteed to
    reflect every change with ``seq <= cursor``: the client can therefore
    ignore stream events at or below the cursor it observed with the read and
    still converge on the exact server state (see ``dataapi.stream``).
    """
    from .models import ChangeLog

    return ChangeLog.objects.order_by("-id").values_list("id", flat=True).first() or 0


def read_doc(user, path: str) -> dict:
    """
    getDoc/getDocFromServer: ``{id, exists, data, version, cursor}``.

    ``version`` feeds the optimistic-concurrency check of the transaction API
    (``reads: [{path, version}]``); ``cursor`` is the realtime floor described
    in :func:`current_cursor`.
    """
    cursor = current_cursor()
    try:
        spec, doc_id, parent_id = parse_doc_path(path)
    except PathError as exc:
        raise invalid(str(exc)) from exc

    store = get_store(spec)
    instance = store.fetch(doc_id, parent_id)
    data = store.get_data(instance)
    parent = load_parent(spec, parent_id) if data is None or spec.is_subcollection else None

    if not A.can_read(user, spec.key, doc_id, data, parent):
        raise denied()

    if data is None:
        return {"id": doc_id, "exists": False, "data": None, "version": _version_token(instance), "cursor": cursor}
    return {"id": doc_id, "exists": True, "data": data, "version": _version_token(instance), "cursor": cursor}


def _sort_key(field: str, direction: str):
    """Build a Python sort key emulating Firestore ordering semantics."""

    def key(doc: dict):
        value = doc.get("data", {}).get(field)
        if value is None:
            rank = 0  # nulls/missing first when ascending
            token = 0
        elif isinstance(value, bool):
            rank, token = 1, int(value)
        elif isinstance(value, (int, float)):
            rank, token = 2, value
        elif isinstance(value, str):
            rank, token = 3, value
        else:
            rank, token = 4, str(value)
        # For descending, reverse=True flips the whole tuple (nulls last).
        return (rank, token)

    return key


def query_docs(
    user,
    collection_path: str,
    wheres: Optional[list] = None,
    order_by: Optional[list] = None,
    limit: Optional[int] = None,
) -> list[dict]:
    """getDocs/query: server-filtered, rule-filtered, ordered documents."""
    return query_docs_page(user, collection_path, wheres, order_by, limit)[0]


def query_docs_page(
    user,
    collection_path: str,
    wheres: Optional[list] = None,
    order_by: Optional[list] = None,
    limit: Optional[int] = None,
) -> tuple[list[dict], int]:
    """
    Like :func:`query_docs` but also returns the realtime ``cursor``.

    The cursor is read *before* the query executes so every change at or below
    it is already reflected in the returned documents — the client uses it as
    the floor for stream events (see ``dataapi.stream``).
    """
    cursor = current_cursor()
    docs = _query_docs_at(user, collection_path, wheres, order_by, limit)
    return docs, cursor


def _query_docs_at(
    user,
    collection_path: str,
    wheres: Optional[list] = None,
    order_by: Optional[list] = None,
    limit: Optional[int] = None,
) -> list[dict]:
    try:
        spec, parent_id = parse_collection_path(collection_path)
    except PathError as exc:
        raise invalid(str(exc)) from exc

    store = get_store(spec)
    qs = store.base_queryset(parent_id)

    for clause in wheres or []:
        if not isinstance(clause, (list, tuple)) or len(clause) != 3:
            raise invalid("where() clauses must be [field, op, value].")
        field, op, value = clause
        if op == "==":
            qs = qs.filter(**{f"data__{field}": value})
        elif op == "in":
            if not isinstance(value, (list, tuple)):
                raise invalid("The 'in' operator requires an array value.")
            qs = qs.filter(**{f"data__{field}__in": list(value)})
        else:
            raise invalid(f"Unsupported query operator: {op!r}")

    parent = load_parent(spec, parent_id) if spec.is_subcollection else None

    docs: list[dict] = []
    for instance in qs:
        doc_id = store.doc_id_of(instance)
        data = store.get_data(instance)
        if data is None:
            continue
        envelope = store.serialize(instance, doc_id)
        if not A.can_read(user, spec.key, doc_id, data, parent):
            continue
        docs.append(envelope)

    # Firestore ordering: null/missing first ascending; multi-key, stable.
    for field, direction in reversed(order_by or []):
        docs.sort(key=_sort_key(field, direction), reverse=(str(direction).lower() == "desc"))

    if limit is not None:
        docs = docs[: int(limit)]
    return docs


def count_docs(user, collection_path: str, wheres: Optional[list] = None) -> int:
    """getCountFromServer: count of documents the caller may read."""
    return len(query_docs(user, collection_path, wheres, None, None))


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------
def set_doc(user, path: str, data: Optional[dict], merge: bool = False,
            delete_keys: Optional[list] = None) -> dict:
    """setDoc (with or without {merge:true})."""
    try:
        spec, doc_id, parent_id = parse_doc_path(path)
    except PathError as exc:
        raise invalid(str(exc)) from exc

    store = get_store(spec)
    with transaction.atomic():
        instance = store.fetch(doc_id, parent_id, for_update=True)
        old = store.get_data(instance)

        if merge and old is not None:
            new = merge_doc(old, data, delete_keys)
        else:
            new = dict(data or {})
            for key in delete_keys or []:
                new.pop(key, None)

        parent = load_parent(spec, parent_id) if spec.is_subcollection else None
        if old is None:
            if not A.can_create(user, spec.key, doc_id, new, parent_id, parent):
                raise denied()
        else:
            if not A.can_update(user, spec.key, doc_id, old, new, parent):
                raise denied()

        if instance is None or not store.doc_exists(instance):
            instance = store.build(doc_id, parent_id, new)
        else:
            store.apply(instance, new)
        _bump_version(instance)
        instance.save()
        log_change(spec, doc_id, parent_id, "created" if old is None else "updated")

    return {"id": doc_id, "exists": True}


def update_doc(user, path: str, patch: Optional[dict],
               delete_keys: Optional[list] = None) -> dict:
    """updateDoc: the document must already exist."""
    try:
        spec, doc_id, parent_id = parse_doc_path(path)
    except PathError as exc:
        raise invalid(str(exc)) from exc

    store = get_store(spec)
    with transaction.atomic():
        instance = store.fetch(doc_id, parent_id, for_update=True)
        old = store.get_data(instance)
        if old is None:
            raise not_found(path)

        new = merge_doc(old, patch, delete_keys)
        parent = load_parent(spec, parent_id) if spec.is_subcollection else None
        if not A.can_update(user, spec.key, doc_id, old, new, parent):
            raise denied()

        store.apply(instance, new)
        _bump_version(instance)
        instance.save()
        log_change(spec, doc_id, parent_id, "updated")

    return {"id": doc_id, "exists": True}


def delete_doc(user, path: str) -> dict:
    """deleteDoc: idempotent (deleting a missing document succeeds)."""
    try:
        spec, doc_id, parent_id = parse_doc_path(path)
    except PathError as exc:
        raise invalid(str(exc)) from exc

    store = get_store(spec)
    with transaction.atomic():
        instance = store.fetch(doc_id, parent_id, for_update=True)
        old = store.get_data(instance)
        if old is None:
            # Firestore deleteDoc on a non-existent document is a no-op.
            return {"id": doc_id, "success": True}

        parent = load_parent(spec, parent_id) if spec.is_subcollection else None
        if not A.can_delete(user, spec.key, doc_id, old, parent):
            raise denied()

        store.delete_instance(instance)
        log_change(spec, doc_id, parent_id, "deleted")

    return {"id": doc_id, "success": True}


# ---------------------------------------------------------------------------
# Batched writes (writeBatch)
# ---------------------------------------------------------------------------
def apply_write_op(user, op: dict) -> None:
    """Apply one batch/transaction write op through the shared path."""
    if not isinstance(op, dict):
        raise invalid("Each write must be an object with 'op' and 'path'.")
    kind = op.get("op")
    path = op.get("path")
    if not path:
        raise invalid("Each write requires a 'path'.")
    if kind == "set":
        set_doc(user, path, op.get("data"), bool(op.get("merge")), op.get("deleteKeys"))
    elif kind == "update":
        update_doc(user, path, op.get("data"), op.get("deleteKeys"))
    elif kind == "delete":
        delete_doc(user, path)
    else:
        raise invalid(f"Unknown write operation: {kind!r}")


def commit_batch(user, ops: list[dict]) -> dict:
    """writeBatch().commit() — atomic; any failure rolls back everything."""
    if not isinstance(ops, list):
        raise invalid("writes must be an array.")
    with transaction.atomic():
        for op in ops:
            apply_write_op(user, op)
    return {"writes": len(ops)}


def commit_transaction(user, reads: list[dict], ops: list[dict]) -> dict:
    """
    runTransaction() commit: optimistic concurrency.

    ``reads`` carries ``{path, version}`` captured by the client while its
    transaction function ran; if any read document changed since then the
    request fails with HTTP 409 (``aborted``) and the client re-runs the
    whole transaction function — mirroring Firestore's retry loop.
    """
    if not isinstance(reads, list) or not isinstance(ops, list):
        raise invalid("reads and writes must be arrays.")

    with transaction.atomic():
        # 1. Lock + verify every document the client read.
        for entry in reads:
            if not isinstance(entry, dict):
                raise invalid("Each read must be an object with 'path' and 'version'.")
            path = entry.get("path")
            expected = entry.get("version")
            try:
                spec, doc_id, parent_id = parse_doc_path(path)
            except PathError as exc:
                raise invalid(str(exc)) from exc
            store = get_store(spec)
            instance = store.fetch(doc_id, parent_id, for_update=True)
            data = store.get_data(instance)
            parent = load_parent(spec, parent_id) if data is None or spec.is_subcollection else None
            # Rules apply to transaction reads just as they do to getDoc:
            # check before the version compare so a denied caller cannot use
            # 409-vs-403 as an existence/version oracle.
            if not A.can_read(user, spec.key, doc_id, data, parent):
                raise denied()
            current = _version_token(instance)
            if current != expected:
                raise StoreError(
                    "aborted",
                    "The transaction was aborted because the document changed "
                    "while the transaction was in flight. Please retry.",
                    409,
                )
        # 2. Apply the writes (each individually authorized).
        for op in ops:
            apply_write_op(user, op)

    return {"writes": len(ops)}
