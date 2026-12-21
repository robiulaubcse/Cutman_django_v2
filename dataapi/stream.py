"""
Realtime change stream (SSE) backing the frontend's ``onSnapshot`` shim.

Design
------
* One connection per browser tab multiplexes **every** collection the caller
  may read — the shim routes events to its local subscriptions and evaluates
  query constraints client-side (exactly like the Firestore SDK cache).
* The stream is driven by ``fs_change_log`` rows (monotonic integer cursor),
  so creations, updates **and** deletions are all observable; clients resume
  with ``?cursor=N`` after a reconnect without missing or duplicating events.
* Events carry the full document when the caller may read it, and an
  empty ``removed`` marker otherwise (stale caches are pruned; unknown ids
  are ignored by the shim). Every event also carries ``seq`` (its
  change-log id): reads return the ``cursor`` they were served at, so the
  shim drops events it has already observed (``seq <= cursor``) instead of
  overwriting fresher state — see ``dataapi.service.current_cursor``.
* A ``hello`` event announces the cursor **before** the client runs its
  initial queries, closing the subscribe/query race; ``: ping`` heartbeats
  keep intermediaries from closing the idle connection.
"""
from __future__ import annotations

import json
import time
from typing import Optional

from django.db import close_old_connections, connection
from django.db.utils import OperationalError

from . import authorization as A
from .models import ChangeLog
from .registry import COLLECTIONS, PathError, parse_doc_path
from .service import load_parent
from .stores import get_store

POLL_INTERVAL_SECONDS = 0.5
HEARTBEAT_SECONDS = 15.0
MAX_BATCH = 500


def _sse(event: str, payload: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"


def _current_max_id() -> int:
    return ChangeLog.objects.order_by("-id").values_list("id", flat).first() or 0


def _fetch_many(spec, entries: list[ChangeLog]) -> dict[str, object]:
    """Bulk-load the current instances for a batch of change entries."""
    store = get_store(spec)
    ids = {e.doc_id for e in entries}
    if not ids:
        return {}
    if spec.key == "attachments":
        found: dict[str, object] = {}
        for instance in store.model.objects.filter(attachment_id__in=ids):
            parent_id = str((instance.data or {}).get("associatedRequisitionId") or "")
            found[f"{parent_id}/{instance.attachment_id}"] = instance
        return found
    return {
        str(instance.pk): instance
        for instance in store.model.objects.filter(pk__in=ids)
    }


def _build_events(user, changes: list[ChangeLog]) -> list[dict]:
    """Resolve change entries into client events (bulk-loaded per collection)."""
    by_key: dict[str, list[ChangeLog]] = {}
    for change in changes:
        by_key.setdefault(change.collection, []).append(change)

    events: list[dict] = []
    for key, entries in by_key.items():
        spec = COLLECTIONS.get(key)
        if spec is None:
            continue
        instances = _fetch_many(spec, entries)

        # Parent documents for subcollection rules (attachments).
        parents: dict[str, Optional[dict]] = {}
        if spec.is_subcollection:
            parent_ids = {e.parent_id for e in entries if e.parent_id}
            if parent_ids:
                from .registry import COLLECTIONS as _C

                parent_spec = _C[spec.parent_key]
                parent_store = get_store(parent_spec)
                parents = {
                    str(inst.pk): parent_store.get_data(inst)
                    for inst in parent_store.model.objects.filter(pk__in=parent_ids)
                }

        for entry in entries:
            instance = instances.get(entry.doc_id)
            if spec.key == "attachments":
                instance = instances.get(f"{entry.parent_id}/{entry.doc_id}")
            data = None
            if instance is not None:
                store = get_store(spec)
                data = store.get_data(instance)
            parent = parents.get(entry.parent_id) if spec.is_subcollection else None
            visible = data is not None and A.can_read(user, spec.key, entry.doc_id, data, parent)
            if visible:
                events.append(
                    {
                        "path": entry.path,
                        "id": entry.doc_id,
                        "type": "modified",
                        "data": data,
                        "seq": entry.id,
                    }
                )
            else:
                events.append({"path": entry.path, "id": entry.doc_id, "type": "removed", "seq": entry.id})
    return events


def stream_events(user, cursor: Optional[int]):
    """Generator yielding SSE frames (run inside a StreamingHttpResponse)."""
    close_old_connections()
    try:
        last_id = cursor if cursor is not None else _current_max_id()
        yield _sse("hello", {"cursor": last_id})
        last_ping = time.monotonic()
        idle_since = time.monotonic()

        while True:
            try:
                changes = list(
                    ChangeLog.objects.filter(id__gt=last_id).order_by("id")[:MAX_BATCH]
                )
            except OperationalError:
                # Transient connection loss: reconnect lazily and keep going.
                close_old_connections()
                time.sleep(POLL_INTERVAL_SECONDS)
                continue

            if changes:
                for event in _build_events(user, changes):
                    yield _sse("change", event)
                last_id = changes[-1].id
                last_ping = time.monotonic()
                idle_since = time.monotonic()
                continue

            now = time.monotonic()
            if now - last_ping >= HEARTBEAT_SECONDS:
                yield ": ping\n\n"
                last_ping = now
            if now - idle_since >= 600:
                # Ten minutes with no traffic: close; the shim reconnects
                # with its cursor and re-syncs (cheap, idempotent).
                return
            time.sleep(POLL_INTERVAL_SECONDS)
    except GeneratorExit:
        raise
    finally:
        try:
            close_old_connections()
        except Exception:  # pragma: no cover - best effort cleanup
            pass
