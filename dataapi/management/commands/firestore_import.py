"""
Management command: ``firestore_import``.

Loads a JSONL dump produced by ``scripts/export-firestore.ts`` (the legacy
Firebase production project) into the Django document store. Documents flow
through the same ``dataapi.stores`` the document API uses, so derived
columns, relationship FKs, profile extraction and the realtime change log
behave exactly as if the documents had been written through the API.

Record format (one JSON object per line)::

    {"type": "meta", "version": 1, ...}
    {"type": "user", "uid": ..., "email": ..., "disabled": false,
     "passwordHash": "scrypt$...", "passwordSalt": "..."}
    {"type": "doc", "path": "orders/abc", "data": {...}}
    {"type": "doc", "path": "orders/abc/attachments/xyz", "data": {...}}

Import order: credential records first, then top-level documents, then
subcollections — so every ``users/{uid}`` profile attaches to a real account
and every attachment resolves its parent FK.

Safety properties:

* **Idempotent** — a document whose stored data already equals the dump is
  skipped (no write, no change-log row), so re-running an interrupted
  migration is safe.
* **Credentials are never deleted** — ``--prune`` only clears profile
  documents (the ``deleteDoc(users/{uid})`` semantics) and documents of
  collections that the dump actually covered.
* **Passwords** default to Django's *unusable* marker; ``--passwords
  firebase`` carries the Identity-Toolkit SCRYPT hash over verbatim (verified
  by ``accounts.hashers.FirebaseScryptPasswordHasher``).
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterator

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from accounts.models import User
from dataapi import service
from dataapi.registry import COLLECTIONS, PathError, doc_path_of, parse_doc_path
from dataapi.stores import get_store

# Stat keys rendered in the summary, in display order.
_STAT_KEYS = ("created", "updated", "skipped", "kept", "deleted")


class Command(BaseCommand):
    help = (
        "Import a JSONL Firestore dump (produced by scripts/export-firestore.ts) "
        "into the document store."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--file",
            action="append",
            required=True,
            dest="files",
            metavar="PATH",
            help="JSONL dump to import (repeatable).",
        )
        parser.add_argument(
            "--collections",
            default=None,
            metavar="KEYS",
            help=(
                "Comma-separated registry keys to import (default: all), e.g. "
                "'orders,attachments,users'. Applies to documents and user records."
            ),
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report what would change without writing anything.",
        )
        parser.add_argument(
            "--skip-existing",
            action="store_true",
            help="Never overwrite documents that already exist locally.",
        )
        parser.add_argument(
            "--prune",
            action="store_true",
            help=(
                "Delete local documents of dump-covered collections that are absent "
                "from the dump. Coverage comes from the exporter's meta record "
                "(its 'collections' list); dumps without one fall back to "
                "collections that carried at least one document. Credential rows "
                "are never deleted; only their profile documents are cleared."
            ),
        )
        parser.add_argument(
            "--no-changelog",
            action="store_true",
            help="Do not append ChangeLog rows for imported documents.",
        )
        parser.add_argument(
            "--passwords",
            choices=("unusable", "firebase"),
            default="unusable",
            help=(
                "Credential rows get an unusable password marker (default) or the "
                "Firebase scrypt hash carried over verbatim (login-compatible via "
                "accounts.hashers.FirebaseScryptPasswordHasher)."
            ),
        )
        parser.add_argument(
            "--skip-invalid",
            action="store_true",
            help="Skip malformed records instead of aborting.",
        )
        parser.add_argument(
            "--batch-size",
            type=int,
            default=500,
            metavar="N",
            help="Documents per transaction (default: 500).",
        )

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------
    def handle(self, *args, **options):
        files = [Path(p) for p in options["files"]]
        missing = [str(p) for p in files if not p.is_file()]
        if missing:
            raise CommandError(f"Dump file(s) not found: {', '.join(missing)}")

        self.options = options
        self.allowed: set[str] | None = None
        if options["collections"]:
            self.allowed = {k.strip() for k in options["collections"].split(",") if k.strip()}
            unknown = self.allowed - set(COLLECTIONS)
            if unknown:
                raise CommandError(
                    f"Unknown collection key(s): {', '.join(sorted(unknown))}. "
                    f"Known keys: {', '.join(COLLECTIONS)}."
                )

        self.stats: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.warnings: list[str] = []
        self.invalid = 0
        self.unregistered = 0
        self.meta_records = 0
        # Collections the dump declares complete (exporter meta record) — the
        # precise --prune coverage signal; None = no declaration in any file.
        self.covered: set[str] | None = None
        # Full paths seen in the dump, per registry key — the prune allow-list.
        self._seen: dict[str, set[str]] = defaultdict(set)

        # Single parse pass (malformed records are reported exactly once),
        # then import in dependency order: credentials first, top-level
        # documents next, subcollections last — so every users/{uid} profile
        # attaches to a real account and every attachment resolves its parent.
        user_records: list[tuple[Path, int, dict[str, Any]]] = []
        top_level: list[tuple] = []
        subcollections: list[tuple] = []
        for path in files:
            for lineno, record in self._records(path):
                kind = record.get("type")
                if kind == "user":
                    user_records.append((path, lineno, record))
                elif kind == "meta":
                    self.meta_records += 1
                    self._absorb_meta(record)
                elif kind == "doc":
                    parsed = self._doc_record(path, lineno, record)
                    if parsed is not None:
                        (subcollections if parsed[0].is_subcollection else top_level).append(parsed)
                else:
                    self._bad(path, lineno, f"unknown record type {kind!r}")

        for path, lineno, record in user_records:
            self._import_user(path, lineno, record)
        self._import_docs(top_level)
        self._import_docs(subcollections)

        if options["prune"] and not options["dry_run"]:
            self._prune()

        self._report()

    # ------------------------------------------------------------------
    # Record parsing
    # ------------------------------------------------------------------
    def _records(self, path: Path) -> Iterator[tuple[int, dict[str, Any]]]:
        with path.open("r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    self._bad(path, lineno, f"invalid JSON: {exc}")
                    continue
                if not isinstance(record, dict) or "type" not in record:
                    self._bad(path, lineno, "record must be an object with a 'type' field")
                    continue
                yield lineno, record

    def _doc_record(
        self, path: Path, lineno: int, record: dict[str, Any]
    ) -> tuple | None:
        raw_path = record.get("path")
        data = record.get("data")
        if not isinstance(raw_path, str) or not raw_path:
            self._bad(path, lineno, "doc record without a 'path'")
            return None
        if not isinstance(data, dict):
            self._bad(path, lineno, f"{raw_path}: 'data' must be a JSON object")
            return None
        try:
            spec, doc_id, parent_id = parse_doc_path(raw_path)
        except PathError as exc:
            # The exporter walks every root collection of the legacy project;
            # collections this backend does not serve are reported, not fatal.
            self.unregistered += 1
            self._warn(f"{path.name}:{lineno}: {exc} — skipped (not a registered collection)")
            return None
        if self.allowed is not None and spec.key not in self.allowed:
            return None  # filtered out on purpose: not a skip
        return spec, doc_id, parent_id, data, raw_path

    def _bad(self, path: Path, lineno: int, message: str) -> None:
        text = f"{path.name}:{lineno}: {message}"
        if self.options["skip_invalid"]:
            self.invalid += 1
            self._warn(f"{text} — skipped")
            return
        raise CommandError(f"{text} (pass --skip-invalid to skip malformed records)")

    def _warn(self, message: str) -> None:
        self.warnings.append(message)

    def _absorb_meta(self, record: dict[str, Any]) -> None:
        """Collect the exporter's declared collection coverage for --prune."""
        declared = record.get("collections")
        if not isinstance(declared, list):
            return
        known = {str(name) for name in declared if str(name) in COLLECTIONS}
        self.covered = (self.covered or set()) | known

    # ------------------------------------------------------------------
    # Users (Firebase Auth credential rows)
    # ------------------------------------------------------------------
    def _import_user(self, path: Path, lineno: int, record: dict[str, Any]) -> None:
        uid = str(record.get("uid") or "").strip()
        stat = self.stats["users (credentials)"]
        if not uid:
            self._bad(path, lineno, "user record without a 'uid'")
            return
        if self.allowed is not None and "users" not in self.allowed:
            return

        email_raw = str(record.get("email") or "").strip()
        disabled = bool(record.get("disabled"))
        pwd_hash = record.get("passwordHash")
        carry_hash = (
            self.options["passwords"] == "firebase"
            and isinstance(pwd_hash, str)
            and pwd_hash.startswith("scrypt$")
            and pwd_hash.count("$") >= 5
        )

        user = User.objects.filter(uid=uid).first()
        if user is None:
            email = self._free_email(email_raw, uid)
            if email is None:
                stat["skipped"] += 1
                self._warn(f"{path.name}:{lineno}: user {uid}: no free email candidate — skipped")
                return
            if self.options["dry_run"]:
                stat["created"] += 1
                return
            user = User(uid=uid, email=email)
            user.is_active = not disabled
            if carry_hash:
                user.password = pwd_hash
            else:
                user.set_unusable_password()
            user.save()
            stat["created"] += 1
            return

        # Existing row (re-run of this migration, or an account registered
        # before the import): refresh mutable fields, never clobber a working
        # password with the exported one.
        changed = False
        should_be_active = not disabled
        if user.is_active != should_be_active:
            user.is_active = should_be_active
            changed = True
        if carry_hash and not user.has_usable_password():
            user.password = pwd_hash
            changed = True
        if email_raw and user.email.lower() != email_raw.lower():
            taken = User.objects.filter(email__iexact=email_raw).exclude(uid=uid).exists()
            if not taken:
                user.email = email_raw
                changed = True
            else:
                self._warn(f"{path.name}:{lineno}: user {uid}: source email {email_raw!r} belongs to another account — kept {user.email!r}")
        if self.options["dry_run"]:
            stat["updated" if changed else "skipped"] += 1
            return
        if changed:
            user.save()
            stat["updated"] += 1
        else:
            stat["skipped"] += 1

    @staticmethod
    def _free_email(email_raw: str, uid: str) -> str | None:
        """An address for a new credential row (mirrors UserStore.build)."""
        candidates = [email_raw] if email_raw else []
        candidates.append(f"{uid}@local.app")
        candidates.append(f"{uid}@profile.local.app")
        for candidate in candidates:
            if not User.objects.filter(email__iexact=candidate).exists():
                return candidate
        return None

    # ------------------------------------------------------------------
    # Documents
    # ------------------------------------------------------------------
    def _import_docs(self, records: list[tuple]) -> None:
        if not records:
            return
        batch_size = max(1, int(self.options["batch_size"]))
        dry = self.options["dry_run"]
        for start in range(0, len(records), batch_size):
            chunk = records[start : start + batch_size]
            if dry:
                for record in chunk:
                    self._write_doc(*record)
            else:
                with transaction.atomic():
                    for record in chunk:
                        self._write_doc(*record)

    def _write_doc(self, spec, doc_id: str, parent_id: str | None, data: dict, raw_path: str) -> None:
        self._seen[spec.key].add(raw_path)
        stat = self.stats[spec.key]
        store = get_store(spec)
        instance = store.fetch(doc_id, parent_id)
        old = store.get_data(instance)

        if old is not None and old == data:
            stat["skipped"] += 1  # identical: idempotent re-run, no write
            return
        if old is not None and self.options["skip_existing"]:
            stat["kept"] += 1  # local copy wins under --skip-existing
            return

        creating = old is None
        if creating:
            instance = store.build(doc_id, parent_id, data)
            op = "created"
        else:
            store.apply(instance, data)
            op = "updated"

        if not self.options["dry_run"]:
            if getattr(instance, "version", None) is not None:
                instance.version = (instance.version or 0) + 1
            instance.save()
            if not self.options["no_changelog"]:
                service.log_change(spec, doc_id, parent_id, op)
        stat[op] += 1

    # ------------------------------------------------------------------
    # Prune
    # ------------------------------------------------------------------
    def _prune(self) -> None:
        if self.covered is not None:
            # The exporter declared which collections it exported completely.
            targets = sorted(
                key
                for key in self.covered
                if key in COLLECTIONS and (self.allowed is None or key in self.allowed)
            )
        else:
            # No meta declaration (hand-built dump): only collections that
            # carried at least one document are treated as covered.
            targets = sorted(key for key in self._seen if self._seen[key])
        for key in targets:
            spec = COLLECTIONS[key]
            store = get_store(spec)
            for instance in store.base_queryset(None):
                if not store.doc_exists(instance):
                    continue  # credential-only user rows are not documents
                doc_id = store.doc_id_of(instance)
                parent_id = None
                if spec.is_subcollection:
                    parent_id = str((instance.data or {}).get("associatedRequisitionId") or "") or None
                if doc_path_of(spec, doc_id, parent_id) in self._seen[key]:
                    continue
                store.delete_instance(instance)
                if not self.options["no_changelog"]:
                    service.log_change(spec, doc_id, parent_id, "deleted")
                self.stats[key]["deleted"] += 1

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    def _report(self) -> None:
        for message in self.warnings[:20]:
            self.stdout.write(self.style.WARNING(f"  warning: {message}"))
        if len(self.warnings) > 20:
            self.stdout.write(
                self.style.WARNING(f"  ... and {len(self.warnings) - 20} more warning(s)")
            )

        rows = sorted(self.stats.items())
        if not rows:
            self.stdout.write("Nothing to import.")
            return

        self.stdout.write("")
        self.stdout.write(f"  {'collection':<22} result")
        self.stdout.write(f"  {'-' * 22} {'-' * 40}")
        for key, stat in rows:
            parts = [f"{stat.get(k, 0)} {k}" for k in _STAT_KEYS if stat.get(k)]
            self.stdout.write(f"  {key:<22} {', '.join(parts) or 'nothing'}")
        if self.unregistered:
            self.stdout.write(f"  {'<unregistered>':<22} {self.unregistered} skipped (not served by this backend)")
        if self.invalid:
            self.stdout.write(f"  {'<invalid>':<22} {self.invalid} malformed record(s) skipped")

        if self.options["dry_run"]:
            self.stdout.write(self.style.WARNING("DRY RUN — nothing was written."))
        else:
            self.stdout.write(self.style.SUCCESS("Import complete."))
