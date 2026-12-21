"""
Tests for the ``firestore_import`` management command (legacy Firestore
JSONL dump -> Django document store).

Covered contracts:

* documents land in the right model with derived columns and relationship
  FKs resolved, and every write is recorded in the realtime ChangeLog;
* subcollection records are imported after their parents no matter how the
  dump orders them;
* re-running an interrupted migration is a no-op (idempotency), while
  ``--skip-existing`` / plain overwrite and ``--dry`` behave as documented;
* ``--prune`` only touches collections the dump actually covered and never
  deletes credential rows;
* Firebase credential records become login-able accounts only under
  ``--passwords firebase`` (verified through Django's password machinery).
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import tempfile
from pathlib import Path

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase

from dataapi.models import ChangeLog
from orders.models import Order, OrderAttachment

User = get_user_model()

META = {"type": "meta", "version": 1}


def doc(path: str, data: dict) -> dict:
    return {"type": "doc", "path": path, "data": data}


def user_record(uid: str, email: str, **extra) -> dict:
    return {"type": "user", "uid": uid, "email": email, **extra}


def firebase_scrypt_hash(
    password: str,
    *,
    salt: bytes = b"0123456789abcdef",
    dklen: int = 64,
    urlsafe: bool = False,
) -> str:
    """Build a Firebase-Identity-Toolkit-style ``scrypt$...`` hash.

    Self-generated vectors exercise the importer's plumbing and the hasher's
    fail-closed behavior; the parameters mirror Google's documented defaults
    (N=16384, r=8, p=1).
    """
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=dklen, maxmem=64 * 1024 * 1024
    )

    def enc(raw: bytes) -> str:
        if urlsafe:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        return base64.b64encode(raw).decode("ascii")

    return f"scrypt$16384$8$1${enc(salt)}${enc(derived)}"


class ImportTestCase(TestCase):
    """Shared dump-file helper."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)

    def write_dump(self, *records: dict, name: str = "dump.jsonl") -> str:
        path = self.tmpdir / name
        with path.open("w", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record) + "\n")
        return str(path)

    def run_import(self, path: str, **kwargs) -> str:
        out = io.StringIO()
        call_command("firestore_import", files=[path], stdout=out, **kwargs)
        return out.getvalue()


class DocumentImportTests(ImportTestCase):
    def test_imports_documents_derived_columns_and_changelog(self):
        path = self.write_dump(
            META,
            doc("orders/o1", {"styleCode": "ST-1", "status": "open", "createdAt": "2025-01-01T00:00:00.000Z"}),
        )
        output = self.run_import(path)

        order = Order.objects.get(pk="o1")
        self.assertEqual(order.data["styleCode"], "ST-1")
        self.assertEqual(order.style_code, "ST-1", "derived column must be populated")
        self.assertEqual(order.status, "open")
        self.assertEqual(order.version, 1)
        self.assertIn("created", output)

        entry = ChangeLog.objects.get(path="orders/o1")
        self.assertEqual(entry.op, "created")
        self.assertEqual(entry.collection, "orders")

    def test_subcollection_imports_after_parent_even_when_dump_orders_it_first(self):
        # Attachment listed BEFORE its parent order in the dump.
        path = self.write_dump(
            META,
            doc("orders/o1/attachments/a1", {"id": "a1", "associatedRequisitionId": "o1", "fileName": "pack.pdf"}),
            doc("orders/o1", {"styleCode": "ST-1"}),
        )
        self.run_import(path)

        order = Order.objects.get(pk="o1")
        attachment = OrderAttachment.objects.get(attachment_id="a1")
        self.assertEqual(attachment.order_id, order.pk, "parent FK must resolve")
        self.assertEqual(attachment.data["fileName"], "pack.pdf")
        self.assertEqual(ChangeLog.objects.filter(path="orders/o1/attachments/a1").count(), 1)

    def test_orphan_attachment_keeps_working_without_parent(self):
        path = self.write_dump(
            META,
            doc("orders/ghost/attachments/a1", {"id": "a1", "associatedRequisitionId": "ghost"}),
        )
        self.run_import(path)

        attachment = OrderAttachment.objects.get(attachment_id="a1")
        self.assertIsNone(attachment.order_id, "orphan attachments keep a NULL FK")

    def test_rerun_is_idempotent(self):
        path = self.write_dump(META, doc("orders/o1", {"styleCode": "ST-1", "status": "open"}))
        self.run_import(path)
        version_after_first = Order.objects.get(pk="o1").version
        log_after_first = ChangeLog.objects.count()

        output = self.run_import(path)  # same dump again

        self.assertEqual(Order.objects.get(pk="o1").version, version_after_first, "no rewrite")
        self.assertEqual(ChangeLog.objects.count(), log_after_first, "no duplicate change rows")
        self.assertIn("1 skipped", output)

    def test_rerun_with_newer_dump_overwrites(self):
        self.run_import(self.write_dump(META, doc("orders/o1", {"status": "open"})))
        output = self.run_import(self.write_dump(META, doc("orders/o1", {"status": "closed"})))

        order = Order.objects.get(pk="o1")
        self.assertEqual(order.data["status"], "closed")
        self.assertEqual(order.version, 2, "overwrite bumps the optimistic-concurrency version")
        self.assertEqual(ChangeLog.objects.filter(path="orders/o1").count(), 2)
        self.assertEqual(ChangeLog.objects.filter(path="orders/o1")[1].op, "updated")
        self.assertIn("1 updated", output)

    def test_skip_existing_preserves_local_copy(self):
        self.run_import(self.write_dump(META, doc("orders/o1", {"status": "local"})))
        self.run_import(
            self.write_dump(META, doc("orders/o1", {"status": "source"})), skip_existing=True
        )
        self.assertEqual(Order.objects.get(pk="o1").data["status"], "local")

        # Missing documents are still created under --skip-existing.
        self.run_import(
            self.write_dump(META, doc("orders/o2", {"status": "source"})), skip_existing=True
        )
        self.assertTrue(Order.objects.filter(pk="o2").exists())

    def test_dry_run_reports_but_writes_nothing(self):
        path = self.write_dump(META, doc("orders/o1", {"status": "open"}))
        output = self.run_import(path, dry_run=True)

        self.assertIn("DRY RUN", output)
        self.assertIn("1 created", output)
        self.assertFalse(Order.objects.filter(pk="o1").exists())
        self.assertEqual(ChangeLog.objects.count(), 0)

    def test_collections_filter_limits_documents(self):
        path = self.write_dump(
            META,
            doc("orders/o1", {"status": "open"}),
            doc("rolls/r1", {"length": 100}),
        )
        self.run_import(path, collections="orders")

        self.assertTrue(Order.objects.filter(pk="o1").exists())
        from inventory.models import Roll

        self.assertFalse(Roll.objects.filter(pk="r1").exists())

    def test_unknown_collection_is_skipped_with_warning(self):
        path = self.write_dump(
            META,
            doc("legacyStuff/x", {"a": 1}),
            doc("orders/o1", {"status": "open"}),
        )
        output = self.run_import(path)

        self.assertIn("not a registered collection", output)
        self.assertTrue(Order.objects.filter(pk="o1").exists())

    def test_malformed_record_aborts_unless_skip_invalid(self):
        path = self.tmpdir / "bad.jsonl"
        path.write_text('{"type": "doc", "path": "orders/o1", "data": {"a": 1}}\nnot-json\n', encoding="utf-8")

        with self.assertRaises(CommandError):
            self.run_import(str(path))
        self.assertFalse(Order.objects.filter(pk="o1").exists(), "a failed import writes nothing")

        output = self.run_import(str(path), skip_invalid=True)
        self.assertIn("1 malformed record(s) skipped", output)
        self.assertTrue(Order.objects.filter(pk="o1").exists())

    def test_rejects_unknown_collection_filter(self):
        path = self.write_dump(META, doc("orders/o1", {"status": "open"}))
        with self.assertRaises(CommandError):
            self.run_import(path, collections="nope")


class PruneTests(ImportTestCase):
    def test_prune_removes_documents_absent_from_dump(self):
        self.run_import(
            self.write_dump(META, doc("orders/o1", {"status": "a"}), doc("orders/o2", {"status": "b"}))
        )
        # Newer dump: o2 was deleted in the source project.
        output = self.run_import(self.write_dump(META, doc("orders/o1", {"status": "a"})), prune=True)

        self.assertTrue(Order.objects.filter(pk="o1").exists())
        self.assertFalse(Order.objects.filter(pk="o2").exists())
        self.assertIn("1 deleted", output)
        self.assertEqual(ChangeLog.objects.filter(path="orders/o2").last().op, "deleted")

    def test_without_prune_documents_survive(self):
        self.run_import(self.write_dump(META, doc("orders/o1", {}), doc("orders/o2", {})))
        self.run_import(self.write_dump(META, doc("orders/o1", {})), prune=False)
        self.assertTrue(Order.objects.filter(pk="o2").exists())

    def test_prune_never_touches_collections_absent_from_dump(self):
        self.run_import(
            self.write_dump(META, doc("orders/o1", {}), doc("rolls/r1", {}))
        )
        # Dump covers only orders: rolls must be left alone.
        self.run_import(self.write_dump(META, doc("orders/o1", {})), prune=True)
        from inventory.models import Roll

        self.assertTrue(Roll.objects.filter(pk="r1").exists())

    def test_prune_clears_profile_but_keeps_credential_row(self):
        self.run_import(
            self.write_dump(
                META,
                user_record("u1", "keeper@test.local"),
                doc("users/u1", {"uid": "u1", "roles": ["ADMIN"]}),
                doc("orders/o1", {}),
            )
        )
        self.assertTrue(User.objects.filter(uid="u1").exists())

        # Newer dump: profile document deleted in the source, orders unchanged.
        # The meta record declares that both collections were exported whole,
        # so --prune may clear the absent profile document.
        self.run_import(
            self.write_dump(
                {"type": "meta", "version": 1, "collections": ["users", "orders"]},
                user_record("u1", "keeper@test.local"),
                doc("orders/o1", {}),
            ),
            prune=True,
        )

        account = User.objects.get(uid="u1")
        self.assertEqual(account.data, {}, "profile document is cleared")
        self.assertFalse(account.profile_created)
        self.assertEqual(account.email, "keeper@test.local", "credential row survives")


class UserImportTests(ImportTestCase):
    def test_user_record_creates_credential_with_unusable_password(self):
        path = self.write_dump(META, user_record("u1", "mig@test.local"))
        self.run_import(path)

        account = User.objects.get(uid="u1")
        self.assertEqual(account.email, "mig@test.local")
        self.assertFalse(account.has_usable_password(), "default password policy is unusable")
        self.assertTrue(account.is_active)

    def test_disabled_flag_marks_account_inactive(self):
        self.run_import(self.write_dump(META, user_record("u1", "mig@test.local", disabled=True)))
        self.assertFalse(User.objects.get(uid="u1").is_active)

    def test_profile_document_attaches_to_credential(self):
        path = self.write_dump(
            META,
            user_record("u1", "mig@test.local"),
            doc("users/u1", {"uid": "u1", "displayName": "Mig", "roles": ["ADMIN"]}),
        )
        self.run_import(path)

        account = User.objects.get(uid="u1")
        self.assertTrue(account.profile_created)
        self.assertEqual(account.display_name, "Mig")
        self.assertEqual(account.roles, ["ADMIN"])
        self.assertEqual(account.to_fs_dict()["displayName"], "Mig")
        self.assertEqual(ChangeLog.objects.filter(path="users/u1").count(), 1)

    def test_profile_without_credential_synthesizes_account(self):
        self.run_import(self.write_dump(META, doc("users/ghost", {"displayName": "Ghost"})))

        account = User.objects.get(uid="ghost")
        self.assertEqual(account.email, "ghost@local.app")
        self.assertFalse(account.has_usable_password())

    def test_passwords_firebase_carries_hash_and_logs_in(self):
        hashed = firebase_scrypt_hash("legacy-secret-1")
        path = self.write_dump(META, user_record("u1", "mig@test.local", passwordHash=hashed))
        self.run_import(path, passwords="firebase")

        account = User.objects.get(uid="u1")
        self.assertTrue(account.has_usable_password())
        self.assertTrue(account.check_password("legacy-secret-1"))
        self.assertFalse(account.check_password("wrong-password"))

    def test_passwords_firebase_falls_back_when_hash_missing(self):
        self.run_import(
            self.write_dump(META, user_record("u1", "mig@test.local")), passwords="firebase"
        )
        self.assertFalse(User.objects.get(uid="u1").has_usable_password())

    def test_email_collision_synthesizes_unique_address(self):
        User.objects.create_user(email="taken@test.local", password="secret123")
        self.run_import(self.write_dump(META, user_record("u2", "taken@test.local")))

        account = User.objects.get(uid="u2")
        self.assertEqual(account.email, "u2@local.app", "collision falls back to the uid address")

    def test_rerun_never_clobbers_password_and_adopts_free_email(self):
        existing = User.objects.create_user(email="real@test.local", password="already-set")
        self.run_import(
            self.write_dump(
                META,
                user_record(existing.uid, "renamed@test.local", passwordHash=firebase_scrypt_hash("x")),
            ),
            passwords="firebase",
        )

        account = User.objects.get(uid=existing.uid)
        self.assertTrue(account.check_password("already-set"), "existing password wins")
        self.assertEqual(account.email, "renamed@test.local", "free source email is adopted")

    def test_rerun_keeps_email_taken_by_another_account(self):
        User.objects.create_user(email="other@test.local", password="x")
        existing = User.objects.create_user(email="real@test.local", password="secret")
        self.run_import(self.write_dump(META, user_record(existing.uid, "other@test.local")))

        account = User.objects.get(uid=existing.uid)
        self.assertEqual(account.email, "real@test.local", "email collision keeps the local address")

    def test_collections_filter_applies_to_user_records(self):
        self.run_import(
            self.write_dump(META, user_record("u1", "mig@test.local")), collections="orders"
        )
        self.assertFalse(User.objects.filter(uid="u1").exists())
