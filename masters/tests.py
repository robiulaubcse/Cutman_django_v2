"""
Domain tests for the masters app: the legacy ``patternMasters`` collection
(document id = slugified loginId).
"""
from django.test import TestCase

from masters.models import PatternMaster


class PatternMasterTests(TestCase):
    def test_derived_columns_follow_the_document(self):
        master = PatternMaster(
            id="shafi",
            data={
                "name": "Shafi",
                "loginId": "Shafi",
                "uid": "master-uid-1",
                "updatedAt": "2026-12-18T12:00:00.000Z",
                "department": "Cutting",
            },
        )
        master.save()
        master.refresh_from_db()

        self.assertEqual(master.name, "Shafi")
        self.assertEqual(master.login_id, "Shafi")
        self.assertEqual(master.uid, "master-uid-1")
        self.assertEqual(master.updated_at_legacy, "2026-12-18T12:00:00.000Z")
        self.assertEqual(master.to_fs_dict()["department"], "Cutting")
        self.assertEqual(str(master), "Shafi (Shafi)")

    def test_active_defaults_to_true_and_is_rederived_on_save(self):
        master = PatternMaster(id="no-flag", data={"name": "No Flag"})
        master.save()
        master.refresh_from_db()
        self.assertTrue(master.active, "documents without active default to True")

        master.apply_fs_document({"name": "No Flag", "active": False})
        master.save()
        master.refresh_from_db()
        self.assertFalse(master.active)

    def test_queries_use_the_derived_columns(self):
        PatternMaster.objects.create(
            id="a", data={"loginId": "Alpha", "uid": "uid-a", "active": True}
        )
        PatternMaster.objects.create(
            id="b", data={"loginId": "Beta", "uid": "uid-b", "active": False}
        )

        self.assertEqual(
            list(PatternMaster.objects.filter(login_id="Beta").values_list("id", flat=True)),
            ["b"],
        )
        self.assertEqual(
            list(PatternMaster.objects.filter(uid="uid-a").values_list("id", flat=True)),
            ["a"],
        )
        self.assertEqual(
            list(PatternMaster.objects.filter(active=False).values_list("id", flat=True)),
            ["b"],
        )

    def test_missing_optional_fields_default_to_empty(self):
        master = PatternMaster(id="sparse", data={})
        master.save()
        master.refresh_from_db()
        self.assertEqual(master.name, "")
        self.assertEqual(master.login_id, "")
        self.assertEqual(master.uid, "")
