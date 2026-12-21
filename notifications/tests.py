"""
Domain tests for the notifications app: the legacy ``notifications``
collection (deterministic id ``req_{orderId}_{masterSlug}``).
"""
from django.test import TestCase

from notifications.models import Notification


class NotificationTests(TestCase):
    def test_derived_columns_follow_the_document(self):
        notification = Notification(
            id="req_ord-1_shafi",
            data={
                "recipientUid": "master-uid-1",
                "recipientMaster": "shafi",
                "requisitionId": "ord-1",
                "createdAt": "2026-12-20T09:00:00.000Z",
                "message": "Fabric issued",
            },
        )
        notification.save()
        notification.refresh_from_db()

        self.assertEqual(notification.recipient_uid, "master-uid-1")
        self.assertEqual(notification.recipient_master, "shafi")
        self.assertEqual(notification.requisition_id, "ord-1")
        self.assertEqual(notification.created_at, "2026-12-20T09:00:00.000Z")
        self.assertEqual(notification.to_fs_dict()["message"], "Fabric issued")
        self.assertEqual(str(notification), "req_ord-1_shafi")

    def test_deterministic_id_survives_a_write(self):
        # The frontend upserts by this exact id, so it must round-trip.
        notification = Notification(
            id="req_ord-2_master", data={"requisitionId": "ord-2", "read": False}
        )
        notification.save()

        notification.apply_fs_document(
            {"requisitionId": "ord-2", "read": True}, partial=True
        )
        notification.save()

        notification.refresh_from_db()
        self.assertEqual(notification.pk, "req_ord-2_master")
        self.assertTrue(notification.data["read"])
        self.assertEqual(notification.requisition_id, "ord-2")

    def test_recipient_fan_out_query(self):
        # One requisition notifies several masters; each only reads their own.
        for master, uid in (("shafi", "uid-1"), ("rahim", "uid-2"), ("karim", "uid-3")):
            Notification.objects.create(
                id=f"req_ord-9_{master}",
                data={"requisitionId": "ord-9", "recipientMaster": master, "recipientUid": uid},
            )

        mine = Notification.objects.filter(recipient_uid="uid-2")
        self.assertEqual(
            list(mine.values_list("id", flat=True)), ["req_ord-9_rahim"]
        )
        self.assertEqual(Notification.objects.filter(requisition_id="ord-9").count(), 3)

    def test_missing_optional_fields_default_to_empty(self):
        notification = Notification.objects.create(id="req__x", data={"read": True})
        notification.refresh_from_db()
        self.assertEqual(notification.recipient_uid, "")
        self.assertEqual(notification.recipient_master, "")
        self.assertEqual(notification.created_at, "")
