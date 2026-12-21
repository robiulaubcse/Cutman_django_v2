"""
Domain tests for the orders app: ``orders``, ``orders/{id}/attachments`` and
``styleFeedbacks``.

These exercise the DocumentModel contract at the domain level — derived
columns follow the authoritative ``data`` document, and the relationship
semantics that mirror the frontend's explicit cascades:

* attachments CASCADE with their parent order (real subcollection relationship),
* orphaned attachments/documents from partial legacy exports are preserved,
* ``styleFeedbacks`` has NO foreign key, so deleting an order never eats a
  feedback document the frontend still has to clean up itself.
"""
from django.db import IntegrityError, transaction
from django.test import TestCase

from orders.models import Order, OrderAttachment, StyleFeedback


class OrderDerivedFieldTests(TestCase):
    def test_derived_columns_follow_the_document(self):
        order = Order(
            id="ord-1",
            data={
                "styleCode": "STY-001",
                "status": "APPROVED",
                "createdAt": "2026-12-20T10:00:00.000Z",
                "buyer": "GAP",  # unknown key must survive untouched
            },
        )
        order.save()

        order.refresh_from_db()
        self.assertEqual(order.style_code, "STY-001")
        self.assertEqual(order.status, "APPROVED")
        self.assertEqual(order.created_at, "2026-12-20T10:00:00.000Z")
        self.assertEqual(order.to_fs_dict()["buyer"], "GAP")

    def test_data_stays_the_source_of_truth_on_update(self):
        order = Order(id="ord-2", data={"status": "DRAFT", "styleCode": "STY-002"})
        order.save()

        order.apply_fs_document({"status": "APPROVED", "styleCode": "STY-002"})
        order.save()
        order.refresh_from_db()
        self.assertEqual(order.status, "APPROVED")

    def test_missing_derived_fields_default_to_empty(self):
        order = Order(id="ord-3", data={"note": "no derived fields here"})
        order.save()
        order.refresh_from_db()
        self.assertEqual(order.status, "")
        self.assertEqual(order.style_code, "")
        self.assertEqual(order.created_at, "")

    def test_string_representation_uses_the_style_code(self):
        order = Order(id="ord-4", data={"styleCode": "STY-004"})
        self.assertEqual(str(order), "ord-4 (STY-004)")


class OrderAttachmentTests(TestCase):
    def setUp(self):
        self.order = Order.objects.create(id="ord-att", data={"styleCode": "STY-A"})

    def test_attachment_id_is_backfilled_from_the_document_id(self):
        attachment = OrderAttachment.objects.create(
            order=self.order,
            data={"id": "att-1", "fileName": "techpack.pdf"},
        )
        self.assertEqual(attachment.attachment_id, "att-1")
        self.assertEqual(attachment.fs_id, "att-1")

    def test_duplicate_attachment_for_one_order_is_rejected(self):
        OrderAttachment.objects.create(
            order=self.order, attachment_id="att-dup", data={"id": "att-dup"}
        )
        with self.assertRaises(IntegrityError), transaction.atomic():
            OrderAttachment.objects.create(
                order=self.order, attachment_id="att-dup", data={"id": "att-dup"}
            )

    def test_attachments_cascade_with_their_order(self):
        OrderAttachment.objects.create(
            order=self.order, attachment_id="att-1", data={"id": "att-1"}
        )
        self.order.delete()
        self.assertEqual(OrderAttachment.objects.count(), 0)

    def test_orphan_attachment_without_parent_row_survives(self):
        # Legacy exports can contain attachments whose order row is missing;
        # the parent id lives in data.associatedRequisitionId instead.
        orphan = OrderAttachment.objects.create(
            order=None,
            attachment_id="att-orphan",
            data={"id": "att-orphan", "associatedRequisitionId": "ord-missing"},
        )
        Order.objects.filter(id="ord-att").delete()
        orphan.refresh_from_db()
        self.assertIsNone(orphan.order_id)
        self.assertEqual(orphan.data["associatedRequisitionId"], "ord-missing")


class StyleFeedbackTests(TestCase):
    def test_order_id_is_derived_from_the_document(self):
        feedback = StyleFeedback.objects.create(
            order_id="ord-fb", data={"orderId": "ord-fb", "status": "REVISION"}
        )
        feedback.refresh_from_db()
        self.assertEqual(feedback.order_id, "ord-fb")
        self.assertEqual(feedback.data["status"], "REVISION")

    def test_deleting_the_order_keeps_the_feedback_document(self):
        # No FK by design: the frontend deletes styleFeedbacks explicitly.
        Order.objects.create(id="ord-fb-2", data={})
        StyleFeedback.objects.create(order_id="ord-fb-2", data={"orderId": "ord-fb-2"})

        Order.objects.filter(id="ord-fb-2").delete()

        self.assertTrue(StyleFeedback.objects.filter(order_id="ord-fb-2").exists())
