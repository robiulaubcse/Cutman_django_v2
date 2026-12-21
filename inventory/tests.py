"""
Domain tests for the inventory app: the legacy ``rolls`` and ``trims``
collections.

Relationship semantics mirror the frontend's explicit cascades:

* ``Roll.order`` is SET_NULL — deleting a requisition never destroys fabric
  rolls, it only detaches them (``data.orderId`` keeps the legacy value);
* ``trims`` has no foreign key at all, so orphaned documents from partial
  legacy exports survive an order delete.
"""
from django.test import TestCase

from inventory.models import OrderTrims, Roll
from orders.models import Order


class RollTests(TestCase):
    def test_derived_columns_follow_the_document(self):
        roll = Roll(
            id="roll-1",
            data={
                "status": "ISSUED",
                "receivedAt": "2026-12-19T08:30:00.000Z",
                "styleCode": "STY-009",
                "factoryRollNo": "FR-77",
            },
        )
        roll.save()
        roll.refresh_from_db()

        self.assertEqual(roll.status, "ISSUED")
        self.assertEqual(roll.received_at, "2026-12-19T08:30:00.000Z")
        self.assertEqual(roll.style_code, "STY-009")
        self.assertEqual(str(roll), "roll-1 (FR-77)")

    def test_order_delete_detaches_the_roll_but_keeps_it(self):
        order = Order.objects.create(id="ord-roll", data={"styleCode": "STY-010"})
        roll = Roll.objects.create(
            id="roll-2",
            order=order,
            data={"orderId": "ord-roll", "status": "RECEIVED"},
        )

        order.delete()

        roll.refresh_from_db()
        self.assertTrue(Roll.objects.filter(id="roll-2").exists())
        self.assertIsNone(roll.order_id, "FK must be nulled, not the row deleted")
        self.assertEqual(roll.data["orderId"], "ord-roll", "legacy value stays in data")

    def test_orphan_roll_without_order_row_survives(self):
        # Partial legacy exports: data.orderId points at an order that is gone.
        roll = Roll.objects.create(
            id="roll-3", order=None, data={"orderId": "ord-missing", "status": "IN_STOCK"}
        )
        roll.refresh_from_db()
        self.assertEqual(roll.data["orderId"], "ord-missing")
        self.assertEqual(roll.status, "IN_STOCK")


class OrderTrimsTests(TestCase):
    def test_order_id_is_derived_from_the_document(self):
        trims = OrderTrims.objects.create(
            order_id="ord-trims", data={"orderId": "ord-trims", "buttons": 6}
        )
        trims.refresh_from_db()
        self.assertEqual(trims.order_id, "ord-trims")
        self.assertEqual(trims.data["buttons"], 6)

    def test_trims_document_survives_order_delete(self):
        Order.objects.create(id="ord-trims-2", data={})
        OrderTrims.objects.create(order_id="ord-trims-2", data={"orderId": "ord-trims-2"})

        Order.objects.filter(id="ord-trims-2").delete()

        self.assertTrue(OrderTrims.objects.filter(order_id="ord-trims-2").exists())
