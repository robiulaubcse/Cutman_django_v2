"""
Domain tests for the production app: the legacy ``cutPlans`` collection
(document id = MRN number).
"""
from django.test import TestCase

from orders.models import Order
from production.models import CutPlan


class CutPlanTests(TestCase):
    def test_derived_columns_follow_the_document(self):
        plan = CutPlan(
            id="BDL-20261212-0427",
            data={
                "status": "CUTTING",
                "createdAt": "2026-12-12T06:15:00.000Z",
                "styleCode": "STY-042",
            },
        )
        plan.save()
        plan.refresh_from_db()

        self.assertEqual(plan.status, "CUTTING")
        self.assertEqual(plan.created_at, "2026-12-12T06:15:00.000Z")
        self.assertEqual(str(plan), "BDL-20261212-0427 (CUTTING)")

    def test_missing_status_defaults_to_empty(self):
        plan = CutPlan(id="BDL-20261212-0001", data={"styleCode": "STY-001"})
        plan.save()
        plan.refresh_from_db()
        self.assertEqual(plan.status, "")

    def test_plans_cascade_with_their_order(self):
        # Matches the frontend's explicit cascade delete of a requisition's
        # plans (inventoryCleanupHelpers).
        order = Order.objects.create(id="ord-cut", data={})
        CutPlan.objects.create(
            id="BDL-20261212-0002", order=order, data={"orderId": "ord-cut"}
        )

        order.delete()

        self.assertEqual(CutPlan.objects.count(), 0)

    def test_orphan_plan_without_order_row_survives(self):
        # Legacy data can hold plans whose requisition row never imported.
        plan = CutPlan.objects.create(
            id="BDL-20261212-0003",
            order=None,
            data={"orderId": "ord-missing", "status": "PLANNED"},
        )
        Order.objects.create(id="ord-other", data={})

        Order.objects.filter(id="ord-other").delete()

        plan.refresh_from_db()
        self.assertEqual(plan.data["orderId"], "ord-missing")
        self.assertEqual(plan.status, "PLANNED")
