"""
Regression tests for the document API and the frontend shim's wire contract.

These cover the two bugs found by the end-to-end shim run
(``tests/shim-e2e.ts``):

* ``GET /api/fs/stream`` must accept ``Accept: text/event-stream`` — DRF's
  content negotiation used to answer 406 before the view ever ran, so every
  realtime subscription silently reconnected forever.
* Creating the ``users/{uid}`` profile document after ``/api/auth/register``
  (the standard registration flow) must reuse the existing credential row —
  building a fresh row made Django's UPDATE null out ``created_at`` and the
  request failed with an IntegrityError.
"""
from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIRequestFactory, APIClient, force_authenticate

from dataapi import service
from dataapi.views import StreamView

User = get_user_model()


class StreamContentNegotiationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(email="stream@test.local", password="secret123")
        self.factory = APIRequestFactory()

    def _stream(self, accept: str):
        request = self.factory.get("/api/fs/stream?cursor=0", HTTP_ACCEPT=accept)
        force_authenticate(request, user=self.user)
        return StreamView.as_view()(request)

    def test_event_stream_accept_header_is_served(self):
        """Real SSE clients send exactly this Accept header."""
        response = self._stream("text/event-stream")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.streaming)
        self.assertTrue(response["Content-Type"].startswith("text/event-stream"))
        # The first frame is the `hello` cursor; it is available immediately,
        # so draining one frame can never block the test.
        first = next(iter(response.streaming_content))
        self.assertIn(b"event: hello", first)

    def test_json_accept_header_still_works(self):
        response = self._stream("application/json")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.streaming)

    def test_stream_requires_authentication(self):
        request = self.factory.get("/api/fs/stream?cursor=0", HTTP_ACCEPT="text/event-stream")
        response = StreamView.as_view()(request)
        self.assertEqual(response.status_code, 401)


class UserProfileDocumentTests(TestCase):
    """``users/{uid}`` profile writes against an existing credential row."""

    def setUp(self):
        self.admin = User.objects.create_user(email="admin@test.local", password="secret123")
        self.admin.data = {"uid": self.admin.uid, "roles": ["ADMIN"]}
        self.admin.save()

    def test_profile_create_reuses_existing_account(self):
        # /api/auth/register creates the credential row with no profile yet.
        user = User.objects.create_user(email="pending@test.local", password="secret123")
        self.assertFalse(user.profile_created)
        created_at = user.created_at

        service.set_doc(
            user,
            f"users/{user.uid}",
            {"uid": user.uid, "email": user.email, "roles": ["PENDING"]},
        )

        user.refresh_from_db()
        self.assertTrue(user.profile_created)
        self.assertEqual(user.roles, ["PENDING"])
        self.assertEqual(user.created_at, created_at, "created_at must survive the profile write")

        doc = service.read_doc(user, f"users/{user.uid}")
        self.assertTrue(doc["exists"])
        self.assertEqual(doc["data"]["roles"], ["PENDING"])

    def test_profile_without_credential_row_is_synthesized(self):
        # Legacy import: a users/{uid} document whose auth account is missing.
        service.set_doc(
            self.admin,
            "users/orphan-profile-uid",
            {"displayName": "Ghost", "roles": ["PENDING"]},
        )
        orphan = User.objects.get(uid="orphan-profile-uid")
        self.assertTrue(orphan.profile_created)
        self.assertIsNotNone(orphan.created_at)
        self.assertEqual(orphan.email, "orphan-profile-uid@local.app")

    def test_pending_user_cannot_write_other_profiles(self):
        pending = User.objects.create_user(email="other@test.local", password="secret123")
        pending.data = {"uid": pending.uid, "roles": ["PENDING"]}
        pending.save()
        with self.assertRaises(service.StoreError) as ctx:
            service.set_doc(pending, f"users/{self.admin.uid}", {"roles": ["PENDING"]})
        self.assertEqual(ctx.exception.code, "permission-denied")


class RequestBodyShapeTests(TestCase):
    """A truthy non-object JSON body answers ``invalid-argument`` (400),
    not an ``AttributeError`` (HTTP 500) from ``body.get(...)``."""

    def setUp(self):
        from rest_framework_simplejwt.tokens import AccessToken

        self.client = APIClient()
        self.user = User.objects.create_user(email="body-shape@test.local", password="secret123")
        self.user.data = {"uid": self.user.uid, "roles": ["ADMIN"]}
        self.user.save()
        self.auth = {"HTTP_AUTHORIZATION": f"Bearer {AccessToken.for_user(self.user)}"}

    def _expect_400(self, response):
        self.assertEqual(response.status_code, 400, response.content)
        self.assertEqual(response.json()["code"], "invalid-argument")

    def test_batch_rejects_non_object_body(self):
        self._expect_400(
            self.client.post("/api/fs/batch", "not-an-object", format="json", **self.auth)
        )

    def test_transaction_rejects_array_body(self):
        self._expect_400(
            self.client.post("/api/fs/transaction", ["reads"], format="json", **self.auth)
        )

    def test_query_rejects_non_object_body(self):
        self._expect_400(
            self.client.post("/api/fs/query", "nope", format="json", **self.auth)
        )

    def test_doc_put_rejects_non_object_body(self):
        self._expect_400(
            self.client.put("/api/fs/doc", 42, format="json", **self.auth)
        )

    def test_empty_body_still_reads_as_empty_object(self):
        # Falsy bodies keep the legacy `request.data or {}` contract: the
        # service layer answers its own 400 for the missing fields.
        response = self.client.post("/api/fs/batch", {}, format="json", **self.auth)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json(), {"writes": 0})


class RegisterProfileFlowTests(TestCase):
    """HTTP-level: register -> write profile document -> read it back."""

    def setUp(self):
        self.client = APIClient()

    def test_registration_flow(self):
        response = self.client.post(
            "/api/auth/register",
            {"email": "flow@test.local", "password": "secret123"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        token = payload["access"]
        uid = payload["uid"]
        auth = {"HTTP_AUTHORIZATION": f"Bearer {token}"}

        create = self.client.put(
            "/api/fs/doc",
            {
                "path": f"users/{uid}",
                "data": {
                    "uid": uid,
                    "email": "flow@test.local",
                    "displayName": "Flow",
                    "roles": ["PENDING"],
                },
            },
            format="json",
            **auth,
        )
        self.assertEqual(create.status_code, 200, create.content)

        read = self.client.get(f"/api/fs/doc?path=users%2F{uid}", **auth)
        self.assertEqual(read.status_code, 200)
        body = read.json()
        self.assertTrue(body["exists"])
        self.assertEqual(body["data"]["roles"], ["PENDING"])
        self.assertIn("cursor", body, "reads must return the change-log cursor")

        me = self.client.get("/api/auth/me", **auth)
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["uid"], uid)
