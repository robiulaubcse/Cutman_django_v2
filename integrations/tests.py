"""
Regression tests for the local tech-pack attachment endpoints (/api/drive/*).

The frontend's ``techPackService`` calls these in backend mode; the contract
was ported from ``api/drive/upload-session.ts`` and ``api/drive/file.ts``
with Google Drive replaced by a local directory
(``integrations/attachments.py``):

* upload session -> direct token-authenticated PUT -> download -> delete
* the <= 4 MB server proxy upload (``x-*`` headers)
* status reporting (``configured``), file validation and RBAC
  (admin / owner-merchandiser only; PENDING users are denied)
"""
from __future__ import annotations

import tempfile
from urllib.parse import urlparse

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import AccessToken

from dataapi import service

User = get_user_model()

PAYLOAD = b"cutman tech-pack attachment bytes\n" * 4


class AttachmentEndpointTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._storage = tempfile.TemporaryDirectory()
        cls._override = override_settings(ATTACHMENT_STORAGE_DIR=cls._storage.name)
        cls._override.enable()

    @classmethod
    def tearDownClass(cls):
        cls._override.disable()
        cls._storage.cleanup()
        super().tearDownClass()

    def setUp(self):
        self.client = APIClient()
        self.admin = self._make_user("att-admin@test.local", ["ADMIN"], "Att Admin")
        self.order_id = "e2eattorder01"
        service.set_doc(
            self.admin,
            f"orders/{self.order_id}",
            {
                "poNumber": "PO-ATT-1",
                "styleCode": "ATT-TEST",
                "createdBy": self.admin.uid,
                "authorizedMerchandiserIds": [],
            },
        )

    # -- helpers ----------------------------------------------------------
    @staticmethod
    def _make_user(email, roles, display_name):
        user = User.objects.create_user(email=email, password="secret123")
        user.data = {
            "uid": user.uid,
            "email": email,
            "displayName": display_name,
            "roles": roles,
            "viewOnlyRoles": [],
        }
        user.save()
        return user

    @staticmethod
    def _auth(user):
        return f"Bearer {AccessToken.for_user(user)}"

    def _create_session(self, user=None, file_name="tech-pack.txt", size=None, order_id=None):
        return self.client.post(
            "/api/drive/upload-session",
            {
                "orderId": order_id or self.order_id,
                "styleCode": "ATT-TEST",
                "fileName": file_name,
                "fileSize": len(PAYLOAD) if size is None else size,
                "fileType": "text/plain",
            },
            format="json",
            HTTP_AUTHORIZATION=self._auth(user or self.admin),
        )

    def _put_bytes(self, session, data=PAYLOAD):
        """PUT to the session's uploadUrl (test client takes path + query)."""
        url = urlparse(session["uploadUrl"])
        target = url.path + (f"?{url.query}" if url.query else "")
        return self.client.put(target, data=data, content_type="text/plain")

    def _create_attachment_doc(self, attachment_id, file_id):
        service.set_doc(
            self.admin,
            f"orders/{self.order_id}/attachments/{attachment_id}",
            {
                "id": attachment_id,
                "fileName": "tech-pack.txt",
                "fileType": "text/plain",
                "fileSize": len(PAYLOAD),
                "driveFileId": file_id,
                "uploadedBy": "Att Admin",
                "uploadedByUid": self.admin.uid,
                "associatedRequisitionId": self.order_id,
            },
        )

    def _download(self, attachment_id, mode="download", user=None):
        return self.client.get(
            f"/api/drive/file?orderId={self.order_id}"
            f"&attachmentId={attachment_id}&mode={mode}",
            HTTP_AUTHORIZATION=self._auth(user or self.admin),
        )

    # -- status -----------------------------------------------------------
    def test_status_reports_configured(self):
        anon = self.client.get("/api/drive/upload-session")
        self.assertEqual(anon.status_code, 401)

        resp = self.client.get(
            "/api/drive/upload-session", HTTP_AUTHORIZATION=self._auth(self.admin)
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"configured": True, "missingVars": []})

    # -- full round trip ---------------------------------------------------
    def test_upload_download_delete_roundtrip(self):
        session_resp = self._create_session()
        self.assertEqual(session_resp.status_code, 200, session_resp.content)
        session = session_resp.json()
        self.assertTrue(session["attachmentId"])
        self.assertIn("?upload=", session["uploadUrl"])
        self.assertEqual(session["folderId"], self.order_id)
        self.assertEqual(session["extension"], "txt")

        put = self._put_bytes(session)
        self.assertEqual(put.status_code, 200, put.content)
        uploaded = put.json()
        self.assertEqual(uploaded["size"], len(PAYLOAD))
        self.assertEqual(uploaded["mimeType"], "text/plain")
        self.assertTrue(uploaded["id"].startswith(session["attachmentId"]))

        # The upload token is single-use.
        self.assertEqual(self._put_bytes(session).status_code, 404)

        self._create_attachment_doc(session["attachmentId"], uploaded["id"])

        download = self._download(session["attachmentId"], mode="download")
        self.assertEqual(download.status_code, 200)
        self.assertEqual(b"".join(download.streaming_content), PAYLOAD)
        self.assertTrue(download["Content-Disposition"].startswith("attachment;"))
        self.assertIn("tech-pack.txt", download["Content-Disposition"])
        self.assertEqual(download["Content-Length"], str(len(PAYLOAD)))
        self.assertEqual(download["X-Content-Type-Options"], "nosniff")

        preview = self._download(session["attachmentId"], mode="preview")
        self.assertEqual(preview.status_code, 200)
        self.assertTrue(preview["Content-Disposition"].startswith("inline;"))
        b"".join(preview.streaming_content)

        delete = self.client.delete(
            f"/api/drive/file?orderId={self.order_id}"
            f"&attachmentId={session['attachmentId']}&driveFileId={uploaded['id']}",
            HTTP_AUTHORIZATION=self._auth(self.admin),
        )
        self.assertEqual(delete.status_code, 200, delete.content)
        self.assertEqual(
            delete.json(), {"success": True, "deletedDriveFileId": uploaded["id"]}
        )

        gone = self._download(session["attachmentId"])
        self.assertEqual(gone.status_code, 404)

    # -- proxy upload (<= 4 MB, x-* headers) -------------------------------
    def test_proxy_upload(self):
        attachment_id = "proxyatt0001"
        resp = self.client.post(
            "/api/drive/file",
            data=PAYLOAD,
            content_type="application/octet-stream",
            HTTP_AUTHORIZATION=self._auth(self.admin),
            HTTP_X_ORDER_ID=self.order_id,
            HTTP_X_ATTACHMENT_ID=attachment_id,
            HTTP_X_FILE_NAME="tech-pack.txt",
            HTTP_X_FILE_TYPE="text/plain",
        )
        self.assertEqual(resp.status_code, 200, resp.content)
        uploaded = resp.json()
        self.assertEqual(uploaded["size"], len(PAYLOAD))
        self.assertEqual(uploaded["folderId"], self.order_id)

        self._create_attachment_doc(attachment_id, uploaded["id"])
        download = self._download(attachment_id)
        self.assertEqual(download.status_code, 200)
        self.assertEqual(b"".join(download.streaming_content), PAYLOAD)

    def test_proxy_upload_requires_headers(self):
        resp = self.client.post(
            "/api/drive/file",
            data=PAYLOAD,
            content_type="application/octet-stream",
            HTTP_AUTHORIZATION=self._auth(self.admin),
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("x-order-id", resp.json()["message"])

    # -- validation --------------------------------------------------------
    def test_session_rejects_bad_extension(self):
        resp = self._create_session(file_name="malware.exe")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"], "Invalid File")

    def test_session_rejects_bad_size(self):
        resp = self._create_session(size=0)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("empty", resp.json()["message"])

    def test_session_requires_order_and_ids(self):
        resp = self._create_session(order_id="does-not-exist")
        self.assertEqual(resp.status_code, 404)
        self.assertIn("does-not-exist", resp.json()["message"])

        resp = self.client.get(
            "/api/drive/file", HTTP_AUTHORIZATION=self._auth(self.admin)
        )
        self.assertEqual(resp.status_code, 400)

    def test_download_missing_attachment_doc_is_404(self):
        resp = self._download("nosuchattachment")
        self.assertEqual(resp.status_code, 404)
        self.assertIn("Attachment record", resp.json()["message"])

    def test_upload_token_is_required(self):
        resp = self.client.put(
            "/api/drive/file", data=PAYLOAD, content_type="text/plain"
        )
        self.assertEqual(resp.status_code, 401)

        resp = self.client.put(
            "/api/drive/file?upload=bogus-token",
            data=PAYLOAD,
            content_type="text/plain",
        )
        self.assertEqual(resp.status_code, 404)

    # -- RBAC ---------------------------------------------------------------
    def test_non_owner_merchandiser_is_denied(self):
        merch = self._make_user(
            "att-merch@test.local", ["MERCHANDISER"], "Att Merch"
        )
        resp = self._create_session(user=merch)
        self.assertEqual(resp.status_code, 403)
        self.assertIn("owner Merchandiser", resp.json()["message"])

        # The owner of the requisition may upload.
        owner = self._make_user("att-owner@test.local", ["MERCHANDISER"], "Att Owner")
        service.set_doc(
            self.admin,
            f"orders/{self.order_id}",
            {"createdBy": owner.uid},
            merge=True,
        )
        resp = self._create_session(user=owner)
        self.assertEqual(resp.status_code, 200, resp.content)

    def test_pending_user_is_denied(self):
        pending = self._make_user("att-pending@test.local", ["PENDING"], "Att Pending")
        resp = self._create_session(user=pending)
        self.assertEqual(resp.status_code, 403)
        self.assertIn("Firestore read permission", resp.json()["message"])
